// Site de guilde S.P.A - lot 2 : comptes, connexion et accès officier
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const { pool, init, purgeExpiredPickups } = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const PICKUP_DAYS = 7;
const PSEUDO_RE = /^[A-Za-z0-9_ -]{3,20}$/;

app.set('trust proxy', 1); // Heroku est derrière un proxy
app.use(express.json());
app.use(session({
  store: new pgSession({ pool, createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || 'dev-only-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: !!process.env.DYNO, // cookie HTTPS sur Heroku
    maxAge: 30 * 24 * 60 * 60 * 1000,
  },
}));
// Page d'accueil : index.html est à la racine du dépôt
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ---------- Santé ----------
app.get('/api/health', (req, res) => {
  res.json({ ok: true, name: 'S.P.A' });
});

// ---------- Comptes ----------
// Inscription : membre (pickup=false) ou Pick-up (pickup=true, supprimé après 7 jours)
app.post('/api/register', async (req, res) => {
  const pseudo = String(req.body.pseudo || '').trim();
  const password = String(req.body.password || '');
  const pickup = req.body.pickup === true;

  if (!PSEUDO_RE.test(pseudo)) {
    return res.status(400).json({ error: 'Pseudo : 3 à 20 caractères (lettres, chiffres, espace, _ ou -).' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Mot de passe : au moins 8 caractères.' });
  }

  try {
    const hash = await bcrypt.hash(password, 12);
    const expires = pickup ? new Date(Date.now() + PICKUP_DAYS * 24 * 3600 * 1000) : null;
    const { rows } = await pool.query(
      'INSERT INTO users (pseudo, password_hash, is_pickup, expires_at) VALUES ($1, $2, $3, $4) RETURNING id, pseudo, is_pickup',
      [pseudo, hash, pickup, expires]
    );
    const u = rows[0];
    req.session.user = { id: u.id, pseudo: u.pseudo, role: u.is_pickup ? 'pickup' : 'member' };
    res.status(201).json(req.session.user);
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ error: 'Ce pseudo est déjà pris.' });
    }
    console.error(err);
    res.status(500).json({ error: 'Erreur serveur.' });
  }
});

// Connexion pseudo + mot de passe (sans email)
app.post('/api/login', async (req, res) => {
  const pseudo = String(req.body.pseudo || '').trim();
  const password = String(req.body.password || '');
  try {
    const { rows } = await pool.query(
      'SELECT id, pseudo, password_hash, is_pickup, expires_at FROM users WHERE pseudo = $1',
      [pseudo]
    );
    const u = rows[0];
    const ok = u && await bcrypt.compare(password, u.password_hash);
    if (!ok) {
      return res.status(401).json({ error: 'Pseudo ou mot de passe incorrect.' });
    }
    if (u.is_pickup && u.expires_at && new Date(u.expires_at) < new Date()) {
      return res.status(401).json({ error: 'Ce profil Pick-up a expiré.' });
    }
    req.session.user = { id: u.id, pseudo: u.pseudo, role: u.is_pickup ? 'pickup' : 'member' };
    res.json(req.session.user);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Erreur serveur.' });
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: 'Non connecté.' });
  res.json(req.session.user);
});

// ---------- Espace officier (mot de passe dans ADMIN_PASSWORD sur Heroku) ----------
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

app.post('/api/admin/login', (req, res) => {
  const expected = process.env.ADMIN_PASSWORD;
  if (!expected) {
    return res.status(500).json({ error: 'ADMIN_PASSWORD non configuré sur le serveur.' });
  }
  const given = String(req.body.password || '');
  if (!safeEqual(given, expected)) {
    return res.status(401).json({ error: 'Mot de passe officier incorrect.' });
  }
  req.session.officer = true;
  res.json({ ok: true });
});

app.get('/api/admin/check', (req, res) => {
  if (!req.session.officer) return res.status(401).json({ error: 'Accès officier requis.' });
  res.json({ ok: true });
});

// ---------- Démarrage ----------
async function start() {
  await init();
  const removed = await purgeExpiredPickups();
  if (removed) console.log(`${removed} profil(s) Pick-up supprimé(s).`);
  // Nettoyage toutes les heures
  setInterval(() => {
    purgeExpiredPickups().catch(err => console.error('Purge Pick-up :', err));
  }, 60 * 60 * 1000);

  app.listen(PORT, () => console.log(`S.P.A écoute sur le port ${PORT}`));
}

start().catch(err => {
  console.error('Échec du démarrage :', err);
  process.exit(1);
});
