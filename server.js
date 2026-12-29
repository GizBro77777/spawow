// Site de guilde S.P.A - version complète (comptes, profils, SR, roster, calendrier, admin)
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const bcrypt = require('bcryptjs');
const { pool, init, purgeExpiredPickups } = require('./db');
const { RAW } = require('./data');

const app = express();
const PORT = process.env.PORT || 3000;
const PICKUP_DAYS = 7;
const SR_LIMIT = 2;
const PSEUDO_RE = /^[A-Za-z0-9_ -]{3,20}$/;
const RAID_IDS = Object.keys(RAW);
const FONCTIONS = ['tank', 'heal', 'dps'];
const CLASSES = {
  'Guerrier': ['Arms', 'Fury', 'Protection'],
  'Paladin': ['Holy', 'Protection', 'Retribution'],
  'Chasseur': ['Beast Mastery', 'Marksmanship', 'Survival'],
  'Voleur': ['Assassination', 'Combat', 'Subtlety'],
  'Prêtre': ['Discipline', 'Holy', 'Shadow'],
  'Chaman': ['Elemental', 'Enhancement', 'Restoration'],
  'Mage': ['Arcane', 'Fire', 'Frost'],
  'Démoniste': ['Affliction', 'Demonology', 'Destruction'],
  'Druide': ['Balance', 'Feral', 'Guardian', 'Restoration'],
};

// "Nom (Slot); Autre (Slot)" -> [{ nom, slot }]
function parseLoot(s) {
  return s.split('; ').map(x => {
    const m = x.match(/^(.*) \(([^)]*)\)$/);
    return m ? { nom: m[1], slot: m[2] } : { nom: x, slot: '' };
  });
}

const wrap = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(err => {
    console.error(err);
    res.status(500).json({ error: 'Erreur serveur.' });
  });

const requireUser = (req, res, next) =>
  req.session.user ? next() : res.status(401).json({ error: 'Connecte-toi d\'abord.' });
const requireMember = (req, res, next) =>
  (req.session.user && req.session.user.role === 'member')
    ? next()
    : res.status(403).json({ error: 'Réservé aux membres de la guilde.' });
const requireOfficer = (req, res, next) =>
  req.session.officer ? next() : res.status(401).json({ error: 'Accès officier requis.' });

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

app.set('trust proxy', 1);
app.use(express.json());
app.use(session({
  store: new pgSession({ pool, createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || 'dev-only-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: !!process.env.DYNO,
    maxAge: 30 * 24 * 60 * 60 * 1000,
  },
}));

// ---------- Fichiers ----------
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.get('/logo.png', (req, res) => res.sendFile(path.join(__dirname, 'logo.png')));
app.get('/barrow-deeps.jpg', (req, res) => res.sendFile(path.join(__dirname, 'barrow-deeps.jpg')));
app.get('/dps.jpg', (req, res) => res.sendFile(path.join(__dirname, 'dps.jpg')));
app.get('/pp.jpg', (req, res) => res.sendFile(path.join(__dirname, 'pp.jpg'), err => { if (err) res.status(404).end(); }));
app.get('/tank.jpg', (req, res) => res.sendFile(path.join(__dirname, 'tank.jpg')));
app.get('/heal.jpg', (req, res) => res.sendFile(path.join(__dirname, 'heal.jpg')));
app.get('/onyxia.jpg', (req, res) => res.sendFile(path.join(__dirname, 'onyxia.jpg')));
app.get('/hyjal-summit.jpg', (req, res) => res.sendFile(path.join(__dirname, 'hyjal-summit.jpg')));
app.get('/boss/:file', (req, res) => res.sendFile(path.join(__dirname, 'boss', path.basename(req.params.file)), err => { if (err) res.status(404).end(); }));
app.get('/api/health', (req, res) => res.json({ ok: true, name: 'S.P.A' }));

// ---------- Comptes ----------
app.post('/api/register', wrap(async (req, res) => {
  const pseudo = String(req.body.pseudo || '').trim();
  const password = String(req.body.password || '');
  const pickup = req.body.pickup === true;
  if (!PSEUDO_RE.test(pseudo)) {
    return res.status(400).json({ error: 'Pseudo : 3 à 20 caractères (lettres, chiffres, espace, _ ou -).' });
  }
  if (password.length < 8) {
    return res.status(400).json({ error: 'Mot de passe : au moins 8 caractères.' });
  }
  const hash = await bcrypt.hash(password, 12);
  const expires = pickup ? new Date(Date.now() + PICKUP_DAYS * 24 * 3600 * 1000) : null;
  try {
    const { rows } = await pool.query(
      'INSERT INTO users (pseudo, password_hash, is_pickup, expires_at) VALUES ($1, $2, $3, $4) RETURNING id, pseudo, is_pickup',
      [pseudo, hash, pickup, expires]
    );
    const u = rows[0];
    req.session.user = { id: u.id, pseudo: u.pseudo, role: u.is_pickup ? 'pickup' : 'member' };
    res.status(201).json(req.session.user);
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Ce pseudo est déjà pris.' });
    throw err;
  }
}));

app.post('/api/login', wrap(async (req, res) => {
  const pseudo = String(req.body.pseudo || '').trim();
  const password = String(req.body.password || '');
  const { rows } = await pool.query(
    'SELECT id, pseudo, password_hash, is_pickup, expires_at FROM users WHERE pseudo = $1',
    [pseudo]
  );
  const u = rows[0];
  const ok = u && await bcrypt.compare(password, u.password_hash);
  if (!ok) return res.status(401).json({ error: 'Pseudo ou mot de passe incorrect.' });
  if (u.is_pickup && u.expires_at && new Date(u.expires_at) < new Date()) {
    return res.status(401).json({ error: 'Ce profil Pick-up a expiré.' });
  }
  req.session.user = { id: u.id, pseudo: u.pseudo, role: u.is_pickup ? 'pickup' : 'member' };
  res.json(req.session.user);
}));

app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.get('/api/me', requireUser, (req, res) => res.json(req.session.user));

// ---------- Profil ----------
app.get('/api/classes', (req, res) => res.json(CLASSES));

app.get('/api/profile', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(
    'SELECT char_name, fonction, classe, spec FROM users WHERE id = $1',
    [req.session.user.id]
  );
  res.json(rows[0] || {});
}));

app.put('/api/profile', requireUser, wrap(async (req, res) => {
  const char_name = String(req.body.char_name || '').trim().slice(0, 30);
  const fonction = req.body.fonction || null;
  const classe = req.body.classe || null;
  const spec = req.body.spec || null;
  if (!char_name) return res.status(400).json({ error: 'Nom du personnage requis.' });
  if (fonction && !FONCTIONS.includes(fonction)) return res.status(400).json({ error: 'Rôle invalide.' });
  if (classe && !CLASSES[classe]) return res.status(400).json({ error: 'Classe invalide.' });
  if (spec && (!classe || !CLASSES[classe].includes(spec))) {
    return res.status(400).json({ error: 'Spécialisation invalide.' });
  }
  await pool.query(
    'UPDATE users SET char_name = $1, fonction = $2, classe = $3, spec = $4 WHERE id = $5',
    [char_name, fonction, classe, spec, req.session.user.id]
  );
  res.json({ ok: true });
}));

// ---------- Raids et dates ----------
app.get('/api/raids', requireUser, (req, res) => {
  res.json(RAID_IDS.map(id => ({
    id,
    name: RAW[id].name,
    size: RAW[id].size,
    info: RAW[id].info,
    bosses: RAW[id].bosses.map(([name, loot]) => ({ name, loot: parseLoot(loot) })),
  })));
});

const DATE_SQL = `
  SELECT d.id, d.raid_id, to_char(d.date, 'YYYY-MM-DD') AS date, d.heure, d.note,
    (SELECT COUNT(*)::int FROM signups s WHERE s.raid_date_id = d.id AND s.status = 'inscrit') AS inscrits,
    (SELECT COUNT(*)::int FROM absences a WHERE a.raid_date_id = d.id) AS absents
  FROM raid_dates d`;

app.get('/api/raid-dates', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(DATE_SQL + ' WHERE d.date >= CURRENT_DATE ORDER BY d.date, d.heure');
  res.json(rows.map(r => ({ ...r, raid_name: RAW[r.raid_id] ? RAW[r.raid_id].name : r.raid_id })));
}));

app.get('/api/raid-dates/:id/signups', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.id AS user_id, u.pseudo, u.char_name, u.fonction, u.classe, u.spec, u.is_pickup, s.status,
      (SELECT array_agg(sr.item ORDER BY sr.created_at) FROM sr
        WHERE sr.user_id = s.user_id AND sr.raid_date_id = s.raid_date_id) AS sr_items
    FROM signups s JOIN users u ON u.id = s.user_id
    WHERE s.raid_date_id = $1 ORDER BY s.created_at`, [req.params.id]);
  res.json(rows);
}));

app.post('/api/raid-dates/:id/signup', requireUser, wrap(async (req, res) => {
  const status = req.body.status === 'peut-etre' ? 'peut-etre' : 'inscrit';
  await pool.query(`
    INSERT INTO signups (user_id, raid_date_id, status) VALUES ($1, $2, $3)
    ON CONFLICT (user_id, raid_date_id) DO UPDATE SET status = EXCLUDED.status`,
    [req.session.user.id, req.params.id, status]);
  res.json({ ok: true });
}));

app.delete('/api/raid-dates/:id/signup', requireUser, wrap(async (req, res) => {
  await pool.query('DELETE FROM signups WHERE user_id = $1 AND raid_date_id = $2', [req.session.user.id, req.params.id]);
  res.json({ ok: true });
}));

app.post('/api/raid-dates/:id/absence', requireMember, wrap(async (req, res) => {
  const reason = String(req.body.reason || '').trim().slice(0, 100) || 'non précisé';
  await pool.query(`
    INSERT INTO absences (user_id, raid_date_id, reason) VALUES ($1, $2, $3)
    ON CONFLICT (user_id, raid_date_id) DO UPDATE SET reason = EXCLUDED.reason`,
    [req.session.user.id, req.params.id, reason]);
  res.json({ ok: true });
}));

app.get('/api/raid-dates/:id/absences', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.pseudo, u.char_name, a.reason
    FROM absences a JOIN users u ON u.id = a.user_id
    WHERE a.raid_date_id = $1`, [req.params.id]);
  res.json(rows);
}));

// ---------- Soft Reserve ----------
app.get('/api/raid-dates/:id/sr', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT sr.id, sr.user_id, sr.boss, sr.item, sr.slot, u.char_name, u.pseudo
    FROM sr JOIN users u ON u.id = sr.user_id
    WHERE sr.raid_date_id = $1`, [req.params.id]);
  res.json(rows);
}));

app.get('/api/sr', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT sr.id, sr.raid_date_id, sr.raid_id, sr.boss, sr.item, sr.slot
    FROM sr WHERE sr.user_id = $1 ORDER BY sr.created_at`, [req.session.user.id]);
  res.json(rows);
}));

app.post('/api/sr', requireUser, wrap(async (req, res) => {
  const { raid_date_id, raid_id, boss, item, slot } = req.body;
  if (!RAID_IDS.includes(raid_id)) return res.status(400).json({ error: 'Raid inconnu.' });
  if (!boss || !item) return res.status(400).json({ error: 'Objet invalide.' });
  const { rows: dr } = await pool.query('SELECT raid_id FROM raid_dates WHERE id = $1', [raid_date_id]);
  if (!dr[0] || dr[0].raid_id !== raid_id) {
    return res.status(400).json({ error: 'Cette date ne correspond pas à ce raid.' });
  }
  const uid = req.session.user.id;
  const { rows: count } = await pool.query(
    'SELECT COUNT(*)::int AS n FROM sr WHERE user_id = $1 AND raid_date_id = $2', [uid, raid_date_id]);
  if (count[0].n >= SR_LIMIT) {
    return res.status(409).json({ error: `Limite de ${SR_LIMIT} SR par raid atteinte.` });
  }
  await pool.query(`
    INSERT INTO sr (user_id, raid_date_id, raid_id, boss, item, slot) VALUES ($1, $2, $3, $4, $5, $6)
    ON CONFLICT (user_id, raid_date_id, boss, item) DO NOTHING`,
    [uid, raid_date_id, raid_id, String(boss).slice(0, 100), String(item).slice(0, 150), String(slot || '').slice(0, 60)]);
  res.status(201).json({ ok: true });
}));

app.delete('/api/sr/:id', requireUser, wrap(async (req, res) => {
  await pool.query('DELETE FROM sr WHERE id = $1 AND user_id = $2', [req.params.id, req.session.user.id]);
  res.json({ ok: true });
}));

// ---------- Roster ----------
app.get('/api/roster', requireUser, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT pseudo, char_name, fonction, classe, spec, is_pickup, expires_at
    FROM users ORDER BY char_name NULLS LAST, pseudo`);
  res.json(rows);
}));

// ---------- Espace officier ----------
app.post('/api/admin/login', (req, res) => {
  const expected = process.env.ADMIN_PASSWORD;
  if (!expected) return res.status(500).json({ error: 'ADMIN_PASSWORD non configuré sur le serveur.' });
  if (!safeEqual(String(req.body.password || ''), expected)) {
    return res.status(401).json({ error: 'Mot de passe officier incorrect.' });
  }
  req.session.officer = true;
  res.json({ ok: true });
});

app.post('/api/admin/logout', (req, res) => {
  req.session.officer = false;
  res.json({ ok: true });
});

app.get('/api/admin/check', requireOfficer, (req, res) => res.json({ ok: true }));

app.post('/api/admin/raid-dates', requireOfficer, wrap(async (req, res) => {
  const raid_id = req.body.raid_id;
  const date = String(req.body.date || '');
  const heure = String(req.body.heure || '').slice(0, 20);
  const note = String(req.body.note || '').slice(0, 120);
  if (!RAID_IDS.includes(raid_id)) return res.status(400).json({ error: 'Raid inconnu.' });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return res.status(400).json({ error: 'Date invalide.' });
  await pool.query(
    'INSERT INTO raid_dates (raid_id, date, heure, note) VALUES ($1, $2, $3, $4)',
    [raid_id, date, heure, note]);
  res.status(201).json({ ok: true });
}));

app.delete('/api/admin/raid-dates/:id', requireOfficer, wrap(async (req, res) => {
  await pool.query('DELETE FROM raid_dates WHERE id = $1', [req.params.id]);
  res.json({ ok: true });
}));

app.put('/api/admin/raid-dates/:id', requireOfficer, wrap(async (req, res) => {
  const heure = String(req.body.heure || '').slice(0, 20);
  await pool.query('UPDATE raid_dates SET heure = $1 WHERE id = $2', [heure, req.params.id]);
  res.json({ ok: true });
}));

app.delete('/api/admin/signups', requireOfficer, wrap(async (req, res) => {
  await pool.query('DELETE FROM signups');
  res.json({ ok: true });
}));

app.get('/api/admin/absences', requireOfficer, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT u.pseudo, u.char_name, a.reason, d.raid_id, to_char(d.date, 'YYYY-MM-DD') AS date
    FROM absences a
    JOIN users u ON u.id = a.user_id
    JOIN raid_dates d ON d.id = a.raid_date_id
    WHERE d.date >= CURRENT_DATE ORDER BY d.date`);
  res.json(rows.map(r => ({ ...r, raid_name: RAW[r.raid_id] ? RAW[r.raid_id].name : r.raid_id })));
}));

app.get('/api/admin/recap', requireOfficer, wrap(async (req, res) => {
  const { rows } = await pool.query(`
    SELECT d.id AS raid_date_id, d.raid_id, to_char(d.date, 'YYYY-MM-DD') AS date, d.heure,
           u.pseudo, u.char_name, sr.boss, sr.item, sr.slot
    FROM sr
    JOIN users u ON u.id = sr.user_id
    JOIN raid_dates d ON d.id = sr.raid_date_id
    ORDER BY d.date, u.char_name NULLS LAST, u.pseudo`);
  res.json(rows.map(r => ({ ...r, raid_name: RAW[r.raid_id] ? RAW[r.raid_id].name : r.raid_id })));
}));

// ---------- Démarrage ----------
async function start() {
  await init();
  // Anciennes spés en français -> noms anglais
  const SPEC_FR_EN = { 'Armes':'Arms','Fureur':'Fury','Sacré':'Holy','Châtiment':'Retribution','Maîtrise des bêtes':'Beast Mastery','Précision':'Marksmanship','Survie':'Survival','Assassinat':'Assassination','Finesse':'Subtlety','Ombre':'Shadow','Élémentaire':'Elemental','Amélioration':'Enhancement','Restauration':'Restoration','Arcanes':'Arcane','Feu':'Fire','Givre':'Frost','Démonologie':'Demonology','Équilibre':'Balance','Farouche':'Feral','Gardien':'Guardian' };
  for (const [fr, en] of Object.entries(SPEC_FR_EN)) {
    await pool.query('UPDATE users SET spec = $2 WHERE spec = $1', [fr, en]);
  }
  const removed = await purgeExpiredPickups();
  if (removed) console.log(`${removed} profil(s) Pick-up supprimé(s).`);
  setInterval(() => {
    purgeExpiredPickups().catch(err => console.error('Purge Pick-up :', err));
  }, 60 * 60 * 1000);
  app.listen(PORT, () => console.log(`S.P.A écoute sur le port ${PORT}`));
}

start().catch(err => {
  console.error('Échec du démarrage :', err);
  process.exit(1);
});
