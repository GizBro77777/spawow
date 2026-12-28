// Site de guilde S.P.A - premier lot (squelette de déploiement)
const path = require('path');
const express = require('express');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Vérification que le serveur tourne (utile sur Heroku)
app.get('/api/health', (req, res) => {
  res.json({ ok: true, name: 'S.P.A' });
});

app.listen(PORT, () => {
  console.log(`S.P.A écoute sur le port ${PORT}`);
});
