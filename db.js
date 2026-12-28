// Connexion à la base Heroku Postgres et création des tables
const { Pool } = require('pg');

const connectionString = process.env.DATABASE_URL;
const isLocal = !connectionString || connectionString.includes('localhost');

const pool = new Pool({
  connectionString,
  // Heroku Postgres exige SSL depuis l'extérieur de son réseau
  ssl: isLocal ? false : { rejectUnauthorized: false },
});

async function init() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      pseudo TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      is_pickup BOOLEAN NOT NULL DEFAULT FALSE,
      expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
}

// Supprime les profils Pick-up dont la semaine est écoulée
async function purgeExpiredPickups() {
  const r = await pool.query(
    'DELETE FROM users WHERE is_pickup = TRUE AND expires_at < NOW()'
  );
  return r.rowCount;
}

module.exports = { pool, init, purgeExpiredPickups };
