// Connexion à Heroku Postgres et création des tables
const { Pool } = require('pg');

const connectionString = process.env.DATABASE_URL;
const isLocal = !connectionString || connectionString.includes('localhost');

const pool = new Pool({
  connectionString,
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
    )`);
  // Colonnes du profil (ajoutées après le premier lot)
  await pool.query(`
    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS char_name TEXT,
      ADD COLUMN IF NOT EXISTS fonction TEXT,
      ADD COLUMN IF NOT EXISTS classe TEXT,
      ADD COLUMN IF NOT EXISTS spec TEXT`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS raid_dates (
      id SERIAL PRIMARY KEY,
      raid_id TEXT NOT NULL,
      date DATE NOT NULL,
      heure TEXT,
      note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS signups (
      id SERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      raid_date_id INT NOT NULL REFERENCES raid_dates(id) ON DELETE CASCADE,
      status TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id, raid_date_id)
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS absences (
      id SERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      raid_date_id INT NOT NULL REFERENCES raid_dates(id) ON DELETE CASCADE,
      reason TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id, raid_date_id)
    )`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS sr (
      id SERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      raid_date_id INT NOT NULL REFERENCES raid_dates(id) ON DELETE CASCADE,
      raid_id TEXT NOT NULL,
      boss TEXT NOT NULL,
      item TEXT NOT NULL,
      slot TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id, raid_date_id, boss, item)
    )`);
}

// Supprime les profils Pick-up dont la semaine est écoulée (et leurs données liées)
async function purgeExpiredPickups() {
  const r = await pool.query(
    'DELETE FROM users WHERE is_pickup = TRUE AND expires_at < NOW()'
  );
  return r.rowCount;
}

module.exports = { pool, init, purgeExpiredPickups };
