-- Схема базы данных для Turso (libSQL) / SQLite
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  passwordHash TEXT NOT NULL,
  createdAt TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  userId TEXT NOT NULL,
  createdAt TEXT NOT NULL,
  expiresAt TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operations (
  id TEXT PRIMARY KEY,
  userId TEXT,
  type TEXT NOT NULL,
  amountMinor INTEGER NOT NULL,
  category TEXT NOT NULL,
  date TEXT NOT NULL,
  comment TEXT DEFAULT '',
  createdAt TEXT,
  updatedAt TEXT
);

CREATE TABLE IF NOT EXISTS views (
  id TEXT PRIMARY KEY,
  userId TEXT,
  name TEXT NOT NULL,
  filters TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
