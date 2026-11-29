-- banco-completo.sql
-- Estrutura completa do banco "dogglot" (Cloudflare D1).
-- Execute no console do D1, um bloco por vez.
-- Se aparecer "duplicate column name" ou "already exists", a parte já existe: pule.

-- Tabelas (criação segura: não apaga nada existente)
CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tokens (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  expires INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS attempts (
  key TEXT NOT NULL,
  ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS xp_log (
  user_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  xp INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, day)
);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY
);

-- Colunas da tabela de usuários (ALTER não aceita IF NOT EXISTS: rode só as que faltarem)
ALTER TABLE users ADD COLUMN verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN plan TEXT NOT NULL DEFAULT 'free';
ALTER TABLE users ADD COLUMN pro_until TEXT;
ALTER TABLE users ADD COLUMN last_active TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN reminder_stage INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN trial_used INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN xp_seen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN league TEXT NOT NULL DEFAULT 'bronze';
ALTER TABLE users ADD COLUMN league_week TEXT NOT NULL DEFAULT '';

-- Só para contas criadas ANTES da confirmação por e-mail existir (rode uma vez, se precisar):
-- UPDATE users SET verified = 1;

-- Conferir a estrutura:
-- SELECT name FROM sqlite_master WHERE type='table';
-- PRAGMA table_info(users);
