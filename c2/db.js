const Database = require('better-sqlite3');
const path = require('path');
const db = new Database(process.env.DB || path.join(__dirname, 'v4.db'));
db.pragma('journal_mode = WAL');
db.pragma('synchronous = NORMAL');
db.pragma('busy_timeout = 5000');

db.exec(`
CREATE TABLE IF NOT EXISTS tried(
  ip TEXT, port INTEGER, kind TEXT DEFAULT '-', token TEXT,
  ts INTEGER, source TEXT DEFAULT 'inet', pri INTEGER DEFAULT 0,
  trust INTEGER DEFAULT 50, banner TEXT DEFAULT '', fp TEXT DEFAULT '{}',
  verdict TEXT DEFAULT 'new', att INTEGER DEFAULT 0, next_try INTEGER DEFAULT 0,
  lease_owner TEXT, lease_until INTEGER DEFAULT 0,
  canary TEXT, canary_ip TEXT, canary_ts INTEGER, arch TEXT DEFAULT '',
  PRIMARY KEY(ip,port));
CREATE INDEX IF NOT EXISTS t_q ON tried(verdict,next_try,pri DESC);
CREATE INDEX IF NOT EXISTS t_tok ON tried(token);
CREATE TABLE IF NOT EXISTS bots(
  id INTEGER PRIMARY KEY, ip TEXT, arch TEXT, uname TEXT, pid INTEGER,
  token TEXT, trust INTEGER DEFAULT 50, cap INTEGER DEFAULT 0,
  first_seen INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS attacks(
  id INTEGER PRIMARY KEY, target TEXT, port INTEGER, method TEXT,
  duration INTEGER, threads INTEGER, pps INTEGER, sent INTEGER, started INTEGER);
CREATE TABLE IF NOT EXISTS cred(
  banner TEXT, vendor TEXT, user TEXT, pass TEXT, ok INTEGER, ts INTEGER,
  PRIMARY KEY(banner,user,pass));
CREATE TABLE IF NOT EXISTS arms(
  mod TEXT PRIMARY KEY, n INTEGER DEFAULT 0, w REAL DEFAULT 0, off INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ctl(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS metrics(
  mod TEXT, hour INTEGER, att INTEGER DEFAULT 0, cb INTEGER DEFAULT 0,
  PRIMARY KEY(mod,hour));
`);
module.exports = db;
