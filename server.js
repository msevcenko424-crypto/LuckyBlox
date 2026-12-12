"use strict";

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(DATA_DIR, { recursive: true });

const adminUsername = (process.env.ADMIN_USERNAME || "LuckyBlox").trim();
const adminPassword = process.env.ADMIN_PASSWORD;
const sessionSecret = process.env.SESSION_SECRET;

if (!adminPassword || adminPassword.length < 12) {
  console.error("Missing/weak ADMIN_PASSWORD. Set a unique password (12+ chars) in Render Environment.");
  process.exit(1);
}
if (!sessionSecret || sessionSecret.length < 32) {
  console.error("Missing/weak SESSION_SECRET. Set a random secret (32+ chars) in Render Environment.");
  process.exit(1);
}

const db = new Database(path.join(DATA_DIR, "luckyblox.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT '',
    avatar TEXT NOT NULL DEFAULT '🍀',
    role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
    banned INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    sess TEXT NOT NULL,
    expired INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_expired ON sessions(expired);
`);

class SQLiteSessionStore extends session.Store {
  constructor(database) {
    super();
    this.db = database;
    this.getStmt = database.prepare("SELECT sess, expired FROM sessions WHERE sid = ?");
    this.setStmt = database.prepare("INSERT INTO sessions (sid, sess, expired) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess, expired=excluded.expired");
    this.destroyStmt = database.prepare("DELETE FROM sessions WHERE sid = ?");
    this.touchStmt = database.prepare("UPDATE sessions SET expired = ? WHERE sid = ?");
  }
  get(sid, callback) {
    try {
      const row = this.getStmt.get(sid);
      if (!row) return callback(null, null);
      if (row.expired <= Date.now()) {
        this.destroyStmt.run(sid);
        return callback(null, null);
      }
      callback(null, JSON.parse(row.sess));
    } catch (err) { callback(err); }
  }
  set(sid, sess, callback = () => {}) {
    try {
      const expires = sess.cookie && sess.cookie.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 86400000;
      this.setStmt.run(sid, JSON.stringify(sess), expires);
      callback(null);
    } catch (err) { callback(err); }
  }
  destroy(sid, callback = () => {}) {
    try { this.destroyStmt.run(sid); callback(null); }
    catch (err) { callback(err); }
  }
  touch(sid, sess, callback = () => {}) {
    try {
      const expires = sess.cookie && sess.cookie.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 86400000;
      this.touchStmt.run(expires, sid);
      callback(null);
    } catch (err) { callback(err); }
  }
}

const existingAdmin = db.prepare("SELECT id FROM users WHERE username = ?").get(adminUsername);
const adminHash = bcrypt.hashSync(adminPassword, 12);
if (existingAdmin) {
  db.prepare("UPDATE users SET password_hash = ?, role = 'admin', banned = 0 WHERE username = ?")
    .run(adminHash, adminUsername);
} else {
  db.prepare("INSERT INTO users (username, password_hash, display_name, role) VALUES (?, ?, ?, 'admin')")
    .run(adminUsername, adminHash, adminUsername);
}

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      scriptSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: []
    }
  }
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  name: "luckyblox.sid",
  secret: sessionSecret,
  store: new SQLiteSessionStore(db),
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

// Session-bound CSRF token. All state-changing API requests must send it.
app.use((req, res, next) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  next();
});
app.get("/api/csrf", (req, res) => res.json({ token: req.session.csrfToken }));

function csrfProtection(req, res, next) {
  const supplied = req.get("x-csrf-token") || "";
  const expected = req.session.csrfToken || "";
  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: "Проверка безопасности не пройдена. Обновите страницу." });
  }
  next();
}
app.use("/api", (req, res, next) => {
  if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return csrfProtection(req, res, next);
  next();
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Слишком много попыток. Попробуйте позже." }
});
app.use("/api/auth", authLimiter);

const AVATARS = ["🍀", "😀", "😎", "🐱", "🐼", "🐸", "🦊", "🐧", "🤖", "👾", "⭐", "🚀"];
const USERNAME_RE = /^[a-zA-Z0-9_]{3,20}$/;

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.display_name,
    bio: user.bio,
    avatar: user.avatar,
    role: user.role,
    createdAt: user.created_at
  };
}
function getUserById(id) {
  return db.prepare("SELECT * FROM users WHERE id = ?").get(id);
}
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Сначала войдите в аккаунт." });
  const user = getUserById(req.session.userId);
  if (!user || user.banned) {
    req.session.destroy(() => {});
    return res.status(401).json({ error: "Аккаунт недоступен." });
  }
  req.user = user;
  next();
}
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "admin") return res.status(403).json({ error: "Недостаточно прав." });
  next();
}

app.post("/api/auth/register", (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({ error: "Username: 3–20 символов, латиница, цифры и _." });
  }
  if (password.length < 10 || password.length > 128) {
    return res.status(400).json({ error: "Пароль должен содержать от 10 до 128 символов." });
  }
  const exists = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
  if (exists) return res.status(409).json({ error: "Такой username уже занят." });

  const hash = bcrypt.hashSync(password, 12);
  const result = db.prepare(
    "INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)"
  ).run(username, hash, username);
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Не удалось создать сессию." });
    req.session.userId = Number(result.lastInsertRowid);
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
    const user = getUserById(req.session.userId);
    res.json({ user: publicUser(user), csrfToken: req.session.csrfToken });
  });
});

app.post("/api/auth/login", (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: "Неверный username или пароль." });
  }
  if (user.banned) return res.status(403).json({ error: "Этот аккаунт заблокирован." });

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Не удалось создать сессию." });
    req.session.userId = user.id;
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
    res.json({ user: publicUser(user), csrfToken: req.session.csrfToken });
  });
});

app.post("/api/auth/logout", requireAuth, (req, res) => {
  req.session.destroy(err => {
    if (err) return res.status(500).json({ error: "Не удалось выйти." });
    res.clearCookie("luckyblox.sid", { httpOnly: true, sameSite: "strict", secure: process.env.NODE_ENV === "production" });
    res.json({ ok: true });
  });
});

app.get("/api/me", (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  const user = getUserById(req.session.userId);
  if (!user || user.banned) return res.json({ user: null });
  res.json({ user: publicUser(user) });
});

app.patch("/api/profile", requireAuth, (req, res) => {
  const displayName = String(req.body.displayName || "").trim();
  const bio = String(req.body.bio || "").trim();
  const avatar = String(req.body.avatar || "");
  if (displayName.length < 1 || displayName.length > 24) {
    return res.status(400).json({ error: "Отображаемое имя: 1–24 символа." });
  }
  if (bio.length > 160) return res.status(400).json({ error: "Описание: максимум 160 символов." });
  if (!AVATARS.includes(avatar)) return res.status(400).json({ error: "Недопустимый аватар." });

  db.prepare("UPDATE users SET display_name = ?, bio = ?, avatar = ? WHERE id = ?")
    .run(displayName, bio, avatar, req.user.id);
  res.json({ user: publicUser(getUserById(req.user.id)) });
});

app.get("/api/admin/users", requireAuth, requireAdmin, (req, res) => {
  const users = db.prepare(
    "SELECT id, username, display_name, role, banned, created_at FROM users ORDER BY id DESC LIMIT 200"
  ).all();
  res.json({ users });
});

app.patch("/api/admin/users/:id/ban", requireAuth, requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const banned = req.body.banned === true;
  if (!Number.isSafeInteger(id) || id < 1) return res.status(400).json({ error: "Некорректный ID." });
  if (id === req.user.id) return res.status(400).json({ error: "Нельзя заблокировать собственный аккаунт." });
  const target = getUserById(id);
  if (!target) return res.status(404).json({ error: "Пользователь не найден." });
  if (target.role === "admin") return res.status(403).json({ error: "Нельзя блокировать администратора." });
  db.prepare("UPDATE users SET banned = ? WHERE id = ?").run(banned ? 1 : 0, id);
  res.json({ ok: true });
});

app.get("/api/health", (req, res) => res.json({ status: "online", project: "LuckyBlox" }));
app.use(express.static(path.join(__dirname, "public")));
app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.listen(PORT, "0.0.0.0", () => {
  console.log(`LuckyBlox is running on port ${PORT}`);
});
