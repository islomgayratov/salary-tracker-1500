const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { createClient } = require("@libsql/client");

const ROOT_DIR = __dirname;

// Загрузка переменных из .env (если файл существует)
function loadEnvFile(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eqIndex = trimmed.indexOf("=");
    if (eqIndex === -1) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    let value = trimmed.slice(eqIndex + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = value;
    }
  }
}

loadEnvFile(path.join(ROOT_DIR, ".env"));

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = path.join(ROOT_DIR, "data");
const LOCAL_DB_PATH = path.join(DATA_DIR, "finance.db");

const tursoUrl = process.env.TURSO_DATABASE_URL?.trim();
const tursoToken = process.env.TURSO_AUTH_TOKEN?.trim();
const isTurso = Boolean(tursoUrl);

if (!isTurso) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const db = createClient(
  isTurso
    ? { url: tursoUrl, authToken: tursoToken }
    : { url: `file:${LOCAL_DB_PATH}` }
);

async function ensureColumn(tableName, columnName, columnDef) {
  const info = await db.execute(`PRAGMA table_info(${tableName})`);
  const exists = info.rows.some((r) => String(r.name).toLowerCase() === columnName.toLowerCase());
  if (!exists) {
    await db.execute(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${columnDef}`);
  }
}

async function initDb() {
  await db.executeMultiple(`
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
  `);

  // Безопасная миграция для существующих таблиц без userId
  await ensureColumn("operations", "userId", "TEXT");
  await ensureColumn("views", "userId", "TEXT");
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".ico": "image/x-icon",
};

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  const parts = String(storedHash || "").split(":");
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const keyBuf = Buffer.from(keyHex, "hex");
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  const cookies = {};
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    cookies[k] = decodeURIComponent(v);
  }
  return cookies;
}

function buildSessionCookie(token, maxAgeSec = 60 * 60 * 24 * 30) {
  return `sid=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

function clearSessionCookie() {
  return "sid=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0";
}

async function createSession(userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const now = new Date();
  const expires = new Date(now.getTime() + 1000 * 60 * 60 * 24 * 30);
  await db.execute({
    sql: "INSERT INTO sessions (token, userId, createdAt, expiresAt) VALUES (?, ?, ?, ?)",
    args: [token, userId, now.toISOString(), expires.toISOString()],
  });
  return token;
}

async function getAuthenticatedUser(req) {
  const cookies = parseCookies(req);
  const token = cookies.sid;
  if (!token) return null;

  const res = await db.execute({
    sql: `SELECT u.id, u.email, u.name, s.expiresAt
          FROM sessions s
          JOIN users u ON u.id = s.userId
          WHERE s.token = ?`,
    args: [token],
  });

  const row = res.rows[0];
  if (!row) return null;

  if (new Date(row.expiresAt).getTime() <= Date.now()) {
    await db.execute({ sql: "DELETE FROM sessions WHERE token = ?", args: [token] });
    return null;
  }

  return {
    id: String(row.id),
    email: String(row.email),
    name: String(row.name),
    token,
  };
}

async function getStateFromDb(userId) {
  const opsRes = await db.execute({
    sql: "SELECT id, type, amountMinor, category, date, comment, createdAt, updatedAt FROM operations WHERE userId = ? ORDER BY date DESC, createdAt DESC",
    args: [userId],
  });
  const viewsRes = await db.execute({
    sql: "SELECT id, name, filters FROM views WHERE userId = ?",
    args: [userId],
  });
  const settingsRes = await db.execute({
    sql: "SELECT value FROM settings WHERE key = ?",
    args: [`app:${userId}`],
  });

  const operations = opsRes.rows.map((row) => ({
    id: row.id,
    type: row.type,
    amountMinor: Number(row.amountMinor),
    category: row.category,
    date: row.date,
    comment: row.comment || "",
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  }));

  const views = viewsRes.rows.map((row) => ({
    id: row.id,
    name: row.name,
    filters: JSON.parse(row.filters),
  }));

  const settings = settingsRes.rows[0] ? JSON.parse(settingsRes.rows[0].value) : null;

  return { operations, views, settings };
}

async function saveStateToDb(userId, { operations, views, settings }) {
  const statements = [];

  if (Array.isArray(operations)) {
    statements.push({
      sql: "DELETE FROM operations WHERE userId = ?",
      args: [userId],
    });
    for (const op of operations) {
      statements.push({
        sql: "INSERT INTO operations (id, userId, type, amountMinor, category, date, comment, createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        args: [
          String(op.id),
          userId,
          String(op.type),
          Number(op.amountMinor),
          String(op.category),
          String(op.date),
          String(op.comment || ""),
          op.createdAt || null,
          op.updatedAt || null,
        ],
      });
    }
  }

  if (Array.isArray(views)) {
    statements.push({
      sql: "DELETE FROM views WHERE userId = ?",
      args: [userId],
    });
    for (const v of views) {
      statements.push({
        sql: "INSERT INTO views (id, userId, name, filters) VALUES (?, ?, ?, ?)",
        args: [String(v.id), userId, String(v.name), JSON.stringify(v.filters || {})],
      });
    }
  }

  if (settings && typeof settings === "object") {
    statements.push({
      sql: "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
      args: [`app:${userId}`, JSON.stringify(settings)],
    });
  }

  if (statements.length > 0) {
    await db.batch(statements, "write");
  }
}

let dbReadyPromise = null;
function ensureDbReady() {
  if (!dbReadyPromise) {
    dbReadyPromise = initDb().catch((err) => {
      dbReadyPromise = null;
      throw err;
    });
  }
  return dbReadyPromise;
}

async function handleRequest(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;

  try {
    if (pathname.startsWith("/api/")) {
      await ensureDbReady();
    }

    // Health check
    if (pathname === "/api/health" && req.method === "GET") {
      const countRes = await db.execute("SELECT COUNT(*) AS cnt FROM operations");
      const usersRes = await db.execute("SELECT COUNT(*) AS cnt FROM users");
      return sendJson(res, 200, {
        ok: true,
        db: isTurso ? "turso" : "sqlite-local",
        operationsCount: Number(countRes.rows[0]?.cnt || 0),
        usersCount: Number(usersRes.rows[0]?.cnt || 0),
      });
    }

    // Auth endpoints
    if (pathname === "/api/auth/register" && req.method === "POST") {
      const body = await readJsonBody(req);
      const name = String(body.name || "").trim();
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      if (!name || name.length < 2) {
        return sendJson(res, 400, { ok: false, error: "Введите имя (минимум 2 символа)" });
      }
      if (!email || !email.includes("@")) {
        return sendJson(res, 400, { ok: false, error: "Введите корректный email" });
      }
      if (password.length < 6) {
        return sendJson(res, 400, { ok: false, error: "Пароль должен быть не короче 6 символов" });
      }

      const existing = await db.execute({
        sql: "SELECT id FROM users WHERE email = ?",
        args: [email],
      });
      if (existing.rows.length > 0) {
        return sendJson(res, 409, { ok: false, error: "Пользователь с таким email уже зарегистрирован" });
      }

      const userId = crypto.randomUUID();
      const passwordHash = hashPassword(password);
      const createdAt = new Date().toISOString();

      await db.execute({
        sql: "INSERT INTO users (id, email, name, passwordHash, createdAt) VALUES (?, ?, ?, ?, ?)",
        args: [userId, email, name, passwordHash, createdAt],
      });

      const token = await createSession(userId);
      return sendJson(
        res,
        201,
        { ok: true, user: { id: userId, name, email } },
        { "Set-Cookie": buildSessionCookie(token) }
      );
    }

    if (pathname === "/api/auth/login" && req.method === "POST") {
      const body = await readJsonBody(req);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");

      const userRes = await db.execute({
        sql: "SELECT id, email, name, passwordHash FROM users WHERE email = ?",
        args: [email],
      });
      const user = userRes.rows[0];

      if (!user || !verifyPassword(password, user.passwordHash)) {
        return sendJson(res, 401, { ok: false, error: "Неверный email или пароль" });
      }

      const token = await createSession(String(user.id));
      return sendJson(
        res,
        200,
        { ok: true, user: { id: String(user.id), name: String(user.name), email: String(user.email) } },
        { "Set-Cookie": buildSessionCookie(token) }
      );
    }

    if (pathname === "/api/auth/logout" && req.method === "POST") {
      const cookies = parseCookies(req);
      if (cookies.sid) {
        await db.execute({ sql: "DELETE FROM sessions WHERE token = ?", args: [cookies.sid] });
      }
      return sendJson(res, 200, { ok: true }, { "Set-Cookie": clearSessionCookie() });
    }

    if (pathname === "/api/auth/me" && req.method === "GET") {
      const user = await getAuthenticatedUser(req);
      if (!user) {
        return sendJson(res, 401, { authenticated: false });
      }
      return sendJson(res, 200, {
        authenticated: true,
        user: { id: user.id, name: user.name, email: user.email },
      });
    }

    // Protected data endpoints
    if (pathname.startsWith("/api/")) {
      const user = await getAuthenticatedUser(req);
      if (!user) {
        return sendJson(res, 401, { ok: false, error: "Требуется авторизация" });
      }

      if (pathname === "/api/state" && req.method === "GET") {
        return sendJson(res, 200, await getStateFromDb(user.id));
      }

      if (pathname === "/api/state" && req.method === "PUT") {
        const body = await readJsonBody(req);
        await saveStateToDb(user.id, body);
        return sendJson(res, 200, { ok: true });
      }

      if (pathname === "/api/operations" && req.method === "POST") {
        const op = await readJsonBody(req);
        await db.execute({
          sql: "INSERT INTO operations (id, userId, type, amountMinor, category, date, comment, createdAt, updatedAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
          args: [
            String(op.id),
            user.id,
            String(op.type),
            Number(op.amountMinor),
            String(op.category),
            String(op.date),
            String(op.comment || ""),
            op.createdAt || null,
            op.updatedAt || null,
          ],
        });
        return sendJson(res, 201, { ok: true, operation: op });
      }

      if (pathname.startsWith("/api/operations/") && req.method === "DELETE") {
        const id = decodeURIComponent(pathname.slice("/api/operations/".length));
        await db.execute({
          sql: "DELETE FROM operations WHERE id = ? AND userId = ?",
          args: [id, user.id],
        });
        return sendJson(res, 200, { ok: true });
      }

      return sendJson(res, 404, { ok: false, error: "API route not found" });
    }

    // Статические файлы
    const reqPath = pathname === "/" ? "/index.html" : pathname;
    const safePath = path.normalize(reqPath).replace(/^(\.\.[/\\])+/, "");
    const filePath = path.join(ROOT_DIR, safePath);

    if (!filePath.startsWith(ROOT_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not Found");
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    const content = fs.readFileSync(filePath);
    res.writeHead(200, { "Content-Type": contentType });
    return res.end(content);
  } catch (err) {
    console.error("Server error:", err);
    return sendJson(res, 500, { ok: false, error: err.message });
  }
}

module.exports = handleRequest;

if (require.main === module) {
  ensureDbReady()
    .then(() => {
      const server = http.createServer(handleRequest);
      server.listen(PORT, () => {
        console.log(`Server running at http://localhost:${PORT}`);
        console.log(
          isTurso
            ? `Database: Turso (${tursoUrl})`
            : `Database: local SQLite (${LOCAL_DB_PATH})`
        );
      });
    })
    .catch((err) => {
      console.error("Failed to initialize database:", err);
      process.exit(1);
    });
}
