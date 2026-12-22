// Monuvias API — backend V2.2 : comptes, crédits, pass, e-mails Brevo et IA Gemini
// - Comptes e-mail/mot de passe (mot de passe haché, jeton JWT)
// - Crédits contrôlés côté serveur (3 offerts à l'inscription)
// - Réinitialisation du mot de passe par code à 6 chiffres envoyé via Brevo
// - /analyze : vraie analyse Gemini si GEMINI_API_KEY est configurée ;
//   repli démo uniquement si ALLOW_DEMO=true (tests / secours)
// - AUTH_REQUIRED=true : /analyze exigera un compte + crédit/pass valide

const http = require("http");
const crypto = require("crypto");

let pg = null;
let bcrypt = null;
let jwt = null;
try {
  pg = require("pg");
  bcrypt = require("bcryptjs");
  jwt = require("jsonwebtoken");
} catch (e) {
  console.error("Dépendances manquantes (pg/bcryptjs/jsonwebtoken) :", e.message);
}

const PORT = process.env.PORT || 3000;
const HOST = "0.0.0.0"; // obligatoire sur Railway
const VERSION = "0.2.2";
const ALLOW_DEMO = process.env.ALLOW_DEMO === "true";
const AUTH_REQUIRED = process.env.AUTH_REQUIRED === "true";
const ALLOW_MANUAL_PASSES = process.env.ALLOW_MANUAL_PASSES === "true";
const BREVO_API_KEY = process.env.BREVO_API_KEY || "";
const MAIL_FROM_EMAIL = process.env.MAIL_FROM_EMAIL || "";
const MAIL_FROM_NAME = process.env.MAIL_FROM_NAME || "Monuvias";
const RESET_CODE_TTL_MINUTES = Number.parseInt(process.env.RESET_CODE_TTL_MINUTES || "15", 10) || 15;
const RESET_MAX_ATTEMPTS = 5;
const AI_PROVIDER = (process.env.AI_PROVIDER || "gemini").toLowerCase();
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || "";
const GEMINI_MODEL = process.env.GEMINI_MODEL || "gemini-3.8-flash";
const GEMINI_TIMEOUT_MS =
  Number.parseInt(process.env.GEMINI_TIMEOUT_MS || "45000", 10) || 45000;
const AI_ENABLED = AI_PROVIDER === "gemini" && Boolean(GEMINI_API_KEY);

const JWT_SECRET =
  process.env.JWT_SECRET || crypto.randomBytes(32).toString("hex");
if (!process.env.JWT_SECRET) {
  console.warn("JWT_SECRET absent : secret éphémère (les sessions seront perdues à chaque redéploiement).");
}

const pool =
  pg && process.env.DATABASE_URL
    ? new pg.Pool({
        connectionString: process.env.DATABASE_URL,
        ssl:
          process.env.PGSSLMODE === "require"
            ? { rejectUnauthorized: false }
            : false,
      })
    : null;

const PASS_DURATIONS_DAYS = { day: 1, week: 7, month: 30 };
const SIGNUP_CREDITS = 3;
const resetRequestLog = new Map();

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    const MAX_BYTES = 15 * 1024 * 1024;
    req.on("data", (chunk) => {
      data += chunk;
      if (data.length > MAX_BYTES) {
        reject(Object.assign(new Error("Payload trop volumineux (max 15 Mo)"), { statusCode: 413 }));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (e) {
        reject(Object.assign(new Error("JSON invalide"), { statusCode: 400 }));
      }
    });
    req.on("error", reject);
  });
}

async function initDb() {
  if (!pool) {
    console.log("DATABASE_URL absent : mode sans base (démo uniquement).");
    return;
  }
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      email TEXT UNIQUE NOT NULL,
      display_name TEXT,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS wallets (
      user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      balance INT NOT NULL DEFAULT 3,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS passes (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      type TEXT NOT NULL DEFAULT 'manual',
      starts_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      expires_at TIMESTAMPTZ NOT NULL,
      source TEXT NOT NULL DEFAULT 'manual',
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS idx_passes_user_expires ON passes(user_id, expires_at DESC);
    CREATE TABLE IF NOT EXISTS credit_transactions (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      kind TEXT NOT NULL,
      delta INT NOT NULL,
      balance_after INT,
      reference TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE TABLE IF NOT EXISTS password_resets (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      email TEXT NOT NULL,
      code_hash TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      attempts INT NOT NULL DEFAULT 0,
      used_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS idx_password_resets_email_created
      ON password_resets(email, created_at DESC);
  `);
  console.log("Base de données Monuvias : tables prêtes.");
}

function requireDb() {
  if (!pool) {
    throw new HttpError(503, "DB_NOT_CONFIGURED", "Base de données non configurée sur le serveur.");
  }
}

function normalizeEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}

function validateCredentials(email, password) {
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(400, "INVALID_EMAIL", "Adresse e-mail invalide.");
  }
  if (typeof password !== "string" || password.length < 6) {
    throw new HttpError(400, "INVALID_PASSWORD", "Mot de passe trop court (6 caractères minimum).");
  }
}

function localized(language, french, english) {
  return language === "en" ? english : french;
}

function getClientIp(req) {
  const forwardedFor = req.headers["x-forwarded-for"];
  if (typeof forwardedFor === "string" && forwardedFor.trim()) {
    return forwardedFor.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "unknown";
}

function assertResetNotRateLimited(key, language) {
  const now = Date.now();
  const hourAgo = now - 60 * 60 * 1000;
  const timestamps = (resetRequestLog.get(key) || []).filter((ts) => ts > hourAgo);

  if (timestamps.length && now - timestamps[timestamps.length - 1] < 60 * 1000) {
    throw new HttpError(
      429,
      "RESET_RATE_LIMITED",
      localized(language, "Attends une minute avant de demander un nouveau code.", "Wait one minute before requesting a new code.")
    );
  }
  if (timestamps.length >= 3) {
    throw new HttpError(
      429,
      "RESET_RATE_LIMITED",
      localized(language, "Trop de demandes. Réessaie dans une heure.", "Too many requests. Try again in an hour.")
    );
  }

  timestamps.push(now);
  resetRequestLog.set(key, timestamps);

  if (resetRequestLog.size > 10000) {
    for (const [loggedKey, values] of resetRequestLog.entries()) {
      if (!values.some((ts) => ts > hourAgo)) resetRequestLog.delete(loggedKey);
    }
  }
}

function hashResetCode(email, code) {
  return crypto
    .createHash("sha256")
    .update(`${email}:${code}:${JWT_SECRET}`)
    .digest("hex");
}

function hashesEqual(leftHex, rightHex) {
  const left = Buffer.from(leftHex, "hex");
  const right = Buffer.from(rightHex, "hex");
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

async function sendResetEmailWithBrevo(email, code, language) {
  if (!BREVO_API_KEY || !MAIL_FROM_EMAIL) {
    throw new HttpError(
      503,
      "MAIL_NOT_CONFIGURED",
      localized(language, "Service e-mail non configuré.", "Email service is not configured.")
    );
  }

  const isEnglish = language === "en";
  const subject = isEnglish
    ? "Your Monuvias password reset code"
    : "Votre code de réinitialisation Monuvias";
  const textContent = isEnglish
    ? `Hello,\n\nYour Monuvias password reset code is: ${code}\n\nIt expires in ${RESET_CODE_TTL_MINUTES} minutes. If you did not request it, ignore this email.\n\nMonuvias team`
    : `Bonjour,\n\nVotre code de réinitialisation Monuvias est : ${code}\n\nIl expire dans ${RESET_CODE_TTL_MINUTES} minutes. Si vous n'êtes pas à l'origine de cette demande, ignorez cet e-mail.\n\nL'équipe Monuvias`;
  const safeCode = escapeHtml(code);
  const htmlContent = isEnglish
    ? `<p>Hello,</p><p>Your Monuvias password reset code is:</p><p style="font-size:28px;font-weight:700;letter-spacing:4px;">${safeCode}</p><p>It expires in ${RESET_CODE_TTL_MINUTES} minutes. If you did not request it, please ignore this email.</p><p>Monuvias team</p>`
    : `<p>Bonjour,</p><p>Votre code de réinitialisation Monuvias est :</p><p style="font-size:28px;font-weight:700;letter-spacing:4px;">${safeCode}</p><p>Il expire dans ${RESET_CODE_TTL_MINUTES} minutes. Si vous n'êtes pas à l'origine de cette demande, ignorez cet e-mail.</p><p>L'équipe Monuvias</p>`;

  const response = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: {
      "api-key": BREVO_API_KEY,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
    body: JSON.stringify({
      sender: { name: MAIL_FROM_NAME, email: MAIL_FROM_EMAIL },
      to: [{ email }],
      subject,
      textContent,
      htmlContent,
      tags: ["password-reset", "monuvias"],
    }),
    signal: AbortSignal.timeout(10000),
  });

  if (!response.ok) {
    const details = await response.text().catch(() => "");
    console.error(`Brevo a refusé l'e-mail (HTTP ${response.status}) : ${details.slice(0, 300)}`);
    throw new HttpError(
      502,
      "MAIL_SEND_FAILED",
      localized(language, "Impossible d'envoyer l'e-mail pour le moment.", "Unable to send the email right now.")
    );
  }
}

function signToken(user) {
  return jwt.sign({ sub: user.id, email: user.email }, JWT_SECRET, { expiresIn: "30d" });
}

function authenticate(req) {
  const header = req.headers.authorization || "";
  const [scheme, token] = header.split(" ");
  if (scheme !== "Bearer" || !token) {
    throw new HttpError(401, "UNAUTHORIZED", "Connexion requise (jeton manquant).");
  }
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    return { id: payload.sub, email: payload.email };
  } catch (e) {
    throw new HttpError(401, "INVALID_TOKEN", "Session invalide ou expirée. Reconnecte-toi.");
  }
}

async function getUserState(userId) {
  const walletRes = await pool.query("SELECT balance FROM wallets WHERE user_id = $1", [userId]);
  const balance = walletRes.rows.length ? walletRes.rows[0].balance : SIGNUP_CREDITS;
  const passRes = await pool.query(
    `SELECT type, expires_at FROM passes
     WHERE user_id = $1 AND expires_at > now()
     ORDER BY expires_at DESC LIMIT 1`,
    [userId]
  );
  const activePass = passRes.rows.length
    ? { type: passRes.rows[0].type, expiresAt: passRes.rows[0].expires_at }
    : null;
  return { balance, activePass };
}

async function chargeForAnalysis(userId) {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT INTO wallets (user_id, balance) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING",
      [userId, SIGNUP_CREDITS]
    );
    const walletRes = await client.query(
      "SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE",
      [userId]
    );
    let balance = walletRes.rows[0].balance;

    const passRes = await client.query(
      `SELECT type, expires_at FROM passes
       WHERE user_id = $1 AND expires_at > now()
       ORDER BY expires_at DESC LIMIT 1 FOR UPDATE`,
      [userId]
    );
    if (passRes.rows.length) {
      const passType = passRes.rows[0].type;
      await client.query(
        "INSERT INTO credit_transactions (user_id, kind, delta, balance_after, reference) VALUES ($1,'analyze_pass',0,$2,$3)",
        [userId, balance, `pass:${passType}`]
      );
      await client.query("COMMIT");
      return { charged: false, viaPass: passType, balance, activePass: { type: passType, expiresAt: passRes.rows[0].expires_at } };
    }

    if (balance <= 0) {
      await client.query("ROLLBACK");
      return { charged: false, insufficient: true, balance: 0, activePass: null };
    }

    balance -= 1;
    await client.query("UPDATE wallets SET balance = $2, updated_at = now() WHERE user_id = $1", [userId, balance]);
    await client.query(
      "INSERT INTO credit_transactions (user_id, kind, delta, balance_after, reference) VALUES ($1,'analyze',-1,$2,'analyze')",
      [userId, balance]
    );
    await client.query("COMMIT");
    return { charged: true, viaPass: null, balance, activePass: null };
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch (_) {}
    throw e;
  } finally {
    client.release();
  }
}