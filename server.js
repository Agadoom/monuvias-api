// Monuvias API — backend V2.1 : comptes, crédits, pass et e-mails Brevo
// - Comptes e-mail/mot de passe (mot de passe haché, jeton JWT)
// - Crédits contrôlés côté serveur (3 offerts à l'inscription)
// - Réinitialisation du mot de passe par code à 6 chiffres envoyé via Brevo
// - /analyze : mode démo tant que l'IA n'est pas branchée (ALLOW_DEMO=true)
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
const VERSION = "0.2.1";
const ALLOW_DEMO = process.env.ALLOW_DEMO === "true";
const AUTH_REQUIRED = process.env.AUTH_REQUIRED === "true";
const ALLOW_MANUAL_PASSES = process.env.ALLOW_MANUAL_PASSES === "true";
const BREVO_API_KEY = process.env.BREVO_API_KEY || "";
const MAIL_FROM_EMAIL = process.env.MAIL_FROM_EMAIL || "";
const MAIL_FROM_NAME = process.env.MAIL_FROM_NAME || "Monuvias";
const RESET_CODE_TTL_MINUTES = Number.parseInt(process.env.RESET_CODE_TTL_MINUTES || "15", 10) || 15;
const RESET_MAX_ATTEMPTS = 5;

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
      type TEXT NOT NULL CHECK (type IN ('day','week','month')),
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

async function handleRegister(req, res) {
  requireDb();
  const body = await readBody(req);
  const email = normalizeEmail(body.email);
  validateCredentials(email, body.password);
  const displayName = typeof body.displayName === "string" ? body.displayName.slice(0, 80) : null;
  const passwordHash = await bcrypt.hash(body.password, 10);

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const userRes = await client.query(
      "INSERT INTO users (email, display_name, password_hash) VALUES ($1,$2,$3) RETURNING id, email",
      [email, displayName, passwordHash]
    );
    const user = userRes.rows[0];
    await client.query("INSERT INTO wallets (user_id, balance) VALUES ($1,$2)", [user.id, SIGNUP_CREDITS]);
    await client.query(
      "INSERT INTO credit_transactions (user_id, kind, delta, balance_after, reference) VALUES ($1,'signup_grant',$2,$2,'signup')",
      [user.id, SIGNUP_CREDITS]
    );
    await client.query("COMMIT");
    return sendJson(res, 201, {
      ok: true,
      user: { id: user.id, email: user.email },
      token: signToken(user),
      balance: SIGNUP_CREDITS,
      activePass: null,
    });
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch (_) {}
    if (e.code === "23505") {
      throw new HttpError(409, "EMAIL_EXISTS", "Un compte existe déjà avec cet e-mail. Connecte-toi.");
    }
    throw e;
  } finally {
    client.release();
  }
}

async function handleLogin(req, res) {
  requireDb();
  const body = await readBody(req);
  const email = normalizeEmail(body.email);
  if (!email || typeof body.password !== "string") {
    throw new HttpError(400, "INVALID_REQUEST", "E-mail et mot de passe requis.");
  }
  const userRes = await pool.query("SELECT id, email, password_hash FROM users WHERE email = $1", [email]);
  const user = userRes.rows[0];
  const valid = user && (await bcrypt.compare(body.password, user.password_hash));
  if (!valid) {
    throw new HttpError(401, "INVALID_CREDENTIALS", "E-mail ou mot de passe incorrect.");
  }
  const state = await getUserState(user.id);
  return sendJson(res, 200, {
    ok: true,
    user: { id: user.id, email: user.email },
    token: signToken(user),
    balance: state.balance,
    activePass: state.activePass,
  });
}

async function handleForgotPassword(req, res) {
  requireDb();
  const body = await readBody(req);
  const language = body.language === "en" ? "en" : "fr";
  const email = normalizeEmail(body.email);

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(
      400,
      "INVALID_EMAIL",
      localized(language, "Adresse e-mail invalide.", "Invalid email address.")
    );
  }

  if (!BREVO_API_KEY || !MAIL_FROM_EMAIL) {
    throw new HttpError(
      503,
      "MAIL_NOT_CONFIGURED",
      localized(language, "Service e-mail non configuré.", "Email service is not configured.")
    );
  }

  assertResetNotRateLimited(`${email}|${getClientIp(req)}`, language);

  const genericMessage = localized(
    language,
    "Si un compte existe avec cet e-mail, un code de réinitialisation vient d'être envoyé.",
    "If an account exists with this email, a reset code has just been sent."
  );

  const userRes = await pool.query("SELECT id, email FROM users WHERE email = $1", [email]);
  const user = userRes.rows[0];
  if (!user) {
    return sendJson(res, 200, {
      ok: true,
      message: genericMessage,
      expiresInMinutes: RESET_CODE_TTL_MINUTES,
    });
  }

  const code = crypto.randomInt(0, 1000000).toString().padStart(6, "0");
  const codeHash = hashResetCode(email, code);
  const expiresAt = new Date(Date.now() + RESET_CODE_TTL_MINUTES * 60 * 1000);

  await pool.query(
    "UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
    [user.id]
  );
  await pool.query(
    "INSERT INTO password_resets (user_id, email, code_hash, expires_at) VALUES ($1,$2,$3,$4)",
    [user.id, email, codeHash, expiresAt]
  );

  try {
    await sendResetEmailWithBrevo(email, code, language);
  } catch (e) {
    await pool.query(
      "UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL",
      [user.id, codeHash]
    ).catch(() => {});
    throw e;
  }

  return sendJson(res, 200, {
    ok: true,
    message: genericMessage,
    expiresInMinutes: RESET_CODE_TTL_MINUTES,
  });
}

async function handleResetPassword(req, res) {
  requireDb();
  const body = await readBody(req);
  const language = body.language === "en" ? "en" : "fr";
  const email = normalizeEmail(body.email);
  const code = typeof body.code === "string" ? body.code.trim() : String(body.code ?? "").trim();

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new HttpError(
      400,
      "INVALID_EMAIL",
      localized(language, "Adresse e-mail invalide.", "Invalid email address.")
    );
  }
  if (!/^\d{6}$/.test(code)) {
    throw new HttpError(
      400,
      "INVALID_RESET_CODE",
      localized(language, "Code de réinitialisation invalide.", "Invalid reset code.")
    );
  }
  if (typeof body.newPassword !== "string" || body.newPassword.length < 6) {
    throw new HttpError(
      400,
      "INVALID_PASSWORD",
      localized(language, "Mot de passe trop court (6 caractères minimum).", "Password is too short (6 characters minimum).")
    );
  }

  const resetRes = await pool.query(
    `SELECT r.id, r.user_id, r.code_hash, r.attempts
     FROM password_resets r
     JOIN users u ON u.id = r.user_id
     WHERE r.email = $1 AND r.used_at IS NULL AND r.expires_at > now()
     ORDER BY r.created_at DESC
     LIMIT 1`,
    [email]
  );
  const reset = resetRes.rows[0];

  if (!reset) {
    throw new HttpError(
      400,
      "INVALID_RESET_CODE",
      localized(language, "Code invalide ou expiré.", "Code invalid or expired.")
    );
  }

  if (reset.attempts >= RESET_MAX_ATTEMPTS) {
    await pool.query("UPDATE password_resets SET used_at = now() WHERE id = $1", [reset.id]);
    throw new HttpError(
      400,
      "RESET_CODE_EXHAUSTED",
      localized(language, "Code expiré. Demande un nouveau code.", "Code expired. Request a new code.")
    );
  }

  if (!hashesEqual(hashResetCode(email, code), reset.code_hash)) {
    const attempts = reset.attempts + 1;
    await pool.query(
      `UPDATE password_resets
       SET attempts = $1,
           used_at = CASE WHEN $1 >= $2 THEN now() ELSE used_at END
       WHERE id = $3`,
      [attempts, RESET_MAX_ATTEMPTS, reset.id]
    );
    throw new HttpError(
      400,
      "INVALID_RESET_CODE",
      localized(language, "Code invalide ou expiré.", "Code invalid or expired.")
    );
  }

  const passwordHash = await bcrypt.hash(body.newPassword, 10);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("UPDATE users SET password_hash = $1 WHERE id = $2", [passwordHash, reset.user_id]);
    await client.query(
      "UPDATE password_resets SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
      [reset.user_id]
    );
    await client.query("COMMIT");
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch (_) {}
    throw e;
  } finally {
    client.release();
  }

  return sendJson(res, 200, {
    ok: true,
    message: localized(
      language,
      "Mot de passe réinitialisé. Connecte-toi avec ton nouveau mot de passe.",
      "Password reset. Sign in with your new password."
    ),
  });
}

async function handleMe(req, res) {
  requireDb();
  const authUser = authenticate(req);
  const userRes = await pool.query("SELECT id, email, display_name, created_at FROM users WHERE id = $1", [authUser.id]);
  const user = userRes.rows[0];
  if (!user) throw new HttpError(404, "USER_NOT_FOUND", "Utilisateur introuvable.");
  const state = await getUserState(user.id);
  return sendJson(res, 200, { ok: true, user, balance: state.balance, activePass: state.activePass });
}

async function handleReward(req, res) {
  requireDb();
  const authUser = authenticate(req);
  const body = await readBody(req);
  const reference = typeof body.rewardId === "string" ? body.rewardId.slice(0, 100) : "admob_rewarded";
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT INTO wallets (user_id, balance) VALUES ($1,$2) ON CONFLICT (user_id) DO NOTHING",
      [authUser.id, SIGNUP_CREDITS]
    );
    const walletRes = await client.query("SELECT balance FROM wallets WHERE user_id = $1 FOR UPDATE", [authUser.id]);
    const balance = walletRes.rows[0].balance + 1;
    await client.query("UPDATE wallets SET balance = $2, updated_at = now() WHERE user_id = $1", [authUser.id, balance]);
    await client.query(
      "INSERT INTO credit_transactions (user_id, kind, delta, balance_after, reference) VALUES ($1,'rewarded_ad',1,$2,$3)",
      [authUser.id, balance, reference]
    );
    await client.query("COMMIT");
    const state = await getUserState(authUser.id);
    return sendJson(res, 200, { ok: true, balance: state.balance, activePass: state.activePass });
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch (_) {}
    throw e;
  } finally {
    client.release();
  }
}

async function handleActivatePass(req, res) {
  requireDb();
  const authUser = authenticate(req);
  if (!ALLOW_MANUAL_PASSES) {
    throw new HttpError(403, "MANUAL_PASSES_DISABLED", "Activation manuelle désactivée (paiement vérifié requis en production).");
  }
  const body = await readBody(req);
  const type = body.type;
  if (!Object.prototype.hasOwnProperty.call(PASS_DURATIONS_DAYS, type)) {
    throw new HttpError(400, "INVALID_PASS_TYPE", "Type de pass invalide (day, week ou month).");
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const currentRes = await client.query(
      `SELECT expires_at FROM passes WHERE user_id = $1 AND expires_at > now() ORDER BY expires_at DESC LIMIT 1 FOR UPDATE`,
      [authUser.id]
    );
    const now = new Date();
    const start = currentRes.rows.length && new Date(currentRes.rows[0].expires_at) > now
      ? new Date(currentRes.rows[0].expires_at)
      : now;
    const expires = new Date(start.getTime() + PASS_DURATIONS_DAYS[type] * 24 * 3600 * 1000);
    await client.query(
      "INSERT INTO passes (user_id, type, starts_at, expires_at, source) VALUES ($1,$2,$3,$4,'manual')",
      [authUser.id, type, start, expires]
    );
    await client.query("COMMIT");
    const state = await getUserState(authUser.id);
    return sendJson(res, 200, { ok: true, balance: state.balance, activePass: state.activePass });
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch (_) {}
    throw e;
  } finally {
    client.release();
  }
}

async function handleAnalyze(req, res) {
  const payload = await readBody(req);
  const language = payload.language === "en" ? "en" : "fr";

  if (!ALLOW_DEMO) {
    return sendJson(res, 503, {
      ok: false,
      code: "AI_NOT_CONFIGURED",
      message: localized(
        language,
        "Le service d'analyse IA n'est pas encore configuré (clé API manquante côté serveur).",
        "The AI analysis service is not configured yet (missing server API key)."
      ),
    });
  }

  const imageBase64 = typeof payload.imageBase64 === "string" ? payload.imageBase64 : "";
  const receivedBytes = imageBase64 ? Math.round((imageBase64.length * 3) / 4) : 0;

  let userState = null;
  const hasAuthHeader = Boolean(req.headers.authorization);
  if (AUTH_REQUIRED || hasAuthHeader) {
    requireDb();
    const authUser = authenticate(req);
    const charge = await chargeForAnalysis(authUser.id);
    if (charge.insufficient) {
      return sendJson(res, 402, {
        ok: false,
        code: "PAYMENT_REQUIRED",
        message: localized(
          language,
          "Crédits épuisés. Regarde une vidéo pour gagner une photo, ou prends un pass jour / semaine / mois.",
          "Out of credits. Watch a video to earn one photo, or choose a day / week / month pass."
        ),
        balance: 0,
        activePass: null,
        options: ["rewarded_ad", "pass_day", "pass_week", "pass_month"],
      });
    }
    userState = {
      userId: authUser.id,
      charged: charge.charged,
      viaPass: charge.viaPass,
      balance: charge.balance,
      activePass: charge.activePass,
    };
  }

  return sendJson(res, 200, {
    ok: true,
    demo: true,
    type: "lieu",
    title: localized(language, "Analyse de démonstration", "Demo analysis"),
    summary: localized(
      language,
      "Le backend Monuvias a bien reçu la photo. La vraie identification touristique sera branchée à l'étape suivante (clé IA côté serveur).",
      "The Monuvias backend received your photo. Real tourist identification will be connected in the next step (server-side AI key)."
    ),
    touristInfo: {
      openingHours: "À vérifier",
      location: "À confirmer",
      officialLink: null,
    },
    confidence: null,
    receivedBytes,
    language,
    userState,
  });
}

async function handleHealth(req, res) {
  let db = "not_configured";
  if (pool) {
    try {
      await pool.query("SELECT 1");
      db = "ok";
    } catch (e) {
      db = "error";
    }
  }
  return sendJson(res, 200, {
    ok: true,
    service: "Monuvias API",
    version: VERSION,
    status: "ok",
    db,
    authRequired: AUTH_REQUIRED,
    brevoMail: BREVO_API_KEY && MAIL_FROM_EMAIL ? "configured" : "not_configured",
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

    if (req.method === "OPTIONS") return sendJson(res, 204, {});

    if (req.method === "GET" && (url.pathname === "/health" || url.pathname === "/")) {
      return await handleHealth(req, res);
    }
    if (req.method === "POST" && url.pathname === "/auth/register") return await handleRegister(req, res);
    if (req.method === "POST" && url.pathname === "/auth/login") return await handleLogin(req, res);
    if (req.method === "POST" && url.pathname === "/auth/forgot-password") return await handleForgotPassword(req, res);
    if (req.method === "POST" && url.pathname === "/auth/reset-password") return await handleResetPassword(req, res);
    if (req.method === "GET" && url.pathname === "/me") return await handleMe(req, res);
    if (req.method === "POST" && url.pathname === "/credits/reward") return await handleReward(req, res);
    if (req.method === "POST" && url.pathname === "/passes/activate") return await handleActivatePass(req, res);
    if (req.method === "POST" && url.pathname === "/analyze") return await handleAnalyze(req, res);

    return sendJson(res, 404, { ok: false, code: "NOT_FOUND", message: "Route introuvable" });
  } catch (e) {
    if (e instanceof HttpError) {
      return sendJson(res, e.status, { ok: false, code: e.code, message: e.message });
    }
    if (e.statusCode) {
      return sendJson(res, e.statusCode, { ok: false, code: "BAD_REQUEST", message: e.message });
    }
    console.error("Erreur serveur :", e);
    return sendJson(res, 500, { ok: false, code: "SERVER_ERROR", message: "Erreur interne du serveur." });
  }
});

(async () => {
  try {
    await initDb();
  } catch (e) {
    console.error("Initialisation de la base échouée (le serveur démarre quand même) :", e.message);
  }
  server.listen(PORT, HOST, () => {
    console.log(`Monuvias API démarrée sur ${HOST}:${PORT} (version ${VERSION})`);
  });
})();
