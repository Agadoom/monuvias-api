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

const GOOGLE_PLAY_PACKAGE_NAME = process.env.GOOGLE_PLAY_PACKAGE_NAME || "com.pekly.app";
const GOOGLE_PLAY_PRODUCTS = {
  monuvias_pass_day: "day",
  monuvias_pass_week: "week",
  monuvias_pass_month: "month",
};
const GOOGLE_PLAY_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_PLAY_API_BASE_URL = "https://androidpublisher.googleapis.com/androidpublisher/v3";
let googlePlayAccessTokenCache = { value: "", expiresAt: 0 };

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
        CREATE TABLE IF NOT EXISTS google_pass_purchases (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      product_id TEXT NOT NULL,
      pass_type TEXT NOT NULL CHECK (pass_type IN ('day','week','month')),
      purchase_token_hash TEXT NOT NULL UNIQUE,
      order_id TEXT,
      pass_id UUID REFERENCES passes(id) ON DELETE SET NULL,
      consumed_by_server BOOLEAN NOT NULL DEFAULT false,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS idx_google_pass_purchases_user
      ON google_pass_purchases(user_id, created_at DESC);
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

function getGooglePlayServiceAccount() {
  const raw = (process.env.GOOGLE_PLAY_SERVICE_ACCOUNT_JSON || "").trim();
  if (!raw) return null;

  try {
    const parsed = raw.startsWith("{")
      ? JSON.parse(raw)
      : JSON.parse(Buffer.from(raw, "base64").toString("utf8"));

    if (!parsed || typeof parsed !== "object") return null;
    if (!parsed.client_email || !parsed.private_key) return null;

    return {
      ...parsed,
      private_key: String(parsed.private_key).replace(/\\n/g, "\n"),
    };
  } catch (_) {
    return null;
  }
}

function isGooglePlayConfigured() {
  return Boolean(getGooglePlayServiceAccount());
}

function hashPurchaseToken(purchaseToken) {
  return crypto
    .createHmac("sha256", JWT_SECRET)
    .update(purchaseToken)
    .digest("hex");
}

async function getGooglePlayAccessToken(serviceAccount) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  if (googlePlayAccessTokenCache.value && googlePlayAccessTokenCache.expiresAt > nowSeconds + 60) {
    return googlePlayAccessTokenCache.value;
  }

  const encodeJson = (value) => Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
  const unsignedToken = [
    encodeJson({ alg: "RS256", typ: "JWT" }),
    encodeJson({
      iss: serviceAccount.client_email,
      scope: "https://www.googleapis.com/auth/androidpublisher",
      aud: GOOGLE_PLAY_TOKEN_URL,
      exp: nowSeconds + 3600,
      iat: nowSeconds,
    }),
  ].join(".");

  const signer = crypto.createSign("RSA-SHA256");
  signer.update(unsignedToken);
  signer.end();
  const signature = signer.sign(serviceAccount.private_key).toString("base64url");
  const assertion = `${unsignedToken}.${signature}`;

  const response = await fetch(GOOGLE_PLAY_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
  });

  if (!response.ok) {
    throw new HttpError(502, "GOOGLE_PLAY_AUTH_FAILED", "Impossible de s'authentifier auprès de Google Play.");
  }

  const data = await response.json();
  if (!data.access_token) {
    throw new HttpError(502, "GOOGLE_PLAY_AUTH_FAILED", "Réponse Google Play sans jeton d'accès.");
  }

  googlePlayAccessTokenCache = {
    value: data.access_token,
    expiresAt: nowSeconds + (Number(data.expires_in) || 3600),
  };
  return googlePlayAccessTokenCache.value;
}

async function googlePlayRequest(method, path) {
  const serviceAccount = getGooglePlayServiceAccount();
  if (!serviceAccount) {
    throw new HttpError(503, "GOOGLE_PLAY_NOT_CONFIGURED", "Vérification Google Play non configurée sur le serveur.");
  }

  const accessToken = await getGooglePlayAccessToken(serviceAccount);
  const response = await fetch(`${GOOGLE_PLAY_API_BASE_URL}${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: "application/json",
    },
  });

  if (!response.ok) {
    const error = new Error(`Google Play API HTTP ${response.status}`);
    error.statusCode = response.status;
    throw error;
  }

  if (response.status === 204) return {};
  return response.json();
}

function googlePlayProductPath(productId, purchaseToken) {
  return `/applications/${encodeURIComponent(GOOGLE_PLAY_PACKAGE_NAME)}` +
    `/purchases/products/${encodeURIComponent(productId)}` +
    `/tokens/${encodeURIComponent(purchaseToken)}`;
}

async function consumeGooglePlayPurchase(productId, purchaseToken, purchaseRecordId) {
  try {
    await googlePlayRequest("POST", `${googlePlayProductPath(productId, purchaseToken)}:consume`);
    if (purchaseRecordId) {
      await pool.query(
        "UPDATE google_pass_purchases SET consumed_by_server = true WHERE id = $1",
        [purchaseRecordId]
      );
    }
    return true;
  } catch (e) {
    console.error("Consommation Google Play impossible :", e.message);
    return false;
  }
}


async function handleVerifyGooglePlayPass(req, res) {
  requireDb();
  const authUser = authenticate(req);
  const body = await readBody(req);

  const productId = cleanString(body.productId, 100);
  const purchaseToken = typeof body.purchaseToken === "string" ? body.purchaseToken.trim() : "";
  const passType = GOOGLE_PLAY_PRODUCTS[productId];

  if (!passType) {
    throw new HttpError(400, "INVALID_GOOGLE_PLAY_PRODUCT", "Produit Google Play inconnu.");
  }
  if (purchaseToken.length < 20 || purchaseToken.length > 2500) {
    throw new HttpError(400, "INVALID_PURCHASE_TOKEN", "Reçu d'achat Google Play invalide.");
  }
  if (!isGooglePlayConfigured()) {
    throw new HttpError(503, "GOOGLE_PLAY_NOT_CONFIGURED", "Vérification Google Play non configurée sur le serveur.");
  }

  const tokenHash = hashPurchaseToken(purchaseToken);
  const existingRes = await pool.query(
    `SELECT id, user_id, product_id, consumed_by_server
     FROM google_pass_purchases WHERE purchase_token_hash = $1`,
    [tokenHash]
  );

  if (existingRes.rows.length) {
    const existing = existingRes.rows[0];
    if (existing.user_id !== authUser.id) {
      throw new HttpError(409, "PURCHASE_TOKEN_ALREADY_USED", "Cet achat a déjà été utilisé pour un autre compte.");
    }

    let consumed = Boolean(existing.consumed_by_server);
    if (!consumed) {
      consumed = await consumeGooglePlayPurchase(existing.product_id, purchaseToken, existing.id);
    }

    const state = await getUserState(authUser.id);
    return sendJson(res, 200, {
      ok: true,
      balance: state.balance,
      activePass: state.activePass,
      alreadyProcessed: true,
      consumed,
    });
  }

  let purchase;
  try {
    purchase = await googlePlayRequest("GET", googlePlayProductPath(productId, purchaseToken));
  } catch (e) {
    if (e.statusCode === 400 || e.statusCode === 404) {
      throw new HttpError(400, "GOOGLE_PURCHASE_NOT_FOUND", "Achat Google Play introuvable ou invalide.");
    }
    throw new HttpError(502, "GOOGLE_PLAY_VERIFY_FAILED", "Vérification de l'achat Google Play impossible pour le moment.");
  }

  if (!purchase || purchase.purchaseState !== 0) {
    throw new HttpError(400, "PURCHASE_NOT_COMPLETED", "L'achat Google Play n'est pas terminé.");
  }
  if (purchase.consumptionState === 1) {
    throw new HttpError(409, "PURCHASE_ALREADY_CONSUMED", "Cet achat Google Play a déjà été consommé.");
  }

  const orderId = cleanString(purchase.orderId, 200) || `google-${tokenHash.slice(0, 24)}`;
  let purchaseRecordId = null;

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
    const expires = new Date(start.getTime() + PASS_DURATIONS_DAYS[passType] * 24 * 3600 * 1000);

    const passRes = await client.query(
      "INSERT INTO passes (user_id, type, starts_at, expires_at, source) VALUES ($1,$2,$3,$4,'google_play') RETURNING id",
      [authUser.id, passType, start, expires]
    );

    const recordRes = await client.query(
      `INSERT INTO google_pass_purchases
         (user_id, product_id, pass_type, purchase_token_hash, order_id, pass_id)
       VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
      [authUser.id, productId, passType, tokenHash, orderId, passRes.rows[0].id]
    );
    purchaseRecordId = recordRes.rows[0].id;

    await client.query("COMMIT");
  } catch (e) {
    try { await client.query("ROLLBACK"); } catch (_) {}

    if (e.code === "23505") {
      const racedRes = await pool.query(
        "SELECT user_id FROM google_pass_purchases WHERE purchase_token_hash = $1",
        [tokenHash]
      );
      if (racedRes.rows.length && racedRes.rows[0].user_id === authUser.id) {
        const state = await getUserState(authUser.id);
        return sendJson(res, 200, {
          ok: true,
          balance: state.balance,
          activePass: state.activePass,
          alreadyProcessed: true,
          consumed: true,
        });
      }
      throw new HttpError(409, "PURCHASE_TOKEN_ALREADY_USED", "Cet achat a déjà été utilisé pour un autre compte.");
    }

    throw e;
  } finally {
    client.release();
  }

  const consumed = await consumeGooglePlayPurchase(productId, purchaseToken, purchaseRecordId);
  const state = await getUserState(authUser.id);

  return sendJson(res, 200, {
    ok: true,
    balance: state.balance,
    activePass: state.activePass,
    alreadyProcessed: false,
    consumed,
  });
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

function cleanString(value, maxLength = 600) {
  if (value === null || value === undefined) return "";
  return String(value).trim().slice(0, maxLength);
}

function cleanNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

function validHttpUrl(value) {
  const urlText = cleanString(value, 500);
  if (!urlText) return "";
  try {
    const url = new URL(urlText);
    return url.protocol === "http:" || url.protocol === "https:" ? url.toString() : "";
  } catch (_) {
    return "";
  }
}

function detectImageMimeType(imageBase64, declaredMimeType) {
  const declared = cleanString(declaredMimeType, 100).toLowerCase().split(";")[0].trim();
  if (declared.startsWith("image/")) return declared;

  try {
    const bytes = Buffer.from(String(imageBase64).slice(0, 48), "base64");
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
    if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return "image/png";
    if (bytes[0] === 0x47 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x38) return "image/gif";
    if (
      bytes.toString("ascii", 0, 4) === "RIFF" &&
      bytes.toString("ascii", 8, 12) === "WEBP"
    ) {
      return "image/webp";
    }
  } catch (_) {
    // On retombe sur JPEG, format envoyé par l'app Android.
  }
  return "image/jpeg";
}

function demoAnalysis(language) {
  return {
    type: localized(language, "lieu", "place"),
    title: localized(language, "Analyse de démonstration", "Demo analysis"),
    summary: localized(
      language,
      "Le backend Monuvias a bien reçu la photo. La vraie identification touristique sera branchée à l'étape suivante (clé IA côté serveur).",
      "The Monuvias backend received your photo. Real tourist identification will be connected in the next step (server-side AI key)."
    ),
    city: "",
    country: "",
    location: localized(language, "À confirmer", "To be confirmed"),
    yearBuilt: "",
    heightM: 0,
    latitude: 0,
    longitude: 0,
    openingHours: localized(language, "À vérifier", "To be checked"),
    officialLink: "",
    confidence: null,
  };
}

function normalizeAnalysis(raw, language) {
  const source = raw && typeof raw === "object" ? raw : {};
  const city = cleanString(source.city, 120);
  const country = cleanString(source.country, 120);
  const fallbackLocation = [city, country].filter(Boolean).join(", ");

  let latitude = cleanNumber(source.latitude);
  let longitude = cleanNumber(source.longitude);
  if (
    latitude === null || longitude === null ||
    latitude < -90 || latitude > 90 ||
    longitude < -180 || longitude > 180 ||
    (latitude === 0 && longitude === 0)
  ) {
    latitude = 0;
    longitude = 0;
  }

  const heightNumber = cleanNumber(source.heightM);
  const heightM = heightNumber !== null && heightNumber > 0 && heightNumber <= 10000
    ? heightNumber
    : 0;

  let confidence = cleanNumber(source.confidence);
  if (confidence === null) confidence = 0;
  confidence = Math.max(0, Math.min(1, confidence));

  return {
    type: cleanString(source.type, 80) || localized(language, "lieu", "place"),
    title: cleanString(source.title, 180) || localized(language, "Lieu détecté", "Detected place"),
    summary:
      cleanString(source.summary || source.about, 1800) ||
      localized(
        language,
        "Aucune description fiable n'a pu être générée pour ce lieu pour le moment.",
        "No reliable description could be generated for this place yet."
      ),
    city,
    country,
    location:
      cleanString(source.location, 240) ||
      fallbackLocation ||
      localized(language, "À confirmer", "To be confirmed"),
    yearBuilt: cleanString(source.yearBuilt, 60),
    heightM,
    latitude,
    longitude,
    openingHours:
      cleanString(source.openingHours, 300) ||
      localized(language, "À vérifier", "To be checked"),
    officialLink: validHttpUrl(source.officialLink),
    confidence,
  };
}

function extractJsonObject(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch (_) {
    const start = trimmed.indexOf("{");
    const end = trimmed.lastIndexOf("}");
    if (start < 0 || end <= start) return null;
    try {
      return JSON.parse(trimmed.slice(start, end + 1));
    } catch (_) {
      return null;
    }
  }
}

async function analyzeWithGemini(imageBase64, mimeType, language) {
  const targetLanguage = language === "en" ? "English" : "French";
  const prompt = [
    "You are the identification engine of Monuvias, a tourist guide app.",
    "Analyze the user's photo and identify the main place, monument, sign, menu item, dish, product, or tourist subject visible in it.",
    `Write the title, summary, type and openingHours in ${targetLanguage}. Keep proper nouns in their usual local form when appropriate.`,
    "Be factual and conservative: do not invent details you are not reasonably confident about.",
    "Return empty strings for unknown text fields, 0 for unknown numbers, and a low confidence when identification is uncertain.",
    "yearBuilt must be a short string such as \"1889\", \"80 AD\", or \"\" if unknown.",
    "heightM is the height in metres of the building, monument or structure, or 0 if not applicable/unknown.",
    "latitude and longitude must be decimal coordinates of the identified place, or 0,0 if unknown.",
    "openingHours should be concise and in the target language; use \"\" if you are not confident.",
    "officialLink must be a well-known official website URL only if you are confident it exists; otherwise use \"\".",
    "summary must be a short tourist description of 3 to 4 sentences, without markdown.",
    "confidence must be between 0 and 1.",
  ].join("\n");

  const responseSchema = {
    type: "OBJECT",
    properties: {
      type: { type: "STRING" },
      title: { type: "STRING" },
      summary: { type: "STRING" },
      city: { type: "STRING" },
      country: { type: "STRING" },
      location: { type: "STRING" },
      yearBuilt: { type: "STRING" },
      heightM: { type: "NUMBER" },
      latitude: { type: "NUMBER" },
      longitude: { type: "NUMBER" },
      openingHours: { type: "STRING" },
      officialLink: { type: "STRING" },
      confidence: { type: "NUMBER" },
    },
    required: [
      "type",
      "title",
      "summary",
      "city",
      "country",
      "location",
      "yearBuilt",
      "heightM",
      "latitude",
      "longitude",
      "openingHours",
      "officialLink",
      "confidence",
    ],
  };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), GEMINI_TIMEOUT_MS);

  try {
    const geminiUrl =
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent`;
    const geminiResponse = await fetch(geminiUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-goog-api-key": GEMINI_API_KEY,
      },
      body: JSON.stringify({
        contents: [
          {
            parts: [
              { text: prompt },
              { inlineData: { mimeType, data: imageBase64 } },
            ],
          },
        ],
        generationConfig: {
          temperature: 0.2,
          maxOutputTokens: 1600,
          responseMimeType: "application/json",
          responseSchema,
        },
      }),
      signal: controller.signal,
    });

    if (!geminiResponse.ok) {
      console.error(`Gemini a répondu avec le statut ${geminiResponse.status}`);
      throw new HttpError(
        502,
        "AI_PROVIDER_ERROR",
        localized(
          language,
          "Le service d'analyse IA est temporairement indisponible. Réessaie dans un instant.",
          "The AI analysis service is temporarily unavailable. Please try again shortly."
        )
      );
    }

    const data = await geminiResponse.json().catch(() => null);
    const parts = data?.candidates?.[0]?.content?.parts || [];
    const text = parts
      .map((part) => (typeof part?.text === "string" ? part.text : ""))
      .join("\n")
      .trim();
    const parsed = extractJsonObject(text);

    if (!parsed) {
      throw new HttpError(
        502,
        "AI_INVALID_RESPONSE",
        localized(
          language,
          "La réponse du service IA n'a pas pu être lue. Réessaie dans un instant.",
          "The AI service response could not be read. Please try again shortly."
        )
      );
    }

    return normalizeAnalysis(parsed, language);
  } catch (error) {
    if (error instanceof HttpError) throw error;
    if (error.name === "AbortError") {
      throw new HttpError(
        504,
        "AI_TIMEOUT",
        localized(
          language,
          "L'analyse IA a pris trop de temps. Réessaie dans un instant.",
          "AI analysis took too long. Please try again shortly."
        )
      );
    }
    console.error("Erreur d'appel Gemini :", error.message);
    throw new HttpError(
      502,
      "AI_PROVIDER_UNAVAILABLE",
      localized(
        language,
        "Le service d'analyse IA est temporairement indisponible. Réessaie dans un instant.",
        "The AI analysis service is temporarily unavailable. Please try again shortly."
      )
    );
  } finally {
    clearTimeout(timeout);
  }
}

async function handleAnalyze(req, res) {
  const payload = await readBody(req);
  const language = payload.language === "en" ? "en" : "fr";
  const imageBase64 = typeof payload.imageBase64 === "string" ? payload.imageBase64 : "";
  const mimeType = detectImageMimeType(imageBase64, payload.imageMimeType || payload.mimeType);
  const receivedBytes = imageBase64 ? Math.round((imageBase64.length * 3) / 4) : 0;

  if (!AI_ENABLED && !ALLOW_DEMO) {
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

  if (AI_ENABLED && !imageBase64) {
    return sendJson(res, 400, {
      ok: false,
      code: "IMAGE_REQUIRED",
      message: localized(
        language,
        "Aucune photo n'a été transmise au serveur.",
        "No photo was sent to the server."
      ),
    });
  }

  let authUser = null;
  const hasAuthHeader = Boolean(req.headers.authorization);
  if (AUTH_REQUIRED || hasAuthHeader) {
    requireDb();
    authUser = authenticate(req);

    // Pré-contrôle sans débit : évite d'appeler l'IA (donc de payer un appel)
    // pour un utilisateur qui n'a ni crédit ni pass actif.
    const state = await getUserState(authUser.id);
    if (!state.activePass && state.balance <= 0) {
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
  }

  let analysis = null;
  let demo = false;
  let aiMode = "demo";
  let aiProviderError = false;

  if (AI_ENABLED) {
    try {
      analysis = await analyzeWithGemini(imageBase64, mimeType, language);
      aiMode = "gemini";
    } catch (error) {
      if (!ALLOW_DEMO) throw error;
      console.error("Repli démo après échec IA :", error.code || error.message);
      analysis = demoAnalysis(language);
      demo = true;
      aiMode = "demo-fallback";
      aiProviderError = true;
    }
  } else {
    analysis = demoAnalysis(language);
    demo = true;
  }

  // Le crédit/pass n'est débité qu'après une analyse effectivement produite :
  // un échec IA (sans repli démo) ne coûte donc aucun crédit à l'utilisateur.
  let userState = null;
  if (authUser) {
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

  const touristInfo = {
    city: analysis.city,
    country: analysis.country,
    location: analysis.location,
    yearBuilt: analysis.yearBuilt,
    heightM: analysis.heightM,
    latitude: analysis.latitude,
    longitude: analysis.longitude,
    openingHours: analysis.openingHours,
    officialLink: analysis.officialLink || "",
  };

  return sendJson(res, 200, {
    ok: true,
    demo,
    aiMode,
    aiProvider: AI_ENABLED ? AI_PROVIDER : null,
    aiProviderError,
    model: AI_ENABLED && aiMode === "gemini" ? GEMINI_MODEL : null,
    type: analysis.type,
    resultType: analysis.type,
    title: analysis.title,
    summary: analysis.summary,
    about: analysis.summary,
    city: analysis.city,
    country: analysis.country,
    location: analysis.location,
    yearBuilt: analysis.yearBuilt,
    heightM: analysis.heightM,
    latitude: analysis.latitude,
    longitude: analysis.longitude,
    openingHours: analysis.openingHours,
    officialLink: analysis.officialLink || "",
    touristInfo,
    confidence: analysis.confidence,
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
    ai: AI_ENABLED ? "configured" : "not_configured",
    aiProvider: AI_PROVIDER,
    aiModel: AI_ENABLED ? GEMINI_MODEL : null,
    demoMode: ALLOW_DEMO,
    googlePlay: isGooglePlayConfigured() ? "configured" : "not_configured",
    googlePlayPackage: GOOGLE_PLAY_PACKAGE_NAME,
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
    if (req.method === "POST" && url.pathname === "/passes/verify-google-play") return await handleVerifyGooglePlayPass(req, res);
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