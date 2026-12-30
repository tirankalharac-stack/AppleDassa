// Shared backend helpers for Vercel Serverless Functions.
// Prefixed with "_" so Vercel does NOT expose this file as a public API route.

import crypto from "node:crypto";
import { neon } from "@neondatabase/serverless";

export const SESSION_COOKIE_NAME = "appledassa_session";
export const VALID_STATUSES = ["Pending", "Confirmed", "In Progress", "Completed", "Cancelled"];

const SESSION_MAX_AGE_SECONDS = 60 * 60 * 24 * 7; // 7 days

// Cache database client & one-time schema initialization per warm serverless instance
let cachedSql = null;
let cachedConnStr = null;
let schemaReadyPromise = null;

/**
 * Returns the Neon serverless SQL client connected to Vercel Postgres.
 * Supports both DATABASE_URL (current Neon integration) and POSTGRES_URL (legacy).
 */
export function getDb() {
  const connStr = process.env.DATABASE_URL || process.env.POSTGRES_URL;
  if (!connStr) {
    const err = new Error("DATABASE_URL is not configured in Vercel Environment Variables.");
    err.code = "DB_NOT_CONFIGURED";
    throw err;
  }
  if (!cachedSql || cachedConnStr !== connStr) {
    cachedSql = neon(connStr);
    cachedConnStr = connStr;
    schemaReadyPromise = null;
  }
  return cachedSql;
}

/**
 * Creates the users and bookings tables automatically if they do not exist yet.
 * Runs safely once per serverless cold start using IF NOT EXISTS.
 */
export async function ensureSchema(sql) {
  if (!schemaReadyPromise) {
    schemaReadyPromise = (async () => {
      await sql`
        CREATE TABLE IF NOT EXISTS users (
          id BIGSERIAL PRIMARY KEY,
          full_name TEXT NOT NULL,
          phone TEXT NOT NULL DEFAULT '',
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin')),
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;

      await sql`
        CREATE INDEX IF NOT EXISTS idx_users_email_lower ON users (LOWER(email))
      `;

      await sql`
        CREATE TABLE IF NOT EXISTS bookings (
          id BIGSERIAL PRIMARY KEY,
          ref_code TEXT NOT NULL UNIQUE,
          user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
          is_guest BOOLEAN NOT NULL DEFAULT TRUE,
          customer_name TEXT NOT NULL,
          phone TEXT NOT NULL,
          email TEXT NOT NULL DEFAULT '',
          booking_type TEXT NOT NULL,
          device_model TEXT NOT NULL,
          preferred_date DATE NOT NULL,
          time_slot TEXT NOT NULL DEFAULT '',
          notes TEXT NOT NULL DEFAULT '',
          status TEXT NOT NULL DEFAULT 'Pending' CHECK (
            status IN ('Pending', 'Confirmed', 'In Progress', 'Completed', 'Cancelled')
          ),
          created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
      `;

      await sql`
        CREATE INDEX IF NOT EXISTS idx_bookings_created_at ON bookings (created_at DESC)
      `;

      await sql`
        CREATE INDEX IF NOT EXISTS idx_bookings_user_id ON bookings (user_id)
      `;
    })().catch((err) => {
      // Reset cache so a later request can retry if initialization failed
      schemaReadyPromise = null;
      throw err;
    });
  }
  return schemaReadyPromise;
}

/**
 * Hashes a plaintext password using Node's built-in scrypt and a random 16-byte salt.
 */
export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

/**
 * Verifies a plaintext password against a stored "salt:hash" string in constant time.
 */
export function verifyPassword(password, storedHash) {
  try {
    const parts = String(storedHash || "").split(":");
    if (parts.length !== 2) return false;
    const [salt, keyHex] = parts;
    const storedBuf = Buffer.from(keyHex, "hex");
    const derivedBuf = crypto.scryptSync(String(password), salt, storedBuf.length);
    if (storedBuf.length !== derivedBuf.length) return false;
    return crypto.timingSafeEqual(storedBuf, derivedBuf);
  } catch {
    return false;
  }
}

/**
 * Signs a compact JSON payload into an HMAC-SHA256 session token.
 */
function signToken(payload, secret) {
  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = crypto
    .createHmac("sha256", secret)
    .update(encoded)
    .digest("base64url");
  return `${encoded}.${signature}`;
}

/**
 * Verifies an HMAC-SHA256 session token and checks expiry.
 */
function verifyToken(token, secret) {
  try {
    const parts = String(token || "").split(".");
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto
      .createHmac("sha256", secret)
      .update(encoded)
      .digest("base64url");

    const sigBuf = Buffer.from(sig);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length) return null;
    if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

    const payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    if (!payload || !payload.uid || Date.now() > Number(payload.exp || 0)) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

/**
 * Checks whether SESSION_SECRET is configured on Vercel.
 */
export function isAuthSecretConfigured() {
  return Boolean(process.env.SESSION_SECRET && process.env.SESSION_SECRET.length >= 16);
}

/**
 * Parses cookies from the incoming HTTP request header.
 */
function parseCookies(cookieHeader) {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of String(cookieHeader).split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      result[key] = decodeURIComponent(val);
    }
  }
  return result;
}

/**
 * Determines whether the request is running over HTTPS (for Secure cookie flag).
 */
function isSecureRequest(req) {
  return (
    process.env.VERCEL === "1" ||
    process.env.NODE_ENV === "production" ||
    req.headers["x-forwarded-proto"] === "https"
  );
}

/**
 * Sets the HttpOnly signed session cookie on the response.
 */
export function setSessionCookie(req, res, user) {
  const secret = process.env.SESSION_SECRET;
  if (!isAuthSecretConfigured()) {
    const err = new Error("SESSION_SECRET (min 16 chars) is not set in Vercel Environment Variables.");
    err.code = "AUTH_NOT_CONFIGURED";
    throw err;
  }
  const token = signToken(
    {
      uid: String(user.id),
      email: user.email,
      exp: Date.now() + SESSION_MAX_AGE_SECONDS * 1000
    },
    secret
  );
  const secureFlag = isSecureRequest(req) ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_MAX_AGE_SECONDS}${secureFlag}`
  );
}

/**
 * Clears the session cookie to log the user out cleanly.
 */
export function clearSessionCookie(req, res) {
  const secureFlag = isSecureRequest(req) ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secureFlag}`
  );
}

/**
 * Validates the session cookie AND loads the fresh user record (including live role) from Postgres.
 * Returns null if unauthenticated or if the secret/cookie is invalid.
 */
export async function getSessionUser(req, sql) {
  if (!isAuthSecretConfigured()) return null;
  const cookies = parseCookies(req.headers.cookie);
  const rawToken = cookies[SESSION_COOKIE_NAME];
  if (!rawToken) return null;

  const payload = verifyToken(rawToken, process.env.SESSION_SECRET);
  if (!payload) return null;

  const userId = Number(payload.uid);
  if (!Number.isInteger(userId) || userId <= 0) return null;

  const rows = await sql`
    SELECT id, full_name, phone, email, role, created_at
    FROM users
    WHERE id = ${userId}
    LIMIT 1
  `;
  if (!rows || rows.length === 0) return null;
  return mapUserRow(rows[0]);
}

/**
 * Safely parses JSON request bodies whether pre-parsed by Vercel or sent as raw stream.
 */
export async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") {
    return req.body;
  }
  if (typeof req.body === "string" && req.body.trim()) {
    return JSON.parse(req.body);
  }
  const chunks = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

/**
 * Sends a clean JSON response with no-store caching for dynamic API data.
 */
export function sendJson(res, statusCode, payload) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.status(statusCode).end(JSON.stringify(payload));
}

/**
 * Converts a Postgres user row into a clean public API object (never exposes password_hash).
 */
export function mapUserRow(row) {
  return {
    id: String(row.id),
    fullName: row.full_name,
    phone: row.phone || "",
    email: row.email,
    role: row.role || "customer"
  };
}

/**
 * Converts a Postgres booking row into the exact camelCase format used by the frontend.
 */
export function mapBookingRow(row) {
  const prefDate =
    row.preferred_date instanceof Date
      ? row.preferred_date.toISOString().slice(0, 10)
      : String(row.preferred_date || "").slice(0, 10);

  return {
    id: String(row.id),
    refCode: row.ref_code,
    userId: row.user_id ? String(row.user_id) : "",
    isGuest: Boolean(row.is_guest),
    customerName: row.customer_name,
    phone: row.phone,
    email: row.email || "",
    bookingType: row.booking_type,
    deviceModel: row.device_model,
    preferredDate: prefDate,
    timeSlot: row.time_slot || "",
    notes: row.notes || "",
    status: row.status || "Pending",
    createdAtMs: row.created_at ? new Date(row.created_at).getTime() : Date.now()
  };
}

/**
 * Generates a readable unique booking reference like "AD-482915".
 */
export function generateRefCode() {
  return "AD-" + crypto.randomInt(100000, 999999);
}

/**
 * Simple email format validator.
 */
export function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || "").trim());
}
