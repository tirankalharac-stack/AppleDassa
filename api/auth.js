// Vercel Serverless Function: /api/auth
// - GET  /api/auth -> DB health check + returns current logged-in user (or null)
// - POST /api/auth -> { action: "register" | "login" | "logout", ... }

import {
  getDb,
  ensureSchema,
  hashPassword,
  verifyPassword,
  isAuthSecretConfigured,
  setSessionCookie,
  clearSessionCookie,
  getSessionUser,
  readJsonBody,
  sendJson,
  mapUserRow,
  isValidEmail
} from "./_lib.js";

export default async function handler(req, res) {
  try {
    // Allow simple preflight checks
    if (req.method === "OPTIONS") {
      return sendJson(res, 200, { ok: true });
    }

    const sql = getDb();
    await ensureSchema(sql);

    // ------------------------------------------------------------------
    // GET: Health check + restore session cookie
    // ------------------------------------------------------------------
    if (req.method === "GET") {
      const user = await getSessionUser(req, sql);
      return sendJson(res, 200, {
        dbReady: true,
        authConfigured: isAuthSecretConfigured(),
        user
      });
    }

    // ------------------------------------------------------------------
    // POST: Register, Login, or Logout
    // ------------------------------------------------------------------
    if (req.method === "POST") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: "Invalid JSON request body." });
      }

      const action = String(body?.action || "").toLowerCase();

      // --- LOGOUT ---
      if (action === "logout") {
        clearSessionCookie(req, res);
        return sendJson(res, 200, { ok: true });
      }

      // Check SESSION_SECRET before register/login
      if (!isAuthSecretConfigured()) {
        return sendJson(res, 500, {
          error: "SESSION_SECRET (min 16 characters) is missing in Vercel Environment Variables."
        });
      }

      // --- REGISTER ---
      if (action === "register") {
        const fullName = String(body.fullName || "").trim().slice(0, 120);
        const phone = String(body.phone || "").trim().slice(0, 40);
        const email = String(body.email || "").trim().toLowerCase().slice(0, 160);
        const password = String(body.password || "");

        if (!fullName || !phone || !isValidEmail(email)) {
          return sendJson(res, 400, {
            error: "Please enter a valid full name, phone number, and email address."
          });
        }
        if (password.length < 6) {
          return sendJson(res, 400, {
            error: "Password must be at least 6 characters long."
          });
        }

        const existing = await sql`
          SELECT id FROM users WHERE LOWER(email) = ${email} LIMIT 1
        `;
        if (existing.length > 0) {
          return sendJson(res, 409, {
            error: "This email is already registered. Please log in instead."
          });
        }

        // Security: Always assign 'customer' on public signup.
        // Promote your own admin email once via SQL in Neon (see schema.sql / setup guide).
        const passwordHash = hashPassword(password);
        const inserted = await sql`
          INSERT INTO users (full_name, phone, email, password_hash, role)
          VALUES (${fullName}, ${phone}, ${email}, ${passwordHash}, 'customer')
          RETURNING id, full_name, phone, email, role, created_at
        `;

        const user = mapUserRow(inserted[0]);
        setSessionCookie(req, res, inserted[0]);
        return sendJson(res, 201, { user });
      }

      // --- LOGIN ---
      if (action === "login") {
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!isValidEmail(email) || !password) {
          return sendJson(res, 400, { error: "Please enter your email and password." });
        }

        const rows = await sql`
          SELECT id, full_name, phone, email, password_hash, role
          FROM users
          WHERE LOWER(email) = ${email}
          LIMIT 1
        `;
        if (rows.length === 0 || !verifyPassword(password, rows[0].password_hash)) {
          return sendJson(res, 401, { error: "Invalid email or password." });
        }

        const user = mapUserRow(rows[0]);
        setSessionCookie(req, res, rows[0]);
        return sendJson(res, 200, { user });
      }

      return sendJson(res, 400, { error: "Unsupported auth action." });
    }

    return sendJson(res, 405, { error: "Method not allowed." });
  } catch (err) {
    console.error("API /api/auth error:", err);
    if (err?.code === "DB_NOT_CONFIGURED") {
      return sendJson(res, 500, {
        dbReady: false,
        error: "Database is not connected yet. Add Neon Postgres in Vercel Storage."
      });
    }
    return sendJson(res, 500, {
      error: "Server error while processing authentication."
    });
  }
}
