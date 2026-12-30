
// Vercel Serverless Function: /api/bookings
// - POST   /api/bookings -> Save a new booking to Vercel Postgres (guest or logged-in user)
// - GET    /api/bookings -> Fetch bookings (Admin sees all; Customer sees own bookings)
// - PATCH  /api/bookings -> Update booking status (Admin only)
// - DELETE /api/bookings -> Delete a booking (Admin only)

import {
  getDb,
  ensureSchema,
  getSessionUser,
  readJsonBody,
  sendJson,
  mapBookingRow,
  generateRefCode,
  VALID_STATUSES
} from "./_lib.js";

/**
 * Main Vercel Serverless Function handler for all /api/bookings requests.
 */
export default async function handler(req, res) {
  try {
    // Respond cleanly to CORS preflight checks
    if (req.method === "OPTIONS") {
      return sendJson(res, 200, { ok: true });
    }

    // Initialize Neon Postgres client and ensure required tables exist
    const sql = getDb();
    await ensureSchema(sql);

    // ------------------------------------------------------------------
    // GET: Read bookings (requires an authenticated session cookie)
    // ------------------------------------------------------------------
    if (req.method === "GET") {
      const user = await getSessionUser(req, sql);
      if (!user) {
        return sendJson(res, 401, { error: "Please log in to view bookings." });
      }

      const scope = String(req.query?.scope || "mine").toLowerCase();

      // Admin scope: return all recent customer and guest bookings
      if (scope === "all") {
        if (user.role !== "admin") {
          return sendJson(res, 403, { error: "Admin access required." });
        }
        const rows = await sql`
          SELECT * FROM bookings
          ORDER BY created_at DESC
          LIMIT 500
        `;
        return sendJson(res, 200, { bookings: rows.map(mapBookingRow) });
      }

      // Customer scope: strictly return bookings belonging to this user account
      const rows = await sql`
        SELECT * FROM bookings
        WHERE user_id = ${Number(user.id)}
        ORDER BY created_at DESC
        LIMIT 200
      `;
      return sendJson(res, 200, { bookings: rows.map(mapBookingRow) });
    }

    // ------------------------------------------------------------------
    // POST: Create a new booking (works for guests AND logged-in users)
    // ------------------------------------------------------------------
    if (req.method === "POST") {
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: "Invalid JSON request body." });
      }

      // Sanitize and trim incoming string inputs to safe lengths
      const customerName = String(body.customerName || "").trim().slice(0, 120);
      const phone = String(body.phone || "").trim().slice(0, 40);
      const email = String(body.email || "").trim().slice(0, 160);
      const bookingType = String(body.bookingType || "Repair Service").trim().slice(0, 80);
      const deviceModel = String(body.deviceModel || "").trim().slice(0, 120);
      const preferredDate = String(body.preferredDate || "").trim();
      const timeSlot = String(body.timeSlot || "").trim().slice(0, 80);
      const notes = String(body.notes || "").trim().slice(0, 1000);

      // Enforce mandatory booking fields
      if (!customerName || !phone || !deviceModel || !preferredDate) {
        return sendJson(res, 400, {
          error: "Name, phone, device model, and preferred date are required."
        });
      }

      // Ensure date follows standard ISO YYYY-MM-DD format
      if (!/^\d{4}-\d{2}-\d{2}$/.test(preferredDate)) {
        return sendJson(res, 400, {
          error: "Please pick a valid preferred date (YYYY-MM-DD)."
        });
      }

      // Attach logged-in user automatically if a valid session cookie is present
      const sessionUser = await getSessionUser(req, sql);
      const userId = sessionUser ? Number(sessionUser.id) : null;
      const isGuest = !sessionUser;
      const finalEmail = email || (sessionUser ? sessionUser.email : "");

      // Retry ref_code generation up to 3 times on rare unique constraint collisions
      let insertedRow = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        const refCode = generateRefCode();
        try {
          const rows = await sql`
            INSERT INTO bookings (
              ref_code, user_id, is_guest, customer_name, phone, email,
              booking_type, device_model, preferred_date, time_slot, notes, status
            )
            VALUES (
              ${refCode}, ${userId}, ${isGuest}, ${customerName}, ${phone}, ${finalEmail},
              ${bookingType}, ${deviceModel}, ${preferredDate}, ${timeSlot}, ${notes}, 'Pending'
            )
            RETURNING *
          `;
          insertedRow = rows[0];
          break;
        } catch (insertErr) {
          // PostgreSQL error code 23505 = unique_violation on ref_code
          if (insertErr?.code === "23505" && attempt < 2) continue;
          throw insertErr;
        }
      }

      return sendJson(res, 201, { booking: mapBookingRow(insertedRow) });
    }

    // ------------------------------------------------------------------
    // PATCH: Admin updates an existing booking's workflow status
    // ------------------------------------------------------------------
    if (req.method === "PATCH") {
      const user = await getSessionUser(req, sql);
      if (!user) {
        return sendJson(res, 401, { error: "Please log in first." });
      }
      if (user.role !== "admin") {
        return sendJson(res, 403, { error: "Admin access required." });
      }

      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: "Invalid JSON request body." });
      }

      const bookingId = Number(body.id);
      const status = String(body.status || "");

      if (!Number.isInteger(bookingId) || bookingId <= 0) {
        return sendJson(res, 400, { error: "Invalid booking ID." });
      }
      if (!VALID_STATUSES.includes(status)) {
        return sendJson(res, 400, { error: "Invalid booking status." });
      }

      const rows = await sql`
        UPDATE bookings
        SET status = ${status}, updated_at = NOW()
        WHERE id = ${bookingId}
        RETURNING *
      `;
      if (rows.length === 0) {
        return sendJson(res, 404, { error: "Booking not found." });
      }

      return sendJson(res, 200, { booking: mapBookingRow(rows[0]) });
    }

    // ------------------------------------------------------------------
    // DELETE: Admin deletes a booking record permanently
    // ------------------------------------------------------------------
    if (req.method === "DELETE") {
      const user = await getSessionUser(req, sql);
      if (!user) {
        return sendJson(res, 401, { error: "Please log in first." });
      }
      if (user.role !== "admin") {
        return sendJson(res, 403, { error: "Admin access required." });
      }

      // Support booking ID via either query string (?id=...) or JSON body
      const idParam = req.query?.id;
      let bookingId = Number(idParam);
      if (!Number.isInteger(bookingId) || bookingId <= 0) {
        try {
          const body = await readJsonBody(req);
          bookingId = Number(body?.id);
        } catch {
          bookingId = NaN;
        }
      }

      if (!Number.isInteger(bookingId) || bookingId <= 0) {
        return sendJson(res, 400, { error: "Invalid booking ID." });
      }

      const rows = await sql`
        DELETE FROM bookings
        WHERE id = ${bookingId}
        RETURNING id
      `;
      if (rows.length === 0) {
        return sendJson(res, 404, { error: "Booking not found." });
      }

      return sendJson(res, 200, { ok: true, id: String(rows[0].id) });
    }

    return sendJson(res, 405, { error: "Method not allowed." });
  } catch (err) {
    console.error("API /api/bookings error:", err);
    if (err?.code === "DB_NOT_CONFIGURED") {
      return sendJson(res, 500, {
        error: "Database is not connected yet. Add Neon Postgres in Vercel Storage."
      });
    }
    return sendJson(res, 500, {
      error: "Database error while processing booking request."
    });
  }
}
