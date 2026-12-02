export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    
    // Global Native CORS Preflight Headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS, PUT, DELETE",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Access-Control-Max-Age": "86400",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    // --- CRYPTOGRAPHIC UTILITIES (Web Crypto API) ---
    const cryptoUtils = {
      // Robust PBKDF2 password derivation (Secure native替代 bcrypt)
      async hashPassword(password) {
        const encoder = new TextEncoder();
        const baseKey = await crypto.subtle.importKey(
          "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits", "deriveKey"]
        );
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iterations = 100000;
        
        const derivedKey = await crypto.subtle.deriveKey(
          { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
          baseKey,
          { name: "HMAC", hash: "SHA-256", length: 256 },
          true,
          ["sign"]
        );
        
        const exportedKey = await crypto.subtle.exportKey("raw", derivedKey);
        const hashBuffer = new Uint8Array(exportedKey);
        
        const saltHex = Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join('');
        const hashHex = Array.from(hashBuffer).map(b => b.toString(16).padStart(2, '0')).join('');
        
        return `pbkdf2_sha256$${iterations}$${saltHex}$${hashHex}`;
      },

      async verifyPassword(password, storedHash) {
        const parts = storedHash.split('$');
        if (parts.length !== 4) return false;
        const iterations = parseInt(parts[1], 10);
        const saltHex = parts[2];
        const originalHashHex = parts[3];
        
        const salt = new Uint8Array(saltHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
        const encoder = new TextEncoder();
        const baseKey = await crypto.subtle.importKey(
          "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits", "deriveKey"]
        );
        
        const derivedKey = await crypto.subtle.deriveKey(
          { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
          baseKey,
          { name: "HMAC", hash: "SHA-256", length: 256 },
          true,
          ["sign"]
        );
        
        const exportedKey = await crypto.subtle.exportKey("raw", derivedKey);
        const hashBuffer = new Uint8Array(exportedKey);
        const verifyHex = Array.from(hashBuffer).map(b => b.toString(16).padStart(2, '0')).join('');
        
        return verifyHex === originalHashHex;
      },

      // Stateless HMAC JWT Implementation
      async generateJWT(payload, secret) {
        const encoder = new TextEncoder();
        const header = { alg: "HS256", typ: "JWT" };
        const encodedHeader = btoa(JSON.stringify(header)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
        
        // Expiry set to 7 days
        payload.exp = Math.floor(Date.now() / 1000) + (7 * 24 * 60 * 60);
        const encodedPayload = btoa(JSON.stringify(payload)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
        
        const tokenInput = `${encodedHeader}.${encodedPayload}`;
        const key = await crypto.subtle.importKey(
          "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
        );
        const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(tokenInput));
        const encodedSignature = btoa(String.fromCharCode(...new Uint8Array(signature)))
          .replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
          
        return `${tokenInput}.${encodedSignature}`;
      },

      async verifyJWT(token, secret) {
        try {
          const parts = token.split('.');
          if (parts.length !== 3) return null;
          const [encodedHeader, encodedPayload, encodedSignature] = parts;
          
          const encoder = new TextEncoder();
          const tokenInput = `${encodedHeader}.${encodedPayload}`;
          const key = await crypto.subtle.importKey(
            "raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
          );
          
          // Reconstruct signature bytes safely
          const sigString = atob(encodedSignature.replace(/-/g, "+").replace(/_/g, "/"));
          const sigBytes = new Uint8Array(sigString.length);
          for (let i = 0; i < sigString.length; i++) sigBytes[i] = sigString.charCodeAt(i);
          
          const isValid = await crypto.subtle.verify("HMAC", key, sigBytes, encoder.encode(tokenInput));
          if (!isValid) return null;
          
          const payload = JSON.parse(atob(encodedPayload.replace(/-/g, "+").replace(/_/g, "/")));
          if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null; // Expired
          
          return payload;
        } catch {
          return null;
        }
      }
    };

    // --- AUTH MIDDLEWARE GUARDIAN ---
    const getAuthenticatedUser = async (request) => {
      const authHeader = request.headers.get("Authorization");
      if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
      const token = authHeader.split(" ")[1];
      return await cryptoUtils.verifyJWT(token, env.JWT_SECRET);
    };

    // ==========================================
    // BACKEND API ROUTER ROUTING LOGIC
    // ==========================================
    
    // --- SUBSCRIPTION & TRIAL HELPERS ---
    // Lazy migration: ensure subscription/trial columns exist
    const ensureSubColumns = async () => {
      try { await env.DB.prepare("SELECT is_subscribed, trial_ends_at FROM users LIMIT 1").all(); }
      catch {
        try { await env.DB.prepare("ALTER TABLE users ADD COLUMN is_subscribed INTEGER DEFAULT 0").run(); } catch (_) {}
        try { await env.DB.prepare("ALTER TABLE users ADD COLUMN trial_ends_at TEXT").run(); } catch (_) {}
      }
      // Stripe columns (added one by one; a missing column throws, which we swallow)
      for (const ddl of [
        "ALTER TABLE users ADD COLUMN stripe_customer_id TEXT",
        "ALTER TABLE users ADD COLUMN stripe_subscription_id TEXT",
        "ALTER TABLE users ADD COLUMN subscription_status TEXT",
        "ALTER TABLE users ADD COLUMN subscription_current_period_end TEXT",
      ]) { try { await env.DB.prepare(ddl).run(); } catch (_) {} }
      // Idempotency log for Stripe webhook deliveries (a replayed event_id is a no-op)
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS stripe_events (
        event_id TEXT PRIMARY KEY, type TEXT, received_at TEXT DEFAULT (datetime('now'))
      )`).run();
      // Paid-but-no-account-yet: checkout completed before the buyer registered.
      // Applied on register / login / /api/auth/me, then the row is deleted.
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS pending_subscriptions (
        email TEXT PRIMARY KEY, stripe_customer_id TEXT, stripe_subscription_id TEXT,
        status TEXT, created_at TEXT DEFAULT (datetime('now'))
      )`).run();
    };
    // If this email paid via Stripe before creating an account, activate it now.
    // Returns true when a pending subscription was applied.
    const applyPendingSubscription = async (email) => {
      if (!email) return false;
      const pending = await env.DB.prepare("SELECT * FROM pending_subscriptions WHERE email = ?").bind(email).first();
      if (!pending) return false;
      const active = pending.status === "active" || pending.status === "trialing";
      await env.DB.prepare(`UPDATE users SET is_subscribed = ?, stripe_customer_id = ?, stripe_subscription_id = ?, subscription_status = ? WHERE email = ?`)
        .bind(active ? 1 : 0, pending.stripe_customer_id || null, pending.stripe_subscription_id || null, pending.status || null, email).run();
      await env.DB.prepare("DELETE FROM pending_subscriptions WHERE email = ?").bind(email).run();
      return active;
    };
    // Trial is active when trial_ends_at is in the future (SQLite UTC 'YYYY-MM-DD HH:MM:SS')
    const trialIsActive = (u) => {
      if (!u || !u.trial_ends_at) return false;
      const iso = u.trial_ends_at.includes('T') ? u.trial_ends_at : u.trial_ends_at.replace(' ', 'T') + 'Z';
      return new Date(iso).getTime() > Date.now();
    };
    const TRIAL_DAYS = 14;

    // Auth Endpoint: Register User (new accounts start a 14-day free trial)
    if (url.pathname === "/api/auth/register" && request.method === "POST") {
      try {
        const { name, email, password, role } = await request.json();
        if (!name || !email || !password) return new Response(JSON.stringify({ error: "Missing parameters" }), { status: 400, headers: corsHeaders });
        
        const id = crypto.randomUUID();
        const hashedPassword = await cryptoUtils.hashPassword(password);
        const assignedRole = role === "admin" ? "admin" : "crew"; // Default protection boundary
        
        await ensureSubColumns();
        await env.DB.prepare("INSERT INTO users (id, name, email, password_hash, role, trial_ends_at) VALUES (?, ?, ?, ?, ?, datetime('now', '+" + TRIAL_DAYS + " days'))")
          .bind(id, name, email, hashedPassword, assignedRole).run();
        // Paid before registering? Activate immediately instead of paywalling.
        await applyPendingSubscription(email);

        return new Response(JSON.stringify({ success: true, userId: id, trial_days: TRIAL_DAYS }), { status: 201, headers: { ...corsHeaders, "Content-Type": "application/json" } });
      } catch (err) {
        return new Response(JSON.stringify({ error: "User registration failed or email conflict", details: err.message }), { status: 400, headers: corsHeaders });
      }
    }

    // Setup Endpoint: Re-hash the seed admin password so login works
    if (url.pathname === "/api/setup" && request.method === "POST") {
      try {
        const adminUser = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind("admin@contractor.local").first();
        if (!adminUser) return new Response(JSON.stringify({ error: "No admin seed user found" }), { status: 404, headers: corsHeaders });
        
        const newHash = await cryptoUtils.hashPassword("Admin123!");
        await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(newHash, adminUser.id).run();
        return new Response(JSON.stringify({ success: true, message: "Admin password re-hashed successfully" }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      } catch (err) {
        return new Response(JSON.stringify({ error: "Setup failed", details: err.message }), { status: 500, headers: corsHeaders });
      }
    }

    // Auth Endpoint: Login User
    if (url.pathname === "/api/auth/login" && request.method === "POST") {
      try {
        const { email, password } = await request.json();
        const user = await env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
        if (!user) return new Response(JSON.stringify({ error: "Invalid credentials" }), { status: 401, headers: corsHeaders });
        
        let validPassword = await cryptoUtils.verifyPassword(password, user.password_hash);
        
        // Auto-fix: if the stored hash is the static seed placeholder, re-hash it properly
        if (!validPassword && user.password_hash.includes('$salt12345$')) {
          // This is the seed placeholder — rehash with real crypto and try again
          const newHash = await cryptoUtils.hashPassword("Admin123!");
          await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(newHash, user.id).run();
          // Re-verify with new hash only if the provided password is the default
          if (password === "Admin123!") {
            validPassword = true;
          }
        }
        
        if (!validPassword) return new Response(JSON.stringify({ error: "Invalid credentials" }), { status: 401, headers: corsHeaders });

        // Subscription + trial: ensure columns exist, then read status
        await ensureSubColumns();
        // Paid after registering? Activate now so the paywall lifts on this login.
        await applyPendingSubscription(email);
        const subscribed = user.is_subscribed === 1 ? 1 : 0;
        // Grant a fresh trial to pre-existing accounts that never had one
        if (!subscribed && !user.trial_ends_at) {
          await env.DB.prepare("UPDATE users SET trial_ends_at = datetime('now', '+" + TRIAL_DAYS + " days') WHERE id = ?").bind(user.id).run();
          const refreshed = await env.DB.prepare("SELECT trial_ends_at FROM users WHERE id = ?").bind(user.id).first();
          user.trial_ends_at = refreshed ? refreshed.trial_ends_at : null;
        }
        const trial_active = trialIsActive(user);

        const token = await cryptoUtils.generateJWT({ id: user.id, name: user.name, email: user.email, role: user.role, subscribed, trial_active }, env.JWT_SECRET);
        return new Response(JSON.stringify({ token, user: { name: user.name, email: user.email, role: user.role, subscribed, trial_active, trial_ends_at: user.trial_ends_at || null } }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
      } catch (err) {
        return new Response(JSON.stringify({ error: "Server login error", details: err.message }), { status: 500, headers: corsHeaders });
      }
    }

    // --- STRIPE WEBHOOK: automatic subscription activation ---
    // POST /api/webhooks/stripe — NO auth token; authenticity comes only from
    // the Stripe-Signature header verified against env.STRIPE_WEBHOOK_SECRET.
    // Placed BEFORE the protected-route interceptor on purpose: Stripe calls
    // this with no Bearer token, so it must never reach the auth guard.
    // Env required (set as a Cloudflare secret, never in wrangler.json):
    //   STRIPE_WEBHOOK_SECRET = whsec_... signing secret of the Stripe
    //   webhook endpoint pointed at https://crm.techguruofficial.us/api/webhooks/stripe
    //   (test mode: the test endpoint's whsec_... on the demo worker instead).
    // Flow: checkout.session.completed activates by buyer email (or, if the
    // buyer has no account yet, records a pending_subscriptions row that
    // register/login apply on next sign-in). customer.subscription.* events
    // update by stripe_customer_id so renewals, past-due and cancellations
    // stay in sync. Every event_id is logged in stripe_events first, so a
    // Stripe retry/replay is a 200 no-op, never a double activation.
    // No welcome email is sent here: this app has no server-side mail path
    // (frontend review emails are mailto: only). Stripe's own payment-link
    // receipt is the confirmation the buyer gets today.
    if (url.pathname === "/api/webhooks/stripe" && request.method === "POST") {
      const fail = (status, error) => new Response(JSON.stringify({ error }), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
      if (!env.STRIPE_WEBHOOK_SECRET) return fail(500, "not_configured");
      const payload = await request.text();
      const sigHeader = request.headers.get("stripe-signature") || "";
      // Parse "t=<timestamp>,v1=<sig>[,v1=<sig>...]" and verify HMAC-SHA256
      // over "<timestamp>.<raw payload>" (Stripe's documented scheme).
      const verifyStripeSignature = async (header, rawBody, secret) => {
        try {
          const parts = Object.fromEntries(header.split(",").map((kv) => {
            const i = kv.indexOf("="); return [kv.slice(0, i), kv.slice(i + 1)];
          }));
          const ts = parseInt(parts.t || "0", 10);
          if (!ts || Math.abs(Date.now() / 1000 - ts) > 300) return false; // 5-min tolerance
          const sigs = header.split(",").filter((kv) => kv.startsWith("v1=")).map((kv) => kv.slice(3));
          if (sigs.length === 0) return false;
          const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
          const data = new TextEncoder().encode(`${ts}.${rawBody}`);
          for (const hex of sigs) {
            const bytes = new Uint8Array(hex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
            if (await crypto.subtle.verify("HMAC", key, bytes, data)) return true;
          }
          return false;
        } catch { return false; }
      };
      if (!(await verifyStripeSignature(sigHeader, payload, env.STRIPE_WEBHOOK_SECRET))) {
        return fail(400, "invalid_signature");
      }
      let event;
      try { event = JSON.parse(payload); } catch { return fail(400, "invalid_payload"); }
      if (!event || !event.id || !event.type) return fail(400, "invalid_event");
      await ensureSubColumns();
      // Idempotency first: a replayed delivery must not re-activate or re-extend.
      const seen = await env.DB.prepare("SELECT event_id FROM stripe_events WHERE event_id = ?").bind(event.id).first();
      if (seen) return new Response(JSON.stringify({ received: true, already_processed: true }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      await env.DB.prepare("INSERT OR IGNORE INTO stripe_events (event_id, type) VALUES (?, ?)").bind(event.id, event.type).run();

      const activateByEmail = async (email, customerId, subscriptionId, status) => {
        if (!email) return { applied: false, reason: "no_email" };
        const result = await env.DB.prepare(
          "UPDATE users SET is_subscribed = 1, stripe_customer_id = ?, stripe_subscription_id = ?, subscription_status = ? WHERE email = ?"
        ).bind(customerId || null, subscriptionId || null, status || "active", email).run();
        if (result.changes > 0) return { applied: true, via: "user" };
        await env.DB.prepare(
          "INSERT OR REPLACE INTO pending_subscriptions (email, stripe_customer_id, stripe_subscription_id, status) VALUES (?, ?, ?, ?)"
        ).bind(email, customerId || null, subscriptionId || null, status || "active").run();
        return { applied: true, via: "pending" };
      };
      const updateByCustomerId = async (customerId, subscriptionId, status, periodEndUnix) => {
        if (!customerId) return { applied: false, reason: "no_customer" };
        const user = await env.DB.prepare("SELECT * FROM users WHERE stripe_customer_id = ?").bind(customerId).first();
        if (!user) return { applied: false, reason: "no_matching_user" };
        const keepAccess = status === "active" || status === "trialing" || status === "past_due";
        const periodEnd = periodEndUnix
          ? new Date(periodEndUnix * 1000).toISOString().slice(0, 19).replace("T", " ")
          : user.subscription_current_period_end || null;
        await env.DB.prepare(
          "UPDATE users SET is_subscribed = ?, stripe_subscription_id = ?, subscription_status = ?, subscription_current_period_end = ? WHERE id = ?"
        ).bind(keepAccess ? 1 : 0, subscriptionId || user.stripe_subscription_id || null, status || null, periodEnd, user.id).run();
        if (keepAccess) await env.DB.prepare("DELETE FROM pending_subscriptions WHERE email = ?").bind(user.email).run();
        return { applied: true, via: "user", subscribed: keepAccess ? 1 : 0 };
      };

      let outcome = { received: true, ignored: true };
      try {
        if (event.type === "checkout.session.completed") {
          const s = event.data.object || {};
          const email = (s.customer_details && s.customer_details.email) || s.customer_email || null;
          outcome = await activateByEmail(email, s.customer || null, s.subscription || null, "active");
        } else if (event.type === "customer.subscription.created" || event.type === "customer.subscription.updated") {
          const sub = event.data.object || {};
          outcome = await updateByCustomerId(sub.customer || null, sub.id || null, sub.status || null, sub.current_period_end || null);
        } else if (event.type === "customer.subscription.deleted") {
          const sub = event.data.object || {};
          outcome = await updateByCustomerId(sub.customer || null, sub.id || null, "canceled", sub.current_period_end || null);
        }
      } catch (err) {
        return fail(500, "webhook_handler_error");
      }
      return new Response(JSON.stringify({ received: true, type: event.type, ...outcome }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    // --- PROTECTED ROUTE BOUNDARY INTERCEPTOR ---
    if (url.pathname.startsWith("/api/")) {
      const user = await getAuthenticatedUser(request);
      if (!user) {
        return new Response(JSON.stringify({ error: "Unauthorized access token" }), { status: 401, headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // Fresh subscription/trial status for the current user (always allowed with a valid token)
      if (url.pathname === "/api/auth/me" && request.method === "GET") {
        await ensureSubColumns();
        await applyPendingSubscription(user.email);
        const fresh = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
        if (!fresh) return new Response(JSON.stringify({ error: "User not found" }), { status: 401, headers: corsHeaders });
        const subscribed = fresh.is_subscribed === 1 ? 1 : 0;
        const trial_active = trialIsActive(fresh);
        return new Response(JSON.stringify({ user: { name: fresh.name, email: fresh.email, role: fresh.role, subscribed, trial_active, trial_ends_at: fresh.trial_ends_at || null } }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // Product access enforcement: every other protected route needs an active
      // subscription or an active trial (auth endpoints stay open for status checks)
      if (!url.pathname.startsWith("/api/auth/")) {
        if (user.subscribed !== 1 && user.trial_active !== true) {
          return new Response(JSON.stringify({ error: "Active subscription or trial required", trial_required: true }), { status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" } });
        }
      }
      
      // CRM Endpoint: Fetch All Customers
      if (url.pathname === "/api/customers" && request.method === "GET") {
        const { results } = await env.DB.prepare("SELECT * FROM customers ORDER BY created_at DESC").all();
        return new Response(JSON.stringify(results), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // CRM Endpoint: Create a Customer
      if (url.pathname === "/api/customers" && request.method === "POST") {
        const { name, phone, email, address, status, invoice_value } = await request.json();
        const id = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO customers (id, name, phone, email, address, status, invoice_value) VALUES (?, ?, ?, ?, ?, ?, ?)")
          .bind(id, name, phone, email, address, status || 'Lead', invoice_value || 0.0).run();
        return new Response(JSON.stringify({ success: true, id }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // Time Tracker Endpoint: Clock In
      if (url.pathname === "/api/time/clockin" && request.method === "POST") {
        const { customer_id, notes } = await request.json();
        // Enforce safety constraint: Ensure worker is not already clocked in somewhere else
        const activeLog = await env.DB.prepare("SELECT id FROM time_logs WHERE user_id = ? AND clock_out IS NULL").bind(user.id).first();
        if (activeLog) return new Response(JSON.stringify({ error: "Active log detected. Clock out first." }), { status: 400, headers: corsHeaders });

        const id = crypto.randomUUID();
        await env.DB.prepare("INSERT INTO time_logs (id, user_id, customer_id, clock_in, notes) VALUES (?, ?, ?, datetime('now'), ?)")
          .bind(id, user.id, customer_id || null, notes || "").run();
        return new Response(JSON.stringify({ success: true, id }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // Time Tracker Endpoint: Clock Out
      if (url.pathname === "/api/time/clockout" && request.method === "POST") {
        const result = await env.DB.prepare("UPDATE time_logs SET clock_out = datetime('now') WHERE user_id = ? AND clock_out IS NULL").bind(user.id).run();
        if (result.changes === 0) return new Response(JSON.stringify({ error: "No active clock-in log found to close." }), { status: 404, headers: corsHeaders });
        return new Response(JSON.stringify({ success: true }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // Admin Data Fetch: View Complete Timesheet Ledger
      if (url.pathname === "/api/admin/timesheets" && request.method === "GET") {
        if (user.role !== 'admin') return new Response(JSON.stringify({ error: "Forbidden: Admin clearance required" }), { status: 403, headers: corsHeaders });
        const { results } = await env.DB.prepare(`
          SELECT tl.*, u.name as crew_name, c.name as customer_name 
          FROM time_logs tl 
          JOIN users u ON tl.user_id = u.id 
          LEFT JOIN customers c ON tl.customer_id = c.id 
          ORDER BY tl.clock_in DESC
        `).all();
        return new Response(JSON.stringify(results), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // Admin: Activate a subscription for a user by email (subscription gate control)
      if (url.pathname === "/api/admin/subscribe" && request.method === "POST") {
        if (user.role !== 'admin') return new Response(JSON.stringify({ error: "Forbidden: Admin clearance required" }), { status: 403, headers: corsHeaders });
        const { email } = await request.json();
        if (!email) return new Response(JSON.stringify({ error: "Missing email" }), { status: 400, headers: corsHeaders });
        try { await env.DB.prepare("ALTER TABLE users ADD COLUMN is_subscribed INTEGER DEFAULT 0").run(); } catch (_) {}
        const result = await env.DB.prepare("UPDATE users SET is_subscribed = 1 WHERE email = ?").bind(email).run();
        return new Response(JSON.stringify({ success: true, activated: result.changes }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }

      // --- CREW FILE UPLOADS (R2 object storage + D1 metadata) ---
      // Lazy-create the uploads metadata table on first use
      const ensureUploadsTable = async () => {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS uploads (
          id TEXT PRIMARY KEY,
          customer_id TEXT NOT NULL,
          user_id TEXT NOT NULL,
          filename TEXT NOT NULL,
          content_type TEXT NOT NULL,
          size INTEGER NOT NULL,
          r2_key TEXT NOT NULL,
          created_at TEXT DEFAULT (datetime('now'))
        )`).run();
      };

      // Upload a file: POST /api/uploads { customer_id, filename, content_type, data (base64) }
      if (url.pathname === "/api/uploads" && request.method === "POST") {
        if (!env.UPLOADS) return new Response(JSON.stringify({ error: "File storage not configured on this worker" }), { status: 501, headers: corsHeaders });
        try {
          const { customer_id, filename, content_type, data } = await request.json();
          if (!customer_id || !filename || !data) return new Response(JSON.stringify({ error: "Missing customer_id, filename, or data" }), { status: 400, headers: corsHeaders });
          // Verify the customer exists
          const customer = await env.DB.prepare("SELECT id FROM customers WHERE id = ?").bind(customer_id).first();
          if (!customer) return new Response(JSON.stringify({ error: "Customer not found" }), { status: 404, headers: corsHeaders });
          // Decode base64 -> bytes, enforce 10 MB cap
          const binStr = atob(data);
          if (binStr.length > 10 * 1024 * 1024) return new Response(JSON.stringify({ error: "File too large (10 MB max)" }), { status: 413, headers: corsHeaders });
          const bytes = new Uint8Array(binStr.length);
          for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
          const safeName = String(filename).replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120) || "file";
          const id = crypto.randomUUID();
          const r2Key = "customers/" + customer_id + "/" + id + "-" + safeName;
          await env.UPLOADS.put(r2Key, bytes, { httpMetadata: { contentType: content_type || "application/octet-stream" } });
          await ensureUploadsTable();
          await env.DB.prepare("INSERT INTO uploads (id, customer_id, user_id, filename, content_type, size, r2_key) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(id, customer_id, user.id, safeName, content_type || "application/octet-stream", bytes.length, r2Key).run();
          return new Response(JSON.stringify({ success: true, id, filename: safeName, size: bytes.length }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: "Upload failed", details: err.message }), { status: 500, headers: corsHeaders });
        }
      }

      // List files for a customer: GET /api/uploads?customer_id=...
      if (url.pathname === "/api/uploads" && request.method === "GET") {
        try {
          await ensureUploadsTable();
          const customerId = url.searchParams.get("customer_id");
          if (!customerId) return new Response(JSON.stringify({ error: "Missing customer_id" }), { status: 400, headers: corsHeaders });
          const { results } = await env.DB.prepare("SELECT id, customer_id, filename, content_type, size, created_at FROM uploads WHERE customer_id = ? ORDER BY created_at DESC")
            .bind(customerId).all();
          return new Response(JSON.stringify(results), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: "Failed to list uploads", details: err.message }), { status: 500, headers: corsHeaders });
        }
      }

      // Serve or delete a single file: GET / DELETE /api/uploads/:id
      if (url.pathname.startsWith("/api/uploads/") && (request.method === "GET" || request.method === "DELETE")) {
        if (!env.UPLOADS) return new Response(JSON.stringify({ error: "File storage not configured on this worker" }), { status: 501, headers: corsHeaders });
        try {
          await ensureUploadsTable();
          const fileId = url.pathname.slice("/api/uploads/".length).split("/")[0];
          const meta = await env.DB.prepare("SELECT * FROM uploads WHERE id = ?").bind(fileId).first();
          if (!meta) return new Response(JSON.stringify({ error: "File not found" }), { status: 404, headers: corsHeaders });
          if (request.method === "DELETE") {
            await env.UPLOADS.delete(meta.r2_key);
            await env.DB.prepare("DELETE FROM uploads WHERE id = ?").bind(fileId).run();
            return new Response(JSON.stringify({ success: true }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
          }
          const obj = await env.UPLOADS.get(meta.r2_key);
          if (!obj) return new Response(JSON.stringify({ error: "File missing from storage" }), { status: 404, headers: corsHeaders });
          return new Response(obj.body, { headers: { ...corsHeaders, "Content-Type": meta.content_type, "Content-Disposition": 'inline; filename="' + meta.filename.replace(/"/g, "") + '"', "Cache-Control": "private, max-age=3600" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: "File request failed", details: err.message }), { status: 500, headers: corsHeaders });
        }
      }

      // --- BUSINESS BRANDING (per-user logo, R2 + D1) ---
      const ensureBrandingTable = async () => {
        await env.DB.prepare(`CREATE TABLE IF NOT EXISTS branding (
          user_id TEXT PRIMARY KEY,
          r2_key TEXT NOT NULL,
          updated_at TEXT DEFAULT (datetime('now'))
        )`).run();
      };

      // Upload/replace logo: POST /api/branding/logo { filename, content_type, data (base64) }
      if (url.pathname === "/api/branding/logo" && request.method === "POST") {
        if (!env.UPLOADS) return new Response(JSON.stringify({ error: "File storage not configured on this worker" }), { status: 501, headers: corsHeaders });
        try {
          const { filename, content_type, data } = await request.json();
          if (!data) return new Response(JSON.stringify({ error: "Missing image data" }), { status: 400, headers: corsHeaders });
          if (!String(content_type || "").startsWith("image/")) return new Response(JSON.stringify({ error: "Logo must be an image file" }), { status: 400, headers: corsHeaders });
          const binStr = atob(data);
          if (binStr.length > 2 * 1024 * 1024) return new Response(JSON.stringify({ error: "Logo too large (2 MB max)" }), { status: 413, headers: corsHeaders });
          const bytes = new Uint8Array(binStr.length);
          for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
          const ext = String(filename || "logo.png").split(".").pop().toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 5) || "png";
          const r2Key = "branding/" + user.id + "/logo." + ext;
          await env.UPLOADS.put(r2Key, bytes, { httpMetadata: { contentType: content_type } });
          await ensureBrandingTable();
          await env.DB.prepare("INSERT INTO branding (user_id, r2_key) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET r2_key = excluded.r2_key, updated_at = datetime('now')")
            .bind(user.id, r2Key).run();
          return new Response(JSON.stringify({ success: true }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: "Logo upload failed", details: err.message }), { status: 500, headers: corsHeaders });
        }
      }

      // Logo status: GET /api/branding/logo -> { has_logo: true/false }
      if (url.pathname === "/api/branding/logo" && request.method === "GET") {
        try {
          await ensureBrandingTable();
          const row = await env.DB.prepare("SELECT r2_key FROM branding WHERE user_id = ?").bind(user.id).first();
          return new Response(JSON.stringify({ has_logo: !!row }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
        } catch (err) {
          return new Response(JSON.stringify({ has_logo: false }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
        }
      }

      // Serve logo bytes: GET /api/branding/logo/file
      if (url.pathname === "/api/branding/logo/file" && request.method === "GET") {
        if (!env.UPLOADS) return new Response(JSON.stringify({ error: "File storage not configured" }), { status: 501, headers: corsHeaders });
        try {
          await ensureBrandingTable();
          const row = await env.DB.prepare("SELECT r2_key FROM branding WHERE user_id = ?").bind(user.id).first();
          if (!row) return new Response(JSON.stringify({ error: "No logo set" }), { status: 404, headers: corsHeaders });
          const obj = await env.UPLOADS.get(row.r2_key);
          if (!obj) return new Response(JSON.stringify({ error: "Logo missing from storage" }), { status: 404, headers: corsHeaders });
          return new Response(obj.body, { headers: { ...corsHeaders, "Content-Type": obj.httpMetadata?.contentType || "image/png", "Cache-Control": "private, max-age=3600" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: "Logo fetch failed", details: err.message }), { status: 500, headers: corsHeaders });
        }
      }

      // Remove logo: DELETE /api/branding/logo
      if (url.pathname === "/api/branding/logo" && request.method === "DELETE") {
        if (!env.UPLOADS) return new Response(JSON.stringify({ error: "File storage not configured" }), { status: 501, headers: corsHeaders });
        try {
          await ensureBrandingTable();
          const row = await env.DB.prepare("SELECT r2_key FROM branding WHERE user_id = ?").bind(user.id).first();
          if (row) {
            try { await env.UPLOADS.delete(row.r2_key); } catch (_) {}
            await env.DB.prepare("DELETE FROM branding WHERE user_id = ?").bind(user.id).run();
          }
          return new Response(JSON.stringify({ success: true }), { headers: { ...corsHeaders, "Content-Type": "application/json" } });
        } catch (err) {
          return new Response(JSON.stringify({ error: "Logo removal failed", details: err.message }), { status: 500, headers: corsHeaders });
        }
      }
    }

    // ==========================================
    // PWA ASSETS (manifest, service worker, icons)
    // ==========================================
    // robots.txt — keep search crawlers out of the auth-gated API.
    // Google Search Console reported 401s on /api/* (e.g. /api/uploads,
    // /api/branding/logo/file) because the SPA fallback served the app
    // shell for /robots.txt, so no crawl rules existed. The API requires
    // auth by design; this just stops crawlers from trying it.
    if (request.method === "GET" && url.pathname === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /api/\n", { headers: { "Content-Type": "text/plain", "Cache-Control": "public, max-age=3600" } });
    }
    if (request.method === "GET" && url.pathname === "/manifest.json") {
      return new Response(PWA_MANIFEST, { headers: { ...corsHeaders, "Content-Type": "application/manifest+json", "Cache-Control": "public, max-age=3600" } });
    }
    if (request.method === "GET" && url.pathname === "/sw.js") {
      return new Response(PWA_SW, { headers: { ...corsHeaders, "Content-Type": "application/javascript", "Cache-Control": "public, max-age=3600" } });
    }
    if (request.method === "GET" && (url.pathname === "/icons/icon-192.png" || url.pathname === "/icons/icon-512.png" || url.pathname === "/icons/icon-maskable-512.png" || url.pathname === "/apple-touch-icon.png")) {
      if (!env.UPLOADS) return new Response("Storage not configured", { status: 501, headers: corsHeaders });
      const obj = await env.UPLOADS.get("pwa" + url.pathname);
      if (!obj) return new Response("Icon not found", { status: 404, headers: corsHeaders });
      return new Response(obj.body, { headers: { ...corsHeaders, "Content-Type": "image/png", "Cache-Control": "public, max-age=3600" } });
    }

    // ==========================================
    // FRONTEND UI PORTAL DELIVERY (SPA)
    // ==========================================
    if (request.method === "GET" && !url.pathname.startsWith("/api/")) {
      const html = generateFrontendHTML(env.SUBSCRIBE_URL || "", env.DEMO_VIDEO_URL || "");
      return new Response(html, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    return new Response(JSON.stringify({ error: "Endpoint Route Not Found" }), { status: 404, headers: corsHeaders });
  }
};

// ==========================================
// TECHGURU BRAND ASSETS
// ==========================================
const TECHGURU_LOGO_B64 = "UklGRiIQAABXRUJQVlA4IBYQAADQNwCdASpgAGAAPiUOhkIhheK1yQYAkS2AF6JjkLvyj8vfZKp39d+7X7k/6TopSv+unwn+s/tv4+fBj/GezD9I/6b3CP1W/0X9r/cPtdeYb9hv+F/dPdU9H/+K9QX+u/1/rRvQA/YX0pf1y+E39tf13+Bb9T/+5efH2v8PfNXw1+MfZ3+5f+L/Oc5fpbzH/j/2z++/lL+7X+v+W++n41f2vqBfjv80/uf5Wf2n9wOQSAF9VP89/c/2X/u37c9KP2A/3P5AfQB/K/6H/ffyR/ez6s71P7f/w/YA/mP9g/135Mf3D5GP8z/K/lV7hvoz/e/5j94P8h9hX8q/on+Q/t37nf3b/9/WL7Ev2z9jf9cnRwAtGSSYfNx2+L5tXlF09h+ACuXWfjxwnfQ+4uYOXwQGZ1Eiib/3VWI7IFauJeBCdHhEOCcyaST1LaENjOGhrXsrmD78pFaIz/cnEqaMwSaLSibYfdjGNolGxUKDP6VrsidyAH5hEvdqWbR2mliMzF8MZ2iAOgb5LC6p1DSBkxPPNwLg+K4jVdkjNncZOSiedGSUv6COh4djTMcRy8PaRaMrabsSsY9jrWMNZUuaJFIwt98JPvcAAAD+//8DQDB9nWPkOM8NhCy/8QnlcUdmKqUMfEPfdr7gk7uRmHKB/LRvyiXjDFy9aFSgdHtEIn2N6G03QYhi3Jxn7sNPbkKqyM1ylm5OX4RKFNP9gH//usFfRQwE0l7W3EaBWOfKAXvhDWd1jihKTr+ZA37Bhr6diS7yWWOGjoxb6qLHHvkyOPJpQEDr5OAAvCWsiV33vm53y4Ve8JQsS1+MzM1/e5/BfU6809CiWxHQoZjFIygBVV4iU07Z35AxCWSUrHKHFw7pi5D6//HK7kiGuL4Hnxczhy2ZxexQnmjLzR/wnddafogxyxHwNw0pp9dGnXr9Mcp6iDEFczMVMWe34l+1qGCUVRz0/0rK1xODwsnejyf/wp8LWJQxGUCSkgNnZmJMnAID8DEvsXiFzVt/ajKqvyXABUC+LnmHgIvHajprmGdLmAwoDBCfuTDrdEj7klU8fT0Uvh9zM1j+RkDkNh76IB0yK+tgocU8MCm2tpoV2nzHR2KOI7a4fcgsGXWZJDJCgCWaTnCFzMG5ux2Xa5jQYh3/DeoHTIf98wA3+GmhY50qXiSSkCGJSSIAK0pxtOVZ7PA+mkb/Vco6DEnkNg7Irus88AIiBtcXjdr/hQPfJK4q4sqdymH00/ttnfqim5jvyfxcUpGcacHnMzVy6EqmvvCcl5gWnz55OhVWbrmbHYk5Z7MgVPVqpCUU65LElw6+bB9ByOHxVKEjpRB+LUY+Jsvy9vkQwn0I+N1XRjHcN5oROj9ViNjPVq6a8d/XyQZEhbu241DUhMht7MfwZ0jHv+WCDvAEK0KXTL7oqTIPWNH2pQMJOM0gcegxcnw+xf0ofRh8XpWv8oZZXKttf0ZphqRzFU/UnlLQm5ByiKXcHnP3APa0DlTcpWYyh/Z+33TMIUdTqbzW/rMPSmPoa7bpcJoeyKCkPoPJOw7ItEfqeob22vRZs1IUPBAbZ9ieaDT/xKvO7VqgMeNMtBrjA36Ze5YTCyoszlw71koPL8sBpI5wwX4BetojJpnMGaPb/GED8Xei6rAGV4RA5bNy7HJnsTtdkX+CNfEOrPdghsf3VxMCyvzD+YkOcklC1pYtAH+vSzBNaPHn7lmtDnZGovbjWqRwSDhZORgiwK7FSMP1v4CLMMjDmRMZ/XsBYKQpPZNBn2JM9hl5Muiqp8Lb3usITOFRjJM56wiJgj4Qdf6qEkAdQh7imOgXsBL56WE+i7GT60/EVCGZVvFrE0ygxyAVRlBo/8EJcWj1tYRvFF0w+emZEPuRgopooft02Ul2CWW+9OLzKAfScFY0BbQXq98qSY0UUVblpfYjfnz57C+BaJI2d1RgmAgJBFy3gBxmSoZuTcqweiM5PYt9DxL+fASlRnuNf33twyXff56/B6eCtQmvb556iY+9YJ7b9dbqB8SRtaUBU9HfBqQClzGBbCqb6QjtTF22mmecsAwMuBRc9K434u/TbE/ik9ndDJ8rHxWzel/1IKKIv6SbVB2IyKb6slRTBM1x8aoF8B0MFVrzjwb6qSzKXUKNxUyxXo9eVLrBfv0+PWS6e3WUWTA9XMc8WYk8iK77+xiiDo/Cn6Zq4T19qvVSZ1mJzkPPsGJj1jRdjiSeWTkGD4u2Sgi8xaWzOh/YOoncaDZ5Af4MF2UTItD9fhl/6lPK77QJgrTzVoY3/hn7FT/FAP9bA9ydBEroYqaf/yDH+5sOkGPlS9v/CjhqP3lPqAn+vnvv4eGOIb2oQF+/tsm83p2kwqv+oxL0B7jllDAucuLliExOE19DvWydj6THcdhMwgIa2Uqhcwp0J+arZFVhLxZQzbhEYUnmrx3bURXHsW5infKZsz2c28BptLjupxm+HGYT657S3CqpUf2RYCJoQ7egX/GKGogu3B7DQrlDOunF/+rhGrVsE9ceIDqIjnNDVePxKdPv2Bo4Px9ABKXwA2oFHDK6/+YbW4S4vqw+xePhEVWMeMFmZtTf84v3WLmOMeRd14LCFh3xr7pS1qbCUlq4jqKqF/eMT6e0RqhZN2VNjfkDeG8hinkjThqSEJ8FZgTOzK82q5aKdFTAk04hiGFfkvWsVJd4TRgjyrTUWkklb/u8p4vjzfGLxiwDTg/NhCeyhCDoG8n/shS5tpxsM094EnbPIno22Sp2qihPDiG4HgeMWfSAv9meG82BkGIAWnLcaeVhHX3P/p4PXk8eNF0STfIj1U6pMiNPRCi7EBzUn6uyxHJSKqQ4DH0k/dN4fBAUA3bxvqH5jeIHNnorsrfHKo4we0GFW59E4zSQ5XmAjiemZdNMSHWDb2oxvDjIfn8r+yrik6xI7YcZe+q8UOzvtxlp9rbwmH83awYCwc0ZgM0yIIJatUDgWpakKb43VCnutwnHeX8P3FHEdU8qk6MV87ndzYRbTSxh+P7PrDHrc1Lp0KVviUy/azBNBcEbGR9bRGDcCTSRKuLFD7Baxn05EmAQ6behWL5l4lVkIvl+3ig+IGO2qKwn5Cz+gbq4KCF/FZFgWi/FnaigiX+0E7m8xG+G3JNd2jC6KFepYVkBWHKqn0SCck4Map6iKL5/fQb7Nq//DUONUeaBmCkWSAtdM8Ongadd6yRB/c8LPoWbc9guVTf9Ri4sCug48aPlhT5OFFO728/A6Q+CfXgPmc7D4AOIUwTLwW7/yZOOcANQN2XFonDgO8sLYkAF3XVnvpRzWhs9PYQvf94n+8JzYBy6cYmScWNj6Lqst/EGhf/U309GqYJtLagdWuP/OT2pdcs4Tlb3kBwCptKX5oJQoS0p+sl3VmLRjPk+4BWnmR6fHUzDEz6rArLOY1R2kRvZ1P+3zZufKOxvAtZvqGL5l9aYK4FfsARoJhdiXxc8z0UEqjKc2sPrp7Ee3qE2+7L2gfYjuHDJp1XkgIqN92fRyh7BxZfeClynSSZZf383oUfX52rrt0W0jeH+6OdP6zQV5Hvvd4zGHNQ7TJvpuVsPIbEYX7H+C+QcB3D5N/wJk9Q+/Wx7uzabZK77iK4JtDmBOqLYbmFQWfYgSl53bkjr35HBJMw9rqR8P3uwsmphYDbi5QyxNFcaoqvcwhq+NfNnwvmf6ajc9Sq6U02/sItMT0Zd/VPcpTIxxnam7YvZT4bZpS+haiHDrPWPgN3JZn37rChLSp2ZUh/B3nrVqWdvswf6bgi4alv3DuPGy6ZSoWmQM9cP5D//cJP+rdUqz6e5xXgCM/SeyJO5+5i7R7mfN5byExgEzzJiRzhrbr5mHHDWfZk+QJjm9qVnMrn0VhLVT2eXFWzKgJgLQFIIDN8jLemLV7Ch1BY1XhVziRpQwaGjLhZxiE7Wz+fOaFofj6Cbz+inDklwZeDx68ZVaqfgUt74zJJefR5X/YqGxN+m3HGx+VS+6nUu0jqqpyfB2dxeusWcYF39HbBIagN9xyTzh3vclTgSV2YGEpeRXwGuLuu+dSCh7DFWxKAi0h+aFP3wEhVH5zpcYw2VjQa4WcBQUBjpTdcROki7og9m3yYSHoU2xAceQnwtA38QStTaqDvHLsgMwsfSiUkqJnTL2/ha2V8Ln/0wnT7o5903iosEibe9cL805FUp1bSm5TEEjNYHOV4Tn3PEudlgpwH1AlFTgd+bNAHuVdGTvV0V/l5bFOLnEVjdGBtF/AVD5ai2yhDaYND3PyyWlc7pHiNMy4Y7px+yX1+pD/dIBdUSKcNcXjrdjMpxyN6Q8qzK48hNhSaO5C7JE9lH53rsYd9UMeioogz53f2+eiKaxaFzSAAFexRnQhMt0G/zp6GhO/07Q0LyX2iQ3/N7/74EZBnJBZ2455iVMhf+5vYZoHnOTRWSLrGwbzFLX9gaOglrNhN2Md08Zyd1YTQUqOXb5by33Fh67CFMZ3v4XFz6W4ojKY2ZWqBYGOtZVTmaZHylri8u4Wdnet+gJq9Sr3pa4yl0tjin2yDwdfwsxOePHG+NW2drd7EmWg2eVrgXmuH7Evkl92+ONApgjtmh21pUN+pIe0AKnIFz2JCwnMadw8pjBYfF0AavH6BnlZ3YLaVTjgY/gl+Peac1ToMrYhEXAAEfwPzwWm80TYkzGefruX+oYyO71pQAC2Wy4kelRN3bUzZAOtBn5f5tgC8z1IYYHA1P/iJ+IiEnUYLjfFSLAVLhr0XiPMqFk5F2Rzz8XLsa8vcNGi2nhcami/yljW3PgL33FXFITX0GAqC3RFGrBlJRiO/QAOc3x4s/nn8K4OarNEUqDqt+Mhfsv1suG3jAlHEW6MgA3qAeKV8MzCiieMdHxROV/knhIvltoRYwI/O6NADJmgdz0S9ItBgggZHCrg/Pa913JNR1jmFW9rkI8D6TExdhqFjZQuVcM3+Wqpbkgu3RKAKlMPaLw5czMFscpuomJmItctUIurEjtdmxeVcXNF3OVdzooQaTtqekdNcUWV+qKoE1IycJf4WaSN/I/E2GMJ+yj7OoaJicoZF3Hh1Bbe71Xatf5b7QuUz+f8PDnjIi+t5108a48juFcXuShidO2to79mwXtY5hey2gRl+fY6A/IDEWjJ2i5TulGYq3XqUqnPcEKFVWfmE0+y6ZyQRed5yTQsFT/z9C1gT+LDl3boTelVs1wlIbvsCDVtLu9hID2ElFV7kSR6CGiO0CpYdvpZ0BkbSj91Ik3p4io0yhNCKdWW2eiPzglTdXw47ZlbEFKk03xQG+BZkuGDtVT7HYQlMLC2J5Ph6Ko6X9cS1rwPwms0FMwXGAAivouQBOOpjtiPPJaMZ7ra55LQvhUbAD4g3g8AD0wceSAHXN0ZJZKSCKO3XqWcteXB70uLYCMKS1Nfb2M3k1H0zBdcUMzGRMnUk2LP4PMgCiHDhXHZh3n6Hqo17PQlQbqCUdLh/LwiEc+jLbT3ZcjyYIbIAApmddgJbVgAAAAA==";

// ==========================================
// PREMIUM FRONTEND HTML GENERATOR
// ==========================================

// ==========================================
// PWA ASSETS (Microsoft Store packaging)
// ==========================================
const PWA_MANIFEST = JSON.stringify({
  name: "Contractor Pro CRM Suite by TECHGURU",
  short_name: "Contractor Pro",
  description: "Elevate CRM, Field Time Tracker, and Review Dispatch — the all-in-one suite for contractors. Start free for 14 days.",
  start_url: "/",
  scope: "/",
  display: "standalone",
  orientation: "portrait",
  background_color: "#0a0e17",
  theme_color: "#f97316",
  icons: [
    { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png" },
    { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png" },
    { src: "/icons/icon-maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" }
  ]
});

const PWA_SW = [
  "const CACHE = 'contractor-pro-v1';",
  "self.addEventListener('install', (e) => {",
  "  e.waitUntil(caches.open(CACHE).then((c) => c.add('/')).then(() => self.skipWaiting()));",
  "});",
  "self.addEventListener('activate', (e) => {",
  "  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));",
  "});",
  "self.addEventListener('fetch', (e) => {",
  "  const url = new URL(e.request.url);",
  "  if (e.request.method !== 'GET' || url.origin !== self.location.origin) return;",
  "  if (url.pathname.startsWith('/api/')) return;",
  "  e.respondWith(",
  "    fetch(e.request).then((resp) => {",
  "      const copy = resp.clone();",
  "      caches.open(CACHE).then((c) => c.put(e.request, copy));",
  "      return resp;",
  "    }).catch(() => caches.match(e.request).then((hit) => hit || caches.match('/')))",
  "  );",
  "});"
].join("\n");
function generateFrontendHTML(subscribeUrl, demoVideoUrl) {
  const safeSubscribeUrl = (subscribeUrl || "").replace(/"/g, "&quot;");
  const safeDemoVideoUrl = (demoVideoUrl || "").replace(/"/g, "&quot;");
  return `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Contractor Pro CRM Suite · by TECHGURU</title>
    <meta name="description" content="Professional contractor CRM suite with customer management, field time tracking, review dispatch, and admin panel.">
    <link rel="manifest" href="/manifest.json">
    <meta name="theme-color" content="#f97316">
    <link rel="apple-touch-icon" href="/apple-touch-icon.png">
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800;900&family=Manrope:wght@400;500;600;700;800&family=Sora:wght@600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
    <style>
      /* ================================================
         DESIGN SYSTEM — CSS CUSTOM PROPERTIES
         ================================================ */
      :root {
        /* Core palette — Premium dark charcoal (Direction A) with safety-orange accent only */
        --bg-primary: #0a0a0c;
        --bg-secondary: #131316;
        --bg-card: #1a1a1f;
        --bg-card-hover: #26262d;
        --bg-input: #101013;
        --bg-overlay: rgba(0, 0, 0, 0.75);

        /* Borders & dividers */
        --border-subtle: rgba(255, 255, 255, 0.06);
        --border-default: rgba(255, 255, 255, 0.1);
        --border-hover: rgba(255, 255, 255, 0.15);
        --border-accent: rgba(249, 115, 22, 0.3);

        /* Text hierarchy */
        --text-primary: #f1f5f9;
        --text-secondary: #94a3b8;
        --text-tertiary: #64748b;
        --text-muted: #475569;

        /* Accent colors */
        --accent-brand: #f97316;
        --accent-brand-dim: #ea580c;
        --accent-brand-glow: rgba(249, 115, 22, 0.15);
        --accent-brand-shadow: rgba(234, 88, 12, 0.25);
        --accent-blue: #60a5fa;
        --accent-blue-dim: #3b82f6;
        --accent-amber: #fbbf24;
        --accent-amber-dim: #f59e0b;
        --accent-rose: #fb7185;
        --accent-rose-dim: #f43f5e;
        --accent-violet: #a78bfa;

        /* Gradients */
        --gradient-hero: linear-gradient(135deg, #0a0a0c 0%, #131316 50%, #141419 100%);
        --gradient-card: linear-gradient(145deg, #1e1e24 0%, #17171b 100%);
        --gradient-brand: linear-gradient(135deg, #f97316 0%, #ea580c 100%);
        --gradient-blue: linear-gradient(135deg, #60a5fa 0%, #3b82f6 100%);
        --gradient-rose: linear-gradient(135deg, #fb7185 0%, #f43f5e 100%);
        --gradient-glass: linear-gradient(135deg, rgba(255,255,255,0.03) 0%, rgba(255,255,255,0.01) 100%);

        /* Shadows */
        --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.3);
        --shadow-md: 0 4px 12px rgba(0, 0, 0, 0.4);
        --shadow-lg: 0 8px 32px rgba(0, 0, 0, 0.5);
        --shadow-glow-brand: 0 0 20px rgba(249, 115, 22, 0.15), 0 0 40px rgba(249, 115, 22, 0.05);
        --shadow-glow-blue: 0 0 20px rgba(96, 165, 250, 0.15);
        --shadow-glow-rose: 0 0 20px rgba(251, 113, 133, 0.15);

        /* Spacing */
        --radius-sm: 8px;
        --radius-md: 12px;
        --radius-lg: 16px;
        --radius-xl: 20px;
        --radius-full: 9999px;

        /* Transitions */
        --ease-smooth: cubic-bezier(0.4, 0, 0.2, 1);
        --duration-fast: 150ms;
        --duration-normal: 250ms;
        --duration-slow: 400ms;
      }

      /* ================================================
         RESET & BASE
         ================================================ */
      *, *::before, *::after {
        margin: 0;
        padding: 0;
        box-sizing: border-box;
      }

      html {
        -webkit-font-smoothing: antialiased;
        -moz-osx-font-smoothing: grayscale;
        scroll-behavior: smooth;
      }

      body {
        font-family: 'Manrope', 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        background: var(--gradient-hero);
        color: var(--text-primary);
        min-height: 100vh;
        line-height: 1.6;
        overflow-x: hidden;
        display: flex;
        flex-direction: column;
      }

      /* Ambient background glow */
      body::before {
        content: '';
        position: fixed;
        top: -200px;
        right: -200px;
        width: 600px;
        height: 600px;
        background: radial-gradient(circle, rgba(249, 115, 22, 0.04) 0%, transparent 70%);
        pointer-events: none;
        z-index: 0;
      }

      body::after {
        content: '';
        position: fixed;
        bottom: -200px;
        left: -200px;
        width: 500px;
        height: 500px;
        background: radial-gradient(circle, rgba(96, 165, 250, 0.03) 0%, transparent 70%);
        pointer-events: none;
        z-index: 0;
      }

      /* ================================================
         SCROLLBAR
         ================================================ */
      ::-webkit-scrollbar { width: 6px; }
      ::-webkit-scrollbar-track { background: var(--bg-primary); }
      ::-webkit-scrollbar-thumb { background: var(--text-muted); border-radius: var(--radius-full); }
      ::-webkit-scrollbar-thumb:hover { background: var(--text-tertiary); }

      /* ================================================
         TYPOGRAPHY
         ================================================ */
      h1 {
        font-size: 1.75rem;
        font-weight: 800;
        letter-spacing: -0.03em;
        line-height: 1.2;
        color: var(--text-primary);
      }

      h2 {
        font-size: 1.35rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: var(--text-primary);
      }

      h3 {
        font-size: 1.1rem;
        font-weight: 600;
        color: var(--text-primary);
      }

      .subtitle {
        font-size: 0.8rem;
        color: var(--text-tertiary);
        letter-spacing: 0.02em;
        margin-top: 2px;
      }

      .label {
        display: block;
        font-size: 0.68rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: var(--text-tertiary);
        margin-bottom: 6px;
      }

      /* ================================================
         LAYOUT
         ================================================ */
      #app {
        position: relative;
        z-index: 1;
        width: 100%;
        max-width: 680px;
        margin: 0 auto;
        padding: 20px 16px 20px;
        flex: 1 0 auto;
        animation: fadeIn var(--duration-slow) var(--ease-smooth);
      }

      @keyframes fadeIn {
        from { opacity: 0; transform: translateY(8px); }
        to { opacity: 1; transform: translateY(0); }
      }

      @keyframes slideUp {
        from { opacity: 0; transform: translateY(20px); }
        to { opacity: 1; transform: translateY(0); }
      }

      @keyframes slideDown {
        from { opacity: 0; transform: translateY(-12px); }
        to { opacity: 1; transform: translateY(0); }
      }

      @keyframes scaleIn {
        from { opacity: 0; transform: scale(0.95); }
        to { opacity: 1; transform: scale(1); }
      }

      @keyframes pulse-glow {
        0%, 100% { box-shadow: 0 0 8px rgba(249, 115, 22, 0.2); }
        50% { box-shadow: 0 0 20px rgba(249, 115, 22, 0.4); }
      }

      @keyframes shimmer {
        0% { background-position: -200% center; }
        100% { background-position: 200% center; }
      }

      /* ================================================
         CARDS — Glassmorphism
         ================================================ */
      .card {
        background: var(--gradient-card);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius-lg);
        padding: 20px;
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        transition: all var(--duration-normal) var(--ease-smooth);
        position: relative;
        overflow: hidden;
      }

      .card::before {
        content: '';
        position: absolute;
        inset: 0;
        background: var(--gradient-glass);
        pointer-events: none;
        border-radius: inherit;
      }

      .card:hover {
        border-color: var(--border-hover);
        transform: translateY(-1px);
        box-shadow: var(--shadow-md);
      }

      .card-elevated {
        box-shadow: var(--shadow-lg);
        border-color: var(--border-default);
      }

      .card-accent {
        border-color: var(--border-accent);
        box-shadow: var(--shadow-glow-brand);
      }

      /* ================================================
         BUTTONS
         ================================================ */
      .btn {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 10px 20px;
        font-family: inherit;
        font-size: 0.85rem;
        font-weight: 600;
        border: none;
        border-radius: var(--radius-md);
        cursor: pointer;
        transition: all var(--duration-fast) var(--ease-smooth);
        position: relative;
        overflow: hidden;
        white-space: nowrap;
      }

      .btn::after {
        content: '';
        position: absolute;
        inset: 0;
        background: linear-gradient(rgba(255,255,255,0.1), transparent);
        opacity: 0;
        transition: opacity var(--duration-fast);
      }

      .btn:hover::after { opacity: 1; }
      .btn:active { transform: scale(0.97); }

      .btn-primary {
        background: var(--gradient-brand);
        color: #022c22;
        box-shadow: 0 2px 8px var(--accent-brand-shadow);
      }
      .btn-primary:hover {
        box-shadow: var(--shadow-glow-brand);
        transform: translateY(-1px);
      }

      .btn-secondary {
        background: var(--bg-card);
        color: var(--text-secondary);
        border: 1px solid var(--border-default);
      }
      .btn-secondary:hover {
        background: var(--bg-card-hover);
        color: var(--text-primary);
        border-color: var(--border-hover);
      }

      .btn-blue {
        background: var(--gradient-blue);
        color: white;
        box-shadow: 0 2px 8px rgba(59, 130, 246, 0.25);
      }
      .btn-blue:hover { box-shadow: var(--shadow-glow-blue); }

      .btn-rose {
        background: var(--gradient-rose);
        color: white;
        box-shadow: 0 2px 8px rgba(244, 63, 94, 0.25);
      }
      .btn-rose:hover { box-shadow: var(--shadow-glow-rose); }

      .btn-ghost {
        background: transparent;
        color: var(--text-tertiary);
        padding: 8px 16px;
      }
      .btn-ghost:hover { color: var(--text-primary); background: rgba(255,255,255,0.04); }

      .btn-icon {
        width: 40px;
        height: 40px;
        padding: 0;
        border-radius: var(--radius-sm);
      }

      .btn-lg {
        padding: 14px 28px;
        font-size: 0.95rem;
        border-radius: var(--radius-lg);
      }

      .btn-block {
        width: 100%;
      }

      /* ================================================
         INPUTS & FORM CONTROLS
         ================================================ */
      .input {
        width: 100%;
        padding: 12px 16px;
        font-family: inherit;
        font-size: 0.9rem;
        color: var(--text-primary);
        background: var(--bg-input);
        border: 1px solid var(--border-default);
        border-radius: var(--radius-md);
        outline: none;
        transition: all var(--duration-fast) var(--ease-smooth);
      }

      .input::placeholder {
        color: var(--text-muted);
      }

      .input:focus {
        border-color: var(--accent-brand);
        box-shadow: 0 0 0 3px var(--accent-brand-glow);
      }

      .input-group {
        margin-bottom: 16px;
      }

      select.input {
        appearance: none;
        background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' viewBox='0 0 24 24' fill='none' stroke='%2394a3b8' stroke-width='2'%3E%3Cpath d='M6 9l6 6 6-6'/%3E%3C/svg%3E");
        background-repeat: no-repeat;
        background-position: right 14px center;
        padding-right: 40px;
        cursor: pointer;
      }

      /* ================================================
         BADGES & CHIPS
         ================================================ */
      .badge {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        font-size: 0.6rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        padding: 3px 10px;
        border-radius: var(--radius-full);
      }

      .badge-brand { background: rgba(249, 115, 22, 0.12); color: var(--accent-brand); }
      .badge-amber { background: rgba(251, 191, 36, 0.12); color: var(--accent-amber); }
      .badge-blue { background: rgba(96, 165, 250, 0.12); color: var(--accent-blue); }
      .badge-rose { background: rgba(251, 113, 133, 0.12); color: var(--accent-rose); }
      .badge-violet { background: rgba(167, 139, 250, 0.12); color: var(--accent-violet); }

      /* ================================================
         BOTTOM NAV
         ================================================ */
      #navbar {
        position: fixed;
        bottom: 0;
        left: 0;
        right: 0;
        display: flex;
        justify-content: space-around;
        align-items: center;
        padding: 8px 4px 12px;
        background: rgba(10, 10, 12, 0.85);
        backdrop-filter: blur(20px);
        -webkit-backdrop-filter: blur(20px);
        border-top: 1px solid var(--border-subtle);
        z-index: 100;
        transition: transform var(--duration-normal) var(--ease-smooth);
      }

      #navbar.hidden {
        transform: translateY(100%);
        pointer-events: none;
      }

      .nav-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 3px;
        flex: 1 1 0;
        min-width: 0;
        text-align: center;
        padding: 6px 4px;
        background: none;
        border: none;
        cursor: pointer;
        color: var(--text-muted);
        font-family: inherit;
        font-size: 0.62rem;
        font-weight: 500;
        letter-spacing: 0.02em;
        transition: all var(--duration-fast) var(--ease-smooth);
        border-radius: var(--radius-sm);
        position: relative;
      }

      .nav-btn i {
        font-size: 1.15rem;
        transition: transform var(--duration-fast) var(--ease-smooth);
      }

      .nav-btn:hover,
      .nav-btn.active {
        color: var(--accent-brand);
      }

      .nav-btn:hover i,
      .nav-btn.active i {
        transform: translateY(-2px);
      }

      .nav-btn.active::after {
        content: '';
        position: absolute;
        top: -1px;
        left: 50%;
        transform: translateX(-50%);
        width: 20px;
        height: 2px;
        background: var(--accent-brand);
        border-radius: var(--radius-full);
      }

      .nav-btn.nav-logout {
        color: var(--accent-rose);
      }
      .nav-btn.nav-logout:hover { color: var(--accent-rose-dim); }

      /* ================================================
         MODAL / OVERLAY
         ================================================ */
      .modal-overlay {
        position: fixed;
        inset: 0;
        background: var(--bg-overlay);
        backdrop-filter: blur(6px);
        -webkit-backdrop-filter: blur(6px);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 20px;
        z-index: 200;
        animation: fadeIn var(--duration-fast) var(--ease-smooth);
      }

      .modal-overlay.hidden {
        display: none;
      }

      /* ================================================
         DOCUMENTS (PDF) & FILE UPLOADS
         ================================================ */
      .btn-sm {
        padding: 8px 12px;
        font-size: 0.78rem;
        border-radius: var(--radius-md);
      }
      .card-actions {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        margin-top: 14px;
        padding-top: 12px;
        border-top: 1px solid var(--border-subtle);
      }
      .doc-modal {
        max-width: 720px;
      }
      .pdf-frame {
        width: 100%;
        height: 52vh;
        min-height: 320px;
        border: 1px solid var(--border-default);
        border-radius: var(--radius-md);
        background: #fff;
      }
      .doc-actions {
        display: grid;
        grid-template-columns: repeat(2, 1fr);
        gap: 10px;
        margin-top: 16px;
      }
      @media (min-width: 560px) {
        .doc-actions { grid-template-columns: repeat(4, 1fr); }
      }
      .file-grid {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 10px;
        margin-top: 14px;
      }
      .file-tile {
        position: relative;
        border: 1px solid var(--border-default);
        border-radius: var(--radius-md);
        overflow: hidden;
        background: var(--bg-input);
        aspect-ratio: 1;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-direction: column;
        gap: 6px;
        padding: 8px;
        text-align: center;
      }
      .file-tile img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        position: absolute;
        inset: 0;
      }
      .file-tile .file-del {
        position: absolute;
        top: 4px;
        right: 4px;
        width: 26px;
        height: 26px;
        border-radius: 50%;
        border: none;
        background: rgba(10, 14, 23, 0.85);
        color: #ff6b6b;
        cursor: pointer;
        font-size: 0.75rem;
        z-index: 2;
      }
      .file-tile .file-name {
        font-size: 0.68rem;
        color: var(--text-secondary);
        word-break: break-word;
        z-index: 1;
      }
      .file-tile .file-icon {
        font-size: 1.6rem;
        color: var(--accent-brand);
        z-index: 1;
      }
      .upload-zone {
        margin-top: 14px;
        border: 1.5px dashed var(--border-default);
        border-radius: var(--radius-md);
        padding: 18px;
        text-align: center;
        cursor: pointer;
        transition: border-color var(--duration-fast);
      }
      .upload-zone:hover { border-color: var(--accent-brand); }
      .upload-zone input { display: none; }

      .modal-content {
        background: var(--bg-secondary);
        border: 1px solid var(--border-default);
        border-radius: var(--radius-xl);
        padding: 28px;
        width: 100%;
        max-width: 440px;
        box-shadow: var(--shadow-lg);
        animation: scaleIn var(--duration-normal) var(--ease-smooth);
        position: relative;
      }

      .modal-content::before {
        content: '';
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 3px;
        background: var(--gradient-brand);
        border-radius: var(--radius-xl) var(--radius-xl) 0 0;
      }

      /* ================================================
         DATA TABLE
         ================================================ */
      .data-table-wrapper {
        background: var(--gradient-card);
        border-radius: var(--radius-lg);
        border: 1px solid var(--border-subtle);
        overflow: hidden;
      }

      .data-table {
        width: 100%;
        text-align: left;
        font-size: 0.82rem;
        border-collapse: collapse;
        white-space: nowrap;
      }

      .data-table thead {
        background: rgba(0, 0, 0, 0.2);
        border-bottom: 1px solid var(--border-subtle);
      }

      .data-table th {
        padding: 12px 16px;
        font-size: 0.65rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        color: var(--text-muted);
      }

      .data-table td {
        padding: 12px 16px;
        border-bottom: 1px solid var(--border-subtle);
        color: var(--text-secondary);
      }

      .data-table tbody tr {
        transition: background var(--duration-fast) var(--ease-smooth);
      }

      .data-table tbody tr:hover {
        background: rgba(255, 255, 255, 0.02);
      }

      .data-table tbody tr:last-child td {
        border-bottom: none;
      }

      /* ================================================
         STATUS DOT INDICATOR
         ================================================ */
      .status-dot {
        display: inline-block;
        width: 7px;
        height: 7px;
        border-radius: 50%;
        margin-right: 6px;
        vertical-align: middle;
      }

      .status-dot.active {
        background: var(--accent-brand);
        box-shadow: 0 0 6px var(--accent-brand);
        animation: pulse-glow 2s infinite;
      }

      /* ================================================
         PAGE HEADER
         ================================================ */
      .page-header {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        margin-bottom: 24px;
        animation: slideDown var(--duration-normal) var(--ease-smooth);
      }

      /* ================================================
         STAT CARDS
         ================================================ */
      .stat-bar {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
        gap: 12px;
        margin-bottom: 24px;
        animation: slideUp var(--duration-normal) var(--ease-smooth);
      }

      .stat-card {
        background: var(--gradient-card);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius-md);
        padding: 14px 16px;
        text-align: center;
        position: relative;
        overflow: hidden;
      }

      .stat-card::before {
        content: '';
        position: absolute;
        inset: 0;
        background: var(--gradient-glass);
        pointer-events: none;
      }

      .stat-value {
        font-size: 1.5rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        margin-bottom: 2px;
      }

      .stat-label {
        font-size: 0.62rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.1em;
        color: var(--text-muted);
      }

      /* ================================================
         DASHBOARD HOME — Direction A (KPI dashboard)
         Premium dark charcoal; safety orange is the accent only.
         ================================================ */
      h1, h2, h3, .stat-value, .kpi-value {
        font-family: 'Sora', 'Manrope', 'Inter', sans-serif;
        letter-spacing: -0.02em;
      }

      .dash-hero {
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        gap: 12px;
        flex-wrap: wrap;
        margin-bottom: 20px;
        animation: slideDown var(--duration-normal) var(--ease-smooth);
      }

      .dash-hero h1 { font-size: 1.7rem; font-weight: 800; }
      .dash-hero .subtitle { margin-top: 4px; }

      .dash-chips { display: flex; gap: 8px; flex-wrap: wrap; }

      .dash-date-chip {
        font-size: 0.75rem;
        font-weight: 600;
        color: var(--text-secondary);
        background: var(--bg-card);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius-full);
        padding: 8px 14px;
        white-space: nowrap;
      }
      .dash-date-chip i { margin-right: 6px; color: var(--accent-brand); }

      .kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 14px;
        margin-bottom: 20px;
      }

      .kpi-card {
        background: var(--gradient-card);
        border: 1px solid var(--border-subtle);
        border-radius: 20px;
        padding: 18px;
        position: relative;
        overflow: hidden;
        box-shadow: var(--shadow-md);
        transition: transform var(--duration-normal) var(--ease-smooth), border-color var(--duration-normal) var(--ease-smooth), box-shadow var(--duration-normal) var(--ease-smooth);
        animation: slideUp var(--duration-normal) var(--ease-smooth);
        animation-fill-mode: both;
        cursor: pointer;
      }

      .kpi-card:hover {
        transform: translateY(-2px);
        border-color: var(--border-accent);
        box-shadow: var(--shadow-lg), var(--shadow-glow-brand);
      }

      .kpi-card:nth-child(2) { animation-delay: 0.05s; }
      .kpi-card:nth-child(3) { animation-delay: 0.1s; }
      .kpi-card:nth-child(4) { animation-delay: 0.15s; }

      .kpi-icon {
        width: 38px; height: 38px;
        display: flex; align-items: center; justify-content: center;
        border-radius: 12px;
        font-size: 1rem;
        margin-bottom: 12px;
      }

      .kpi-icon-brand { background: rgba(249, 115, 22, 0.14); color: var(--accent-brand); }
      .kpi-icon-amber { background: rgba(251, 191, 36, 0.12); color: var(--accent-amber); }
      .kpi-icon-blue { background: rgba(96, 165, 250, 0.12); color: var(--accent-blue); }
      .kpi-icon-violet { background: rgba(167, 139, 250, 0.12); color: var(--accent-violet); }

      .kpi-value { font-size: 1.6rem; font-weight: 800; line-height: 1.1; }
      .kpi-label { font-size: 0.65rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.07em; color: var(--text-secondary); margin-top: 4px; white-space: nowrap; }
      .kpi-sub { font-size: 0.75rem; color: var(--text-muted); margin-top: 2px; }

      .dash-grid {
        display: grid;
        grid-template-columns: 1.15fr 1fr;
        gap: 14px;
        margin-bottom: 20px;
      }

      .dash-panel {
        background: var(--gradient-card);
        border: 1px solid var(--border-subtle);
        border-radius: 20px;
        padding: 18px;
        box-shadow: var(--shadow-md);
      }

      .dash-panel h3 { font-size: 1rem; font-weight: 700; margin-bottom: 4px; }
      .dash-panel .panel-sub { font-size: 0.78rem; color: var(--text-muted); margin-bottom: 14px; }

      .dash-grid > *, .kpi-grid > * { min-width: 0; }

      .pipe-row { margin-bottom: 14px; }
      .pipe-row:last-child { margin-bottom: 0; }
      .pipe-top { display: flex; justify-content: space-between; gap: 8px; font-size: 0.8rem; margin-bottom: 6px; }
      .pipe-top span:first-child { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .pipe-top .pipe-val { white-space: nowrap; }
      .pipe-top .pipe-val { font-weight: 700; color: var(--text-primary); }
      .pipe-track { height: 8px; background: rgba(255,255,255,0.06); border-radius: var(--radius-full); overflow: hidden; }
      .pipe-fill { height: 100%; border-radius: var(--radius-full); transition: width var(--duration-slow) var(--ease-smooth); }
      .pipe-fill-brand { background: var(--gradient-brand); }
      .pipe-fill-amber { background: var(--accent-amber); }
      .pipe-fill-blue { background: var(--accent-blue); }
      .pipe-fill-violet { background: var(--accent-violet); }

      .attention-list { display: flex; flex-direction: column; gap: 8px; }
      .attention-row {
        display: flex; align-items: center; gap: 12px;
        background: var(--bg-input);
        border: 1px solid var(--border-subtle);
        border-radius: var(--radius-lg);
        padding: 12px;
        cursor: pointer;
        transition: border-color var(--duration-normal) var(--ease-smooth), background var(--duration-normal) var(--ease-smooth), transform var(--duration-normal) var(--ease-smooth);
      }
      .attention-row:hover { border-color: var(--border-accent); background: var(--bg-card-hover); transform: translateY(-1px); }
      .attention-row .att-chevron { color: var(--text-muted); font-size: 0.8rem; flex: 0 0 auto; }
      .attention-row .att-icon {
        width: 32px; height: 32px; flex: 0 0 32px;
        display: flex; align-items: center; justify-content: center;
        border-radius: 10px;
        background: rgba(249, 115, 22, 0.12); color: var(--accent-brand);
        font-size: 0.85rem;
      }
      .attention-row .att-body { flex: 1; min-width: 0; }
      .attention-row .att-name { font-size: 0.85rem; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .attention-row .att-why { font-size: 0.72rem; color: var(--text-muted); }

      .shortcut-row { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
      .shortcut-btn {
        display: flex; flex-direction: column; align-items: flex-start; gap: 8px;
        background: var(--gradient-card);
        border: 1px solid var(--border-subtle);
        border-radius: 20px;
        padding: 16px;
        color: var(--text-primary);
        font-family: inherit; text-align: left; cursor: pointer;
        box-shadow: var(--shadow-md);
        transition: transform var(--duration-normal) var(--ease-smooth), border-color var(--duration-normal) var(--ease-smooth);
      }
      .shortcut-btn:hover { transform: translateY(-2px); border-color: var(--border-accent); }
      .shortcut-btn i { font-size: 1.1rem; color: var(--accent-brand); }
      .shortcut-btn span { font-size: 0.85rem; font-weight: 700; }
      .shortcut-btn small { font-size: 0.72rem; color: var(--text-muted); }

      .dash-empty { text-align: center; padding: 28px 20px; }
      .dash-empty i { font-size: 2rem; color: var(--accent-brand); margin-bottom: 12px; }
      .dash-empty p { color: var(--text-secondary); font-size: 0.9rem; margin-bottom: 16px; }

      @media (max-width: 760px) {
        .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        .dash-grid { grid-template-columns: 1fr; }
        .shortcut-row { grid-template-columns: 1fr; }
        .dash-hero h1 { font-size: 1.4rem; }
      }

      @media (prefers-reduced-motion: reduce) {
        .kpi-card, .dash-hero { animation: none; }
        .pipe-fill { transition: none; }
      }

      /* ================================================
         CUSTOMER CARDS LIST
         ================================================ */
      .customer-list {
        display: flex;
        flex-direction: column;
        gap: 10px;
      }

      .customer-card {
        animation: slideUp var(--duration-normal) var(--ease-smooth);
        animation-fill-mode: both;
      }

      .customer-card:nth-child(1) { animation-delay: 0.05s; }
      .customer-card:nth-child(2) { animation-delay: 0.1s; }
      .customer-card:nth-child(3) { animation-delay: 0.15s; }
      .customer-card:nth-child(4) { animation-delay: 0.2s; }
      .customer-card:nth-child(5) { animation-delay: 0.25s; }
      .customer-card:nth-child(6) { animation-delay: 0.3s; }

      .customer-meta {
        display: flex;
        align-items: center;
        gap: 6px;
        margin-top: 6px;
        font-size: 0.75rem;
        color: var(--text-muted);
      }

      .customer-meta i {
        font-size: 0.65rem;
        color: var(--text-muted);
      }

      .customer-value {
        text-align: right;
      }

      .customer-value .amount {
        font-size: 0.95rem;
        font-weight: 700;
        color: var(--accent-brand);
      }

      .customer-value .amount-label {
        font-size: 0.6rem;
        color: var(--text-muted);
        text-transform: uppercase;
        letter-spacing: 0.08em;
      }

      /* ================================================
         CLOCK PANEL
         ================================================ */
      .clock-panel {
        max-width: 420px;
        margin: 0 auto;
        animation: slideUp var(--duration-slow) var(--ease-smooth);
      }

      .clock-identity {
        text-align: center;
        padding: 20px 0;
        margin-bottom: 20px;
        border-bottom: 1px solid var(--border-subtle);
      }

      .clock-identity .avatar {
        width: 56px;
        height: 56px;
        border-radius: 50%;
        background: var(--gradient-brand);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.3rem;
        font-weight: 800;
        color: #022c22;
        margin: 0 auto 10px;
        box-shadow: var(--shadow-glow-brand);
      }

      .clock-buttons {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 12px;
        margin-top: 8px;
      }

      .clock-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 6px;
        padding: 20px 16px;
        font-family: inherit;
        font-size: 0.9rem;
        font-weight: 700;
        border: none;
        border-radius: var(--radius-lg);
        cursor: pointer;
        transition: all var(--duration-fast) var(--ease-smooth);
      }

      .clock-btn i { font-size: 1.4rem; }

      .clock-btn:active { transform: scale(0.96); }

      .clock-btn.clock-in {
        background: var(--gradient-brand);
        color: #022c22;
        box-shadow: 0 4px 16px var(--accent-brand-shadow);
      }
      .clock-btn.clock-in:hover {
        box-shadow: var(--shadow-glow-brand);
        transform: translateY(-2px);
      }

      .clock-btn.clock-out {
        background: var(--gradient-rose);
        color: white;
        box-shadow: 0 4px 16px rgba(244, 63, 94, 0.25);
      }
      .clock-btn.clock-out:hover {
        box-shadow: var(--shadow-glow-rose);
        transform: translateY(-2px);
      }

      /* ================================================
         REVIEW CARDS
         ================================================ */
      .review-card {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
      }

      .review-actions {
        display: flex;
        gap: 8px;
        flex-shrink: 0;
      }

      /* ================================================
         LOGIN SCREEN
         ================================================ */
      .login-wrapper {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        min-height: 68vh;
        animation: fadeIn var(--duration-slow) var(--ease-smooth);
      }

      .login-card {
        width: 100%;
        max-width: 380px;
      }

      .login-logo {
        text-align: center;
        margin-bottom: 32px;
      }

      .login-logo .logo-icon {
        width: 64px;
        height: 64px;
        border-radius: var(--radius-lg);
        background: var(--gradient-brand);
        display: flex;
        align-items: center;
        justify-content: center;
        margin: 0 auto 16px;
        font-size: 1.6rem;
        color: #022c22;
        box-shadow: var(--shadow-glow-brand);
        overflow: hidden;
      }
      .login-logo .logo-icon img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }
      .brand-card {
        display: flex;
        align-items: center;
        gap: 16px;
        margin-bottom: 18px;
      }
      .brand-preview {
        width: 72px;
        height: 72px;
        border-radius: var(--radius-md);
        background: var(--gradient-brand);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 1.8rem;
        color: #022c22;
        overflow: hidden;
        flex-shrink: 0;
        border: 1px solid var(--border-default);
      }
      .brand-preview img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }

      .login-logo h2 {
        font-size: 1.5rem;
        font-weight: 800;
        letter-spacing: -0.03em;
        background: linear-gradient(135deg, var(--text-primary) 0%, var(--accent-brand) 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
      }

      .login-logo .login-subtitle {
        font-size: 0.78rem;
        color: var(--text-muted);
        margin-top: 4px;
      }

      .login-logo .login-brandline {
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.28em;
        text-transform: uppercase;
        color: var(--text-tertiary);
        margin-top: 6px;
      }

      .login-logo .login-brandline span {
        color: var(--accent-brand);
      }

      .login-footer {
        text-align: center;
        margin-top: 20px;
        font-size: 0.72rem;
        color: var(--text-muted);
      }

      /* ================================================
         TOAST NOTIFICATIONS
         ================================================ */
      .toast {
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 14px 20px;
        border-radius: var(--radius-md);
        font-size: 0.82rem;
        font-weight: 500;
        z-index: 999;
        animation: slideDown var(--duration-normal) var(--ease-smooth), fadeOut var(--duration-normal) var(--ease-smooth) 2.5s forwards;
        box-shadow: var(--shadow-lg);
        max-width: 360px;
      }

      .toast-success {
        background: rgba(234, 88, 12, 0.95);
        color: #022c22;
        border: 1px solid rgba(249, 115, 22, 0.3);
      }

      .toast-error {
        background: rgba(244, 63, 94, 0.95);
        color: white;
        border: 1px solid rgba(251, 113, 133, 0.3);
      }

      .toast-info {
        background: rgba(59, 130, 246, 0.95);
        color: white;
        border: 1px solid rgba(96, 165, 250, 0.3);
      }

      @keyframes fadeOut {
        to { opacity: 0; transform: translateY(-10px); }
      }

      /* ================================================
         EMPTY STATE
         ================================================ */
      .empty-state {
        text-align: center;
        padding: 48px 20px;
        color: var(--text-muted);
      }

      .empty-state i {
        font-size: 2.5rem;
        margin-bottom: 12px;
        opacity: 0.4;
      }

      .empty-state p {
        font-size: 0.85rem;
      }

      /* ================================================
         LIVE CLOCK PULSE
         ================================================ */
      .pulse-live {
        color: var(--accent-amber);
        font-weight: 700;
        animation: pulse-glow 2s infinite;
      }

      /* ================================================
         RESPONSIVE
         ================================================ */
      @media (max-width: 480px) {
        h1 { font-size: 1.4rem; }
        .stat-bar { grid-template-columns: 1fr 1fr; }
        .data-table { font-size: 0.75rem; }
        .data-table th, .data-table td { padding: 10px 12px; }
        .review-card { flex-direction: column; align-items: flex-start; gap: 10px; }
        .review-actions { width: 100%; }
        .review-actions .btn { flex: 1; }
      }

      /* ================================================
         UTILITY CLASSES
         ================================================ */
      .hidden { display: none !important; }
      .flex { display: flex; }
      .items-center { align-items: center; }
      .justify-between { justify-content: space-between; }
      .gap-2 { gap: 8px; }
      .gap-3 { gap: 12px; }
      .mt-2 { margin-top: 8px; }
      .mt-4 { margin-top: 16px; }
      .mb-4 { margin-bottom: 16px; }
      .mb-6 { margin-bottom: 24px; }
      .text-brand { color: var(--accent-brand); }
      .text-amber { color: var(--accent-amber); }
      .text-rose { color: var(--accent-rose); }
      .text-blue { color: var(--accent-blue); }
      .text-muted { color: var(--text-muted); }
      .text-right { text-align: right; }
      .text-center { text-align: center; }
      .font-bold { font-weight: 700; }
      .overflow-x { overflow-x: auto; }

      /* ================================================
         GLOBAL FOOTER — POWERED BY TECHGURU
         Safety-orange construction gradient
         ================================================ */
      .app-global-footer {
        width: 100%;
        display: flex;
        justify-content: center;
        align-items: center;
        padding: 28px 16px 36px;
        margin-top: auto;
        position: relative;
        z-index: 10;
        transition: padding-bottom var(--duration-normal) var(--ease-smooth);
      }

      body.has-navbar .app-global-footer {
        padding-bottom: 96px; /* Clearance for fixed bottom navbar */
      }

      .techguru-footer-wrap {
        position: relative;
        display: inline-flex;
        align-items: center;
        justify-content: center;
      }

      /* Cyber Pill Capsule (No glow) */
      .techguru-brand-badge {
        position: relative;
        z-index: 1;
        display: inline-flex;
        align-items: center;
        gap: 13px;
        padding: 8px 22px 8px 12px;
        border-radius: var(--radius-full);
        background: linear-gradient(135deg, rgba(20, 8, 38, 0.95) 0%, rgba(13, 23, 44, 0.92) 50%, rgba(10, 14, 23, 0.96) 100%);
        border: 1px solid rgba(168, 85, 247, 0.35);
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.45),
                    inset 0 1px 1px rgba(255, 255, 255, 0.08);
        backdrop-filter: blur(16px);
        -webkit-backdrop-filter: blur(16px);
        text-decoration: none;
        user-select: none;
        cursor: default;
        transition: all 0.35s var(--ease-smooth);
      }

      .techguru-brand-badge:hover {
        transform: translateY(-2px);
        border-color: rgba(0, 210, 255, 0.5);
        box-shadow: 0 6px 20px rgba(0, 0, 0, 0.55);
      }

      /* Logo Halo with Continuous Iridescent Gradient Spin (Clean, no glow) */
      .techguru-logo-halo {
        position: relative;
        display: flex;
        align-items: center;
        justify-content: center;
        width: 36px;
        height: 36px;
        border-radius: 50%;
        padding: 2px;
        background: linear-gradient(135deg, #fbbf24 0%, #f97316 50%, #ea580c 100%);
        background-size: 250% 250%;
        animation: techguruHaloSpin 4.5s linear infinite;
        flex-shrink: 0;
      }

      @keyframes techguruHaloSpin {
        0% { transform: rotate(0deg); }
        100% { transform: rotate(360deg); }
      }

      .techguru-logo-img {
        width: 32px;
        height: 32px;
        border-radius: 50%;
        display: block;
        object-fit: cover;
        background: #090614;
        animation: techguruLogoCounterSpin 4.5s linear infinite;
      }

      @keyframes techguruLogoCounterSpin {
        0% { transform: rotate(0deg); }
        100% { transform: rotate(-360deg); }
      }

      /* Brand Typography */
      .techguru-content {
        display: flex;
        flex-direction: column;
        align-items: flex-start;
        line-height: 1.15;
      }

      .techguru-subline {
        font-size: 0.62rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.22em;
        color: #94a3b8;
        opacity: 0.82;
        margin-bottom: 2px;
      }

      /* Animated TECHGURU text with flowing safety-orange construction gradient (Crisp, no glow) */
      .techguru-title {
        font-size: 1.05rem;
        font-weight: 900;
        letter-spacing: 0.16em;
        text-transform: uppercase;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        background: linear-gradient(
          90deg,
          #fbbf24 0%,
          #f97316 30%,
          #ea580c 55%,
          #fb923c 80%,
          #fbbf24 100%
        );
        background-size: 250% auto;
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
        animation: techguruGradientShift 4.5s ease infinite;
      }

      @keyframes techguruGradientShift {
        0% { background-position: 0% center; }
        50% { background-position: 100% center; }
        100% { background-position: 0% center; }
      }

    </style>
</head>
<body>
    <!-- Main App Shell -->
    <div id="app"></div>

    <!-- Global App Footer -->
    <footer id="appGlobalFooter" class="app-global-footer">
        <div class="techguru-footer-wrap">
            <div class="techguru-brand-badge" title="Powered by TECHGURU">
                <div class="techguru-logo-halo">
                    <img src="data:image/webp;base64,${TECHGURU_LOGO_B64}" alt="TECHGURU Emblem" class="techguru-logo-img">
                </div>
                <div class="techguru-content">
                    <span class="techguru-subline">powered by</span>
                    <span class="techguru-title">TECHGURU</span>
                </div>
            </div>
        </div>
    </footer>

    <!-- Bottom Navigation Bar -->
    <nav id="navbar" class="hidden">
        <button id="navDashboard" onclick="router.navigate('dashboard')" class="nav-btn">
            <i class="fa-solid fa-gauge-high"></i>
            <span>Dashboard</span>
        </button>
        <button id="navCrm" onclick="router.navigate('crm')" class="nav-btn">
            <i class="fa-solid fa-users"></i>
            <span>Elevate CRM</span>
        </button>
        <button id="navTracker" onclick="router.navigate('tracker')" class="nav-btn">
            <i class="fa-solid fa-clock"></i>
            <span>Field Time Tracker</span>
        </button>
        <button id="navReviews" onclick="router.navigate('reviews')" class="nav-btn">
            <i class="fa-solid fa-star"></i>
            <span>Review Dispatch</span>
        </button>
        <button id="adminTabBtn" onclick="router.navigate('admin')" class="nav-btn hidden">
            <i class="fa-solid fa-shield-halved"></i>
            <span>Admin Panel</span>
        </button>
        <button onclick="auth.logout()" class="nav-btn nav-logout">
            <i class="fa-solid fa-right-from-bracket"></i>
            <span>Logout</span>
        </button>
    </nav>

    <!-- Toast Container -->
    <div id="toastContainer"></div>

    <script>
        // ==========================================
        // SYSTEM STATE MANAGEMENT
        // ==========================================
        let token = localStorage.getItem('token') || '';
        let currentUser = JSON.parse(localStorage.getItem('user') || 'null');
        let customersData = [];
        let lastTimesheetLogs = [];
        let currentView = '';

        const API_URL = window.location.origin;
        const SUBSCRIBE_URL = "${safeSubscribeUrl}";
        const DEMO_VIDEO_URL = "${safeDemoVideoUrl}";

        // ==========================================
        // TOAST NOTIFICATION SYSTEM
        // ==========================================
        function showToast(message, type = 'success') {
            const container = document.getElementById('toastContainer');
            const toast = document.createElement('div');
            toast.className = 'toast toast-' + type;
            toast.innerHTML = '<i class="fa-solid ' + (type === 'success' ? 'fa-circle-check' : type === 'error' ? 'fa-circle-xmark' : 'fa-circle-info') + '" style="margin-right:8px"></i>' + message;
            container.appendChild(toast);
            setTimeout(() => toast.remove(), 3000);
        }

        // ==========================================
        // AUTH ENGINE
        // ==========================================
        const auth = {
            async login(email, password) {
                try {
                    const res = await fetch(API_URL + '/api/auth/login', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ email, password })
                    });
                    const data = await res.json();
                    if (data.error) throw new Error(data.error);
                    
                    token = data.token;
                    currentUser = data.user;
                    localStorage.setItem('token', token);
                    localStorage.setItem('user', JSON.stringify(currentUser));
                    
                    document.getElementById('navbar').classList.remove('hidden');
                    document.body.classList.add('has-navbar');
                    if (currentUser.role === 'admin') {
                        document.getElementById('adminTabBtn').classList.remove('hidden');
                    }
                    if (currentUser.trial_active === true && currentUser.subscribed !== 1 && currentUser.trial_ends_at) {
                        const iso = currentUser.trial_ends_at.includes('T') ? currentUser.trial_ends_at : currentUser.trial_ends_at.replace(' ', 'T') + 'Z';
                        const days = Math.max(1, Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000));
                        showToast('Free trial active — ' + days + ' day' + (days === 1 ? '' : 's') + ' left', 'info');
                    } else {
                        showToast('Welcome back, ' + currentUser.name + '!');
                    }
                    router.navigate('dashboard');
                    branding.load();
                } catch(e) {
                    showToast('Login Failed: ' + e.message, 'error');
                }
            },
            async register(name, email, password) {
                try {
                    const res = await fetch(API_URL + '/api/auth/register', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ name, email, password })
                    });
                    const data = await res.json();
                    if (data.error) throw new Error(data.error);
                    showToast('Account created — your 14-day free trial has started');
                    await auth.login(email, password);
                } catch(e) {
                    showToast('Sign-up failed: ' + e.message, 'error');
                }
            },
            logout() {
                let brandCache = null;
                try { brandCache = localStorage.getItem('tg_brand_logo'); } catch (e) {}
                token = '';
                currentUser = null;
                localStorage.clear();
                try { if (brandCache) localStorage.setItem('tg_brand_logo', brandCache); } catch (e) {}
                document.getElementById('navbar').classList.add('hidden');
                document.body.classList.remove('has-navbar');
                document.getElementById('adminTabBtn').classList.add('hidden');
                router.navigate('login');
            }
        };

        // ==========================================
        // HELPER UTILITIES
        // ==========================================
        function getStatusBadgeClass(status) {
            switch(status) {
                case 'Complete': return 'badge-brand';
                case 'In Progress': return 'badge-amber';
                case 'Quote': return 'badge-violet';
                default: return 'badge-blue';
            }
        }

        function getInitials(name) {
            return name.split(' ').map(w => w[0]).join('').toUpperCase().slice(0, 2);
        }

        function formatCurrency(value) {
            return '$' + parseFloat(value || 0).toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 0 });
        }

        function updateNavActiveState(view) {
            document.querySelectorAll('.nav-btn').forEach(btn => btn.classList.remove('active'));
            const map = { dashboard: 'navDashboard', crm: 'navCrm', tracker: 'navTracker', reviews: 'navReviews', admin: 'adminTabBtn' };
            if (map[view]) {
                const el = document.getElementById(map[view]);
                if (el) el.classList.add('active');
            }
        }

        // ==========================================
        // ROUTER & VIEW RENDERER
        // ==========================================
        const router = {
            async navigate(view) {
                const app = document.getElementById('app');
                if (!token && view !== 'login' && view !== 'register') view = 'login';
                // Access gate: active subscription OR active trial; otherwise the paywall
                const hasAccess = currentUser && (currentUser.subscribed === 1 || currentUser.trial_active === true);
                if (token && currentUser && !hasAccess && view !== 'login' && view !== 'paywall') view = 'paywall';
                currentView = view;
                updateNavActiveState(view);

                // ── SUBSCRIPTION PAYWALL VIEW ──
                if (view === 'paywall') {
                    const demoBtn = DEMO_VIDEO_URL
                        ? \`<a href="\${DEMO_VIDEO_URL}" target="_blank" rel="noopener" class="btn btn-secondary btn-block" style="margin-top:10px"><i class="fa-solid fa-play"></i> Watch the 60-second demo</a>\`
                        : '';
                    const trialEnded = currentUser && currentUser.trial_ends_at && currentUser.trial_active !== true;
                    const paywallText = trialEnded
                        ? 'Your free 14-day trial has ended. Subscribe to keep Elevate CRM, Field Time Tracker, and Review Dispatch working for your crew.'
                        : "This suite is a paid product — it's not free. Subscribe to unlock Elevate CRM, Field Time Tracker, and Review Dispatch for your crew.";
                    app.innerHTML = \`
                        <div class="login-wrapper">
                            <div class="login-card">
                                <div class="login-logo">
                                    <div class="logo-icon"><i class="fa-solid fa-hard-hat"></i></div>
                                    <h2>Contractor Pro Suite</h2>
                                    <p class="login-brandline">by <span>TECHGURU</span></p>
                                    <p class="login-subtitle">Elevate CRM · Field Time Tracker · Review Dispatch</p>
                                </div>
                                <div class="card card-elevated" style="text-align:center">
                                    <div style="font-size:2rem; margin-bottom:10px; color:var(--accent-brand)"><i class="fa-solid fa-lock"></i></div>
                                    <h3 style="margin-bottom:8px; font-size:1.15rem;">Subscription Required</h3>
                                    <p style="color:var(--text-secondary); font-size:0.9rem; margin-bottom:18px; line-height:1.5">\${paywallText}</p>
                                    <div style="margin-bottom:16px"><span style="font-size:1.9rem; font-weight:800; letter-spacing:-0.02em">$9.99</span><span style="color:var(--text-secondary); font-size:0.9rem"> /month</span><div style="color:var(--text-secondary); font-size:0.8rem; margin-top:2px">14-day free trial included · cancel anytime</div></div>
                                    \${SUBSCRIBE_URL
                                        ? \`<a href="\${SUBSCRIBE_URL}" target="_blank" rel="noopener" class="btn btn-primary btn-block btn-lg"><i class="fa-solid fa-credit-card"></i> Subscribe Now</a>\`
                                        : \`<a href="https://book.techguruofficial.us/" target="_blank" rel="noopener" class="btn btn-primary btn-block btn-lg"><i class="fa-solid fa-calendar-check"></i> Talk to us to subscribe</a>\`}
                                    \${demoBtn}
                                    <button onclick="auth.logout()" class="btn btn-ghost btn-block" style="margin-top:10px">Log out</button>
                                </div>
                            </div>
                        </div>
                    \`;
                    branding.applyCached();
                    return;
                }

                // ── LOGIN VIEW ──
                if (view === 'login') {
                    app.innerHTML = \`
                        <div class="login-wrapper">
                            <div class="login-card">
                                <div class="login-logo">
                                    <div class="logo-icon"><i class="fa-solid fa-hard-hat"></i></div>
                                    <h2>Contractor Pro Suite</h2>
                                    <p class="login-brandline">by <span>TECHGURU</span></p>
                                    <p class="login-subtitle">Elevate CRM · Field Time Tracker · Review Dispatch</p>
                                </div>
                                <div class="card card-elevated">
                                    <form id="loginForm" onsubmit="event.preventDefault(); auth.login(this.email.value, this.password.value)">
                                        <div class="input-group">
                                            <label class="label">Email Address</label>
                                            <input name="email" type="email" required class="input" placeholder="you@company.com" autocomplete="email">
                                        </div>
                                        <div class="input-group">
                                            <label class="label">Password</label>
                                            <input name="password" type="password" required class="input" placeholder="••••••••" autocomplete="current-password">
                                        </div>
                                        <button type="submit" class="btn btn-primary btn-block btn-lg" style="margin-top:8px">
                                            <i class="fa-solid fa-arrow-right-to-bracket"></i> Secure Log In
                                        </button>
                                    </form>
                                    <div style="border-top:1px solid var(--border-subtle); margin-top:18px; padding-top:16px; text-align:center">
                                        <p style="color:var(--text-secondary); font-size:0.85rem; margin-bottom:10px">New to Contractor Pro?</p>
                                        <button type="button" onclick="router.navigate('register')" class="btn btn-secondary btn-block"><i class="fa-solid fa-rocket"></i> Start your free 14-day trial</button>
                                    </div>
                                </div>
                                <p class="login-footer"><i class="fa-solid fa-lock" style="margin-right:4px"></i> Start free for 14 days · Secured with PBKDF2-SHA256</p>
                            </div>
                        </div>
                    \`;
                    branding.applyCached();
                    return;
                }

                // ── REGISTER VIEW (self-serve sign-up; the API grants the 14-day trial) ──
                if (view === 'register') {
                    app.innerHTML = \`
                        <div class="login-wrapper">
                            <div class="login-card">
                                <div class="login-logo">
                                    <div class="logo-icon"><i class="fa-solid fa-hard-hat"></i></div>
                                    <h2>Contractor Pro Suite</h2>
                                    <p class="login-brandline">by <span>TECHGURU Studio</span></p>
                                    <p class="login-subtitle">Elevate CRM · Field Time Tracker · Review Dispatch</p>
                                </div>
                                <div class="card card-elevated">
                                    <h3 style="margin-bottom:4px; font-size:1.05rem;">Start your free 14-day trial</h3>
                                    <p style="color:var(--text-secondary); font-size:0.85rem; margin-bottom:16px; line-height:1.5">Then $9.99/month. No card required to start — create your account and you're in.</p>
                                    <form id="registerForm" onsubmit="event.preventDefault(); auth.register(document.getElementById('regName').value, document.getElementById('regEmail').value, document.getElementById('regPassword').value)">
                                        <div class="input-group">
                                            <label class="label">Your Name</label>
                                            <input id="regName" type="text" required class="input" placeholder="Jane Contractor" autocomplete="name">
                                        </div>
                                        <div class="input-group">
                                            <label class="label">Email Address</label>
                                            <input id="regEmail" type="email" required class="input" placeholder="you@company.com" autocomplete="email">
                                        </div>
                                        <div class="input-group">
                                            <label class="label">Password</label>
                                            <input id="regPassword" type="password" required class="input" placeholder="••••••••" autocomplete="new-password">
                                        </div>
                                        <button type="submit" class="btn btn-primary btn-block btn-lg" style="margin-top:8px">
                                            <i class="fa-solid fa-rocket"></i> Create account — start free trial
                                        </button>
                                    </form>
                                    <p style="text-align:center; margin-top:14px; font-size:0.82rem; color:var(--text-secondary)">Already have an account? <a href="#" onclick="event.preventDefault(); router.navigate('login')" style="color:var(--accent-brand); font-weight:600">Log in</a></p>
                                </div>
                                <p class="login-footer"><i class="fa-solid fa-lock" style="margin-right:4px"></i> Free for 14 days · Then $9.99/mo · Secured with PBKDF2-SHA256</p>
                            </div>
                        </div>
                    \`;
                    branding.applyCached();
                    return;
                }

                // Hydrate customer data across views
                if (['dashboard', 'crm', 'tracker', 'reviews'].includes(view)) {
                    try {
                        const res = await fetch(API_URL + '/api/customers', { headers: { 'Authorization': 'Bearer ' + token } });
                        if (res.status === 401) { auth.logout(); return; }
                        customersData = await res.json();
                    } catch(e) {
                        showToast('Failed to load customer data', 'error');
                        return;
                    }
                }

                // ── DASHBOARD VIEW (Direction A — KPI dashboard home) ──
                // All figures are computed live from /api/customers (and, for admins,
                // /api/admin/timesheets). Nothing here is hardcoded: an empty account
                // (production, 0 clients) renders $0 / 0s plus the empty state below.
                if (view === 'dashboard') {
                    // Best-effort hours for admins (timesheets are admin-only)
                    if (currentUser.role === 'admin') {
                        try {
                            const tRes = await fetch(API_URL + '/api/admin/timesheets', { headers: { 'Authorization': 'Bearer ' + token } });
                            if (tRes.ok) lastTimesheetLogs = await tRes.json();
                        } catch (e) {}
                    }
                    const totalValue = customersData.reduce((sum, c) => sum + parseFloat(c.invoice_value || 0), 0);
                    const statusCounts = { Lead: 0, Quote: 0, 'In Progress': 0, Complete: 0 };
                    customersData.forEach(c => { if (statusCounts[c.status] !== undefined) statusCounts[c.status]++; });
                    const reviewsPending = statusCounts.Complete;
                    const hoursLogged = lastTimesheetLogs.reduce((sum, l) => sum + (l.clock_out ? (new Date(l.clock_out) - new Date(l.clock_in)) / 3600000 : 0), 0);
                    const hour = new Date().getHours();
                    const greeting = hour < 12 ? 'Good morning' : hour < 17 ? 'Good afternoon' : 'Good evening';
                    const firstName = (currentUser.name || 'there').split(' ')[0];
                    const todayStr = new Date().toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric' });
                    const pipeStatuses = ['Lead', 'Quote', 'In Progress', 'Complete'];
                    const pipeFill = { 'Lead': 'pipe-fill-blue', 'Quote': 'pipe-fill-violet', 'In Progress': 'pipe-fill-amber', 'Complete': 'pipe-fill-brand' };
                    const maxPipe = Math.max(1, ...pipeStatuses.map(s => customersData.filter(c => c.status === s).reduce((sum, c) => sum + parseFloat(c.invoice_value || 0), 0)));
                    const attention = [];
                    customersData.forEach(c => {
                        if (c.status === 'Lead') attention.push({ c, why: 'New lead — follow up & send a quote', icon: 'fa-user-plus', action: "router.navigate('crm')", label: 'Open in CRM' });
                        else if (c.status === 'Quote') attention.push({ c, why: 'Quote out — waiting on a decision', icon: 'fa-file-signature', action: "router.navigate('crm')", label: 'Open in CRM' });
                        else if (c.status === 'In Progress') attention.push({ c, why: 'Job in progress — track crew time', icon: 'fa-clock', action: "router.navigate('tracker')", label: 'Clock in' });
                        else if (c.status === 'Complete') attention.push({ c, why: 'Job complete — ask for a review', icon: 'fa-star', action: "router.navigate('reviews')", label: 'Request review' });
                    });

                    app.innerHTML = \`
                        <div class="dash-hero">
                            <div>
                                <h1>\${greeting}, \${firstName}</h1>
                                <p class="subtitle">Here is what is happening across your jobs today.</p>
                            </div>
                            <div class="dash-chips">
                                <span class="dash-date-chip"><i class="fa-solid fa-calendar-day"></i>\${todayStr}</span>
                                \${currentUser.role === 'admin' && lastTimesheetLogs.length ? \`<span class="dash-date-chip"><i class="fa-solid fa-clock"></i>\${hoursLogged.toFixed(1)} hrs logged</span>\` : ''}
                            </div>
                        </div>

                        <div class="kpi-grid">
                            <div class="kpi-card" onclick="router.navigate('crm')">
                                <div class="kpi-icon kpi-icon-brand"><i class="fa-solid fa-sack-dollar"></i></div>
                                <div class="kpi-value">\${formatCurrency(totalValue)}</div>
                                <div class="kpi-label">Pipeline Value</div>
                                <div class="kpi-sub">Across \${customersData.length} client\${customersData.length === 1 ? '' : 's'}</div>
                            </div>
                            <div class="kpi-card" onclick="router.navigate('crm')">
                                <div class="kpi-icon kpi-icon-amber"><i class="fa-solid fa-helmet-safety"></i></div>
                                <div class="kpi-value">\${statusCounts['In Progress']}</div>
                                <div class="kpi-label">Active Jobs</div>
                                <div class="kpi-sub">\${statusCounts.Quote} quote\${statusCounts.Quote === 1 ? '' : 's'} out</div>
                            </div>
                            <div class="kpi-card" onclick="router.navigate('crm')">
                                <div class="kpi-icon kpi-icon-blue"><i class="fa-solid fa-user-plus"></i></div>
                                <div class="kpi-value">\${statusCounts.Lead}</div>
                                <div class="kpi-label">New Leads</div>
                                <div class="kpi-sub">Ready for follow-up</div>
                            </div>
                            <div class="kpi-card" onclick="router.navigate('reviews')">
                                <div class="kpi-icon kpi-icon-violet"><i class="fa-solid fa-star"></i></div>
                                <div class="kpi-value">\${reviewsPending}</div>
                                <div class="kpi-label">Reviews to Request</div>
                                <div class="kpi-sub">\${statusCounts.Complete} job\${statusCounts.Complete === 1 ? '' : 's'} complete</div>
                            </div>
                        </div>

                        <div class="dash-grid">
                            \${customersData.length === 0 ? \`
                            <div class="dash-panel dash-empty" style="grid-column: 1 / -1">
                                <div><i class="fa-solid fa-hard-hat"></i></div>
                                <h3>No jobs yet</h3>
                                <p>Add your first client and your pipeline, jobs and reviews will show up here.</p>
                                <button onclick="router.navigate('crm')" class="btn btn-primary"><i class="fa-solid fa-plus"></i> Add your first client</button>
                            </div>\` : \`
                            <div class="dash-panel">
                                <h3>Pipeline breakdown</h3>
                                <p class="panel-sub">Contract value by stage</p>
                                \${pipeStatuses.map(s => {
                                    const v = customersData.filter(c => c.status === s).reduce((sum, c) => sum + parseFloat(c.invoice_value || 0), 0);
                                    const n = statusCounts[s];
                                    const w = v > 0 ? Math.max(4, Math.round((v / maxPipe) * 100)) : 0;
                                    return \`<div class="pipe-row">
                                        <div class="pipe-top"><span>\${s} · \${n}</span><span class="pipe-val">\${formatCurrency(v)}</span></div>
                                        <div class="pipe-track"><div class="pipe-fill \${pipeFill[s]}" style="width:\${w}%"></div></div>
                                    </div>\`;
                                }).join('')}
                            </div>
                            <div class="dash-panel">
                                <h3>Needs attention</h3>
                                <p class="panel-sub">The next move on each job</p>
                                <div class="attention-list">
                                    \${attention.length === 0 ? '<div class="dash-empty"><p style="margin-bottom:0">All caught up — nothing needs attention.</p></div>' : attention.slice(0, 5).map(a => \`
                                    <div class="attention-row" onclick="\${a.action}">
                                        <div class="att-icon"><i class="fa-solid \${a.icon}"></i></div>
                                        <div class="att-body">
                                            <div class="att-name">\${a.c.name}</div>
                                            <div class="att-why">\${a.why}</div>
                                        </div>
                                        <i class="fa-solid fa-chevron-right att-chevron"></i>
                                    </div>\`).join('')}
                                </div>
                            </div>\`}
                        </div>

                        <div class="shortcut-row">
                            <button class="shortcut-btn" onclick="router.navigate('crm')">
                                <i class="fa-solid fa-users"></i><span>New client</span><small>Add a lead or job to the pipeline</small>
                            </button>
                            <button class="shortcut-btn" onclick="router.navigate('tracker')">
                                <i class="fa-solid fa-clock"></i><span>Clock in</span><small>Start the timer on a job site</small>
                            </button>
                            <button class="shortcut-btn" onclick="router.navigate('reviews')">
                                <i class="fa-solid fa-star"></i><span>Request a review</span><small>Text or email a finished client</small>
                            </button>
                        </div>
                    \`;
                }

                // ── CRM VIEW ──
                if (view === 'crm') {
                    const totalValue = customersData.reduce((sum, c) => sum + parseFloat(c.invoice_value || 0), 0);
                    const statusCounts = { Lead: 0, Quote: 0, 'In Progress': 0, Complete: 0 };
                    customersData.forEach(c => { if (statusCounts[c.status] !== undefined) statusCounts[c.status]++; });

                    app.innerHTML = \`
                        <div class="page-header">
                            <div>
                                <h1>Elevate CRM</h1>
                                <p class="subtitle">\${customersData.length} total clients · Manage jobs & leads</p>
                            </div>
                            <button onclick="document.getElementById('crmModal').classList.remove('hidden')" class="btn btn-primary">
                                <i class="fa-solid fa-plus"></i> New Client
                            </button>
                        </div>

                        <div class="stat-bar">
                            <div class="stat-card">
                                <div class="stat-value text-brand">\${formatCurrency(totalValue)}</div>
                                <div class="stat-label">Pipeline Value</div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-value text-blue">\${statusCounts.Lead}</div>
                                <div class="stat-label">New Leads</div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-value text-amber">\${statusCounts['In Progress']}</div>
                                <div class="stat-label">Active Jobs</div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-value" style="color: var(--accent-brand)">\${statusCounts.Complete}</div>
                                <div class="stat-label">Completed</div>
                            </div>
                        </div>

                        <!-- Add Client Modal -->
                        <div id="crmModal" class="modal-overlay hidden">
                            <div class="modal-content">
                                <h3 style="margin-bottom:20px; font-size:1.15rem;">Add Customer Lead</h3>
                                <form onsubmit="event.preventDefault(); router.addCustomer(this)">
                                    <div class="input-group">
                                        <label class="label">Full Name or Business</label>
                                        <input type="text" name="cname" required class="input" placeholder="John's Roofing LLC">
                                    </div>
                                    <div class="input-group">
                                        <label class="label">Phone</label>
                                        <input type="text" name="cphone" class="input" placeholder="(555) 123-4567">
                                    </div>
                                    <div class="input-group">
                                        <label class="label">Email</label>
                                        <input type="email" name="cemail" class="input" placeholder="client@email.com">
                                    </div>
                                    <div class="input-group">
                                        <label class="label">Project Site Address</label>
                                        <input type="text" name="caddress" class="input" placeholder="123 Main St, City, ST">
                                    </div>
                                    <div class="input-group">
                                        <label class="label">Status</label>
                                        <select name="cstatus" class="input">
                                            <option>Lead</option><option>Quote</option><option>In Progress</option><option>Complete</option>
                                        </select>
                                    </div>
                                    <div class="input-group">
                                        <label class="label">Invoice / Contract Value ($)</label>
                                        <input type="number" step="0.01" name="cvalue" class="input" placeholder="0.00">
                                    </div>
                                    <div class="flex justify-between" style="margin-top:20px">
                                        <button type="button" onclick="document.getElementById('crmModal').classList.add('hidden')" class="btn btn-secondary">Cancel</button>
                                        <button type="submit" class="btn btn-primary"><i class="fa-solid fa-check"></i> Save Client</button>
                                    </div>
                                </form>
                            </div>
                        </div>

                        <!-- Customer Cards -->
                        <div class="customer-list">
                            \${customersData.length === 0 ? '<div class="empty-state"><i class="fa-solid fa-users"></i><p>No customers yet. Add your first client to get started.</p></div>' : ''}
                            \${customersData.map((c, i) => \`
                                <div class="card customer-card" style="animation-delay: \${i * 0.05}s">
                                    <div class="flex justify-between items-center">
                                        <div style="min-width:0; flex:1">
                                            <span class="badge \${getStatusBadgeClass(c.status)}">\${c.status}</span>
                                            <h3 style="margin-top:6px">\${c.name}</h3>
                                            <div class="customer-meta">
                                                <i class="fa-solid fa-location-dot"></i>
                                                <span>\${c.address || 'No location saved'}</span>
                                            </div>
                                            \${c.phone ? '<div class="customer-meta"><i class="fa-solid fa-phone"></i><span>' + c.phone + '</span></div>' : ''}
                                        </div>
                                        <div class="customer-value">
                                            <div class="amount">\${formatCurrency(c.invoice_value)}</div>
                                            <div class="amount-label">Contract</div>
                                        </div>
                                    </div>
                                    <div class="card-actions">
                                        <button onclick="docs.workOrderByIndex(\${i})" class="btn btn-secondary btn-sm"><i class="fa-solid fa-file-pdf"></i> Work Order PDF</button>
                                        <button onclick="crewFiles.openByIndex(\${i})" class="btn btn-secondary btn-sm"><i class="fa-solid fa-folder-open"></i> Files <span id="fileCount-\${c.id}"></span></button>
                                    </div>
                                </div>
                            \`).join('')}
                        </div>
                    \`;
                }

                // ── TIME TRACKER VIEW ──
                if (view === 'tracker') {
                    app.innerHTML = \`
                        <div class="page-header">
                            <div>
                                <h1>Field Time Tracker</h1>
                                <p class="subtitle">Clock in & out of job sites</p>
                            </div>
                        </div>

                        <div class="clock-panel">
                            <div class="card card-elevated card-accent">
                                <div class="clock-identity">
                                    <div class="avatar">\${getInitials(currentUser.name)}</div>
                                    <span class="label" style="margin-bottom:4px">Active Crew Identity</span>
                                    <h2>\${currentUser.name}</h2>
                                </div>

                                <form onsubmit="event.preventDefault();">
                                    <div class="input-group">
                                        <label class="label">Assign Job Site</label>
                                        <select id="trackJobSelect" class="input">
                                            <option value="">General Overhead / Shop Time</option>
                                            \${customersData.map(c => '<option value="' + c.id + '">' + c.name + '</option>').join('')}
                                        </select>
                                    </div>
                                    <div class="input-group">
                                        <label class="label">Shift Notes</label>
                                        <input id="trackNotes" type="text" class="input" placeholder="Framing, material run, cleanup...">
                                    </div>
                                    <div class="clock-buttons">
                                        <button onclick="router.clockIn()" type="button" class="clock-btn clock-in">
                                            <i class="fa-solid fa-play"></i>
                                            <span>Clock In</span>
                                        </button>
                                        <button onclick="router.clockOut()" type="button" class="clock-btn clock-out">
                                            <i class="fa-solid fa-stop"></i>
                                            <span>Clock Out</span>
                                        </button>
                                    </div>
                                </form>
                            </div>
                        </div>
                    \`;
                }

                // ── REVIEWS VIEW ──
                if (view === 'reviews') {
                    app.innerHTML = \`
                        <div class="page-header">
                            <div>
                                <h1>Review Dispatch</h1>
                                <p class="subtitle">Generate review traffic before leaving the site</p>
                            </div>
                        </div>

                        <div class="customer-list">
                            \${customersData.length === 0 ? '<div class="empty-state"><i class="fa-solid fa-star"></i><p>No clients available for review requests.</p></div>' : ''}
                            \${customersData.map((c, i) => \`
                                <div class="card customer-card review-card" style="animation-delay: \${i * 0.05}s">
                                    <div style="min-width:0; flex:1">
                                        <h3>\${c.name}</h3>
                                        <div class="customer-meta">
                                            <i class="fa-solid fa-phone"></i>
                                            <span>\${c.phone || 'No phone'}</span>
                                            <span style="margin:0 4px;color:var(--text-muted)">·</span>
                                            <i class="fa-solid fa-envelope"></i>
                                            <span>\${c.email || 'No email'}</span>
                                        </div>
                                    </div>
                                    <div class="review-actions">
                                        <button onclick="router.sendReview('\${c.phone}', '\${c.name}', 'sms')" class="btn btn-blue" title="Send SMS Review Request">
                                            <i class="fa-solid fa-comment-sms"></i> Text
                                        </button>
                                        <button onclick="router.sendReview('\${c.email}', '\${c.name}', 'email')" class="btn btn-primary" title="Send Email Review Request">
                                            <i class="fa-solid fa-envelope"></i> Email
                                        </button>
                                    </div>
                                </div>
                            \`).join('')}
                        </div>
                    \`;
                }

                // ── ADMIN VIEW ──
                if (view === 'admin') {
                    if (currentUser.role !== 'admin') { router.navigate('dashboard'); return; }
                    let logs = [];
                    try {
                        const res = await fetch(API_URL + '/api/admin/timesheets', { headers: { 'Authorization': 'Bearer ' + token } });
                        logs = await res.json();
                        lastTimesheetLogs = Array.isArray(logs) ? logs : [];
                    } catch(e) {
                        showToast('Failed to load timesheet data', 'error');
                    }

                    // Subscription status for the Billing card (from the login/me data on currentUser)
                    const billing = (() => {
                        if (currentUser.subscribed === 1) return { status: 'Active subscription', detail: 'Contractor Pro is active on this account.', showBtn: false };
                        if (currentUser.trial_active === true && currentUser.trial_ends_at) {
                            const iso = currentUser.trial_ends_at.includes('T') ? currentUser.trial_ends_at : currentUser.trial_ends_at.replace(' ', 'T') + 'Z';
                            const days = Math.max(1, Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000));
                            const endStr = new Date(iso).toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });
                            return { status: 'Free trial active — ' + days + ' day' + (days === 1 ? '' : 's') + ' left', detail: 'Your trial ends ' + endStr + '. Subscribe now so your crew never loses access.', showBtn: true };
                        }
                        return { status: 'No active subscription', detail: 'Subscribe to unlock Contractor Pro for your crew.', showBtn: true };
                    })();

                    app.innerHTML = \`
                        <div class="page-header">
                            <div>
                                <h1><i class="fa-solid fa-shield-halved" style="color:var(--accent-violet);margin-right:8px"></i>Admin Panel</h1>
                                <p class="subtitle">Complete labor hours audit trail</p>
                            </div>
                            <button onclick="docs.timesheetReport()" class="btn btn-primary">
                                <i class="fa-solid fa-file-pdf"></i> Export PDF
                            </button>
                        </div>

                        <div class="card" style="margin-bottom:18px">
                            <h3 style="margin-bottom:4px;font-size:1rem;"><i class="fa-solid fa-credit-card" style="color:var(--accent-brand);margin-right:8px"></i>Subscription &amp; Billing</h3>
                            <p class="subtitle" style="margin-bottom:12px">Contractor Pro — $9.99/month after a 14-day free trial. Cancel anytime.</p>
                            <div style="display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap">
                                <div>
                                    <div style="font-weight:700; font-size:0.95rem">\${billing.status}</div>
                                    <div style="color:var(--text-secondary); font-size:0.82rem; margin-top:2px">\${billing.detail}</div>
                                </div>
                                <div><span style="font-size:1.5rem; font-weight:800">$9.99</span><span style="color:var(--text-secondary); font-size:0.85rem">/mo</span></div>
                            </div>
                            \${billing.showBtn ? (SUBSCRIBE_URL
                                ? \`<a href="\${SUBSCRIBE_URL}" target="_blank" rel="noopener" class="btn btn-primary btn-block" style="margin-top:14px"><i class="fa-solid fa-credit-card"></i> Subscribe Now — $9.99/mo</a><p style="color:var(--text-muted); font-size:0.75rem; margin-top:8px; text-align:center">Secure checkout on Stripe. Use this account's email (\${currentUser.email}) so your subscription activates on the right account.</p>\`
                                : \`<a href="https://book.techguruofficial.us/" target="_blank" rel="noopener" class="btn btn-primary btn-block" style="margin-top:14px"><i class="fa-solid fa-calendar-check"></i> Talk to us to subscribe</a>\`) : \`<p style="color:var(--text-secondary); font-size:0.8rem; margin-top:12px"><i class="fa-solid fa-circle-check" style="color:var(--accent-brand); margin-right:6px"></i>You're all set. To change or cancel, use the link in your Stripe receipt email.</p>\`}
                        </div>

                        <div class="card" style="margin-bottom:18px">
                            <h3 style="margin-bottom:4px;font-size:1rem;"><i class="fa-solid fa-palette" style="color:var(--accent-brand);margin-right:8px"></i>Business branding</h3>
                            <p class="subtitle" style="margin-bottom:12px">Your logo appears on the login screen and your PDFs. Swap it anytime.</p>
                            <div class="brand-card">
                                <div class="brand-preview" id="brandPreviewImg"><i class="fa-solid fa-hard-hat"></i></div>
                                <div>
                                    <label class="btn btn-secondary btn-sm" style="cursor:pointer">
                                        <i class="fa-solid fa-upload"></i> Upload logo
                                        <input type="file" id="brandFileInput" accept="image/*" style="display:none" onchange="branding.upload(this)">
                                    </label>
                                    <button id="brandRemoveBtn" onclick="branding.remove()" class="btn btn-ghost btn-sm" style="margin-left:8px;display:none"><i class="fa-solid fa-trash"></i> Remove</button>
                                    <div id="brandStatus" style="margin-top:8px;font-size:0.78rem;color:var(--text-secondary)"></div>
                                </div>
                            </div>
                        </div>

                        <div class="stat-bar" style="grid-template-columns: 1fr 1fr;">
                            <div class="stat-card">
                                <div class="stat-value text-blue">\${logs.length}</div>
                                <div class="stat-label">Total Entries</div>
                            </div>
                            <div class="stat-card">
                                <div class="stat-value text-amber">\${logs.filter(l => !l.clock_out).length}</div>
                                <div class="stat-label">Currently Clocked In</div>
                            </div>
                        </div>

                        <div class="overflow-x">
                            <div class="data-table-wrapper">
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th>Crew</th>
                                            <th>Site</th>
                                            <th>Clock In</th>
                                            <th>Clock Out</th>
                                            <th>Notes</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        \${logs.length === 0 ? '<tr><td colspan="5" style="text-align:center;padding:32px;color:var(--text-muted)">No timesheet entries recorded yet.</td></tr>' : ''}
                                        \${logs.map(l => \`
                                            <tr>
                                                <td style="font-weight:600;color:var(--text-primary)">\${l.crew_name}</td>
                                                <td style="color:var(--accent-brand)">\${l.customer_name || 'General Overhead'}</td>
                                                <td style="font-size:0.75rem">\${new Date(l.clock_in).toLocaleString()}</td>
                                                <td style="font-size:0.75rem">\${l.clock_out ? new Date(l.clock_out).toLocaleString() : '<span class="pulse-live"><span class="status-dot active"></span>ON CLOCK</span>'}</td>
                                                <td style="font-size:0.75rem;font-style:italic;color:var(--text-tertiary)">\${l.notes || '—'}</td>
                                            </tr>
                                        \`).join('')}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    \`;
                    branding.renderPreview();
                }
            },

            async addCustomer(form) {
                const payload = {
                    name: form.cname.value,
                    phone: form.cphone.value,
                    email: form.cemail.value,
                    address: form.caddress.value,
                    status: form.cstatus.value,
                    invoice_value: parseFloat(form.cvalue.value) || 0
                };
                try {
                    await fetch(API_URL + '/api/customers', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                        body: JSON.stringify(payload)
                    });
                    document.getElementById('crmModal').classList.add('hidden');
                    showToast(payload.name + ' added successfully!');
                    router.navigate('crm');
                } catch(e) {
                    showToast('Failed to add customer', 'error');
                }
            },

            async clockIn() {
                const jobId = document.getElementById('trackJobSelect').value;
                const notes = document.getElementById('trackNotes').value;
                try {
                    const res = await fetch(API_URL + '/api/time/clockin', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                        body: JSON.stringify({ customer_id: jobId || null, notes })
                    });
                    const data = await res.json();
                    if (data.error) { showToast(data.error, 'error'); return; }
                    showToast('Successfully Clocked In! ⏱️');
                } catch(e) {
                    showToast('Clock in failed', 'error');
                }
            },

            async clockOut() {
                try {
                    const res = await fetch(API_URL + '/api/time/clockout', {
                        method: 'POST',
                        headers: { 'Authorization': 'Bearer ' + token }
                    });
                    const data = await res.json();
                    if (data.error) { showToast(data.error, 'error'); return; }
                    showToast('Successfully Clocked Out! ✅');
                } catch(e) {
                    showToast('Clock out failed', 'error');
                }
            },

            sendReview(target, name, type) {
                if (!target || target === 'undefined' || target === 'null' || target === '') {
                    showToast('No contact information available for this client.', 'info');
                    return;
                }
                const reviewUrl = "https://search.google.com/local/writereview?placeid=YOUR_GOOGLE_PLACE_ID";
                const msg = encodeURIComponent('Hi ' + name + ', thanks for working with us! If you are happy with our work, could you leave us a quick Google review here? ' + reviewUrl);
                
                if (type === 'sms') {
                    window.location.href = 'sms:' + target + '?body=' + msg;
                } else {
                    window.location.href = 'mailto:' + target + '?subject=Thank%20You!&body=' + msg;
                }
                showToast('Review request dispatched via ' + (type === 'sms' ? 'SMS' : 'Email') + '!');
            }
        };

        // ==========================================
        // DOCUMENTS (PDF) — work orders & timesheet reports
        // Print / Share / Email / Save, generated on-device with jsPDF
        // ==========================================
        const docs = {
            current: null,

            jspdf() {
                if (!window.jspdf || !window.jspdf.jsPDF) { showToast('PDF engine still loading — try again in a moment', 'error'); return null; }
                return new window.jspdf.jsPDF({ unit: 'pt', format: 'letter' });
            },

            brandHeader(doc, title, subtitle) {
                doc.setFillColor(249, 115, 22);
                doc.rect(0, 0, 612, 64, 'F');
                let tx = 40;
                try {
                    if (typeof branding !== 'undefined' && branding.logoDataUrl) {
                        const m = /^data:image\\/(png|jpeg|jpg);/i.exec(branding.logoDataUrl);
                        if (m) {
                            const fmt = m[1].toLowerCase() === 'png' ? 'PNG' : 'JPEG';
                            doc.addImage(branding.logoDataUrl, fmt, 40, 12, 40, 40);
                            tx = 92;
                        }
                    }
                } catch (e) {}
                doc.setTextColor(255, 255, 255);
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(20);
                doc.text('TECHGURU', tx, 30);
                doc.setFontSize(10);
                doc.setFont('helvetica', 'normal');
                doc.text('Contractor Pro Suite', 40, 48);
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(16);
                doc.text(title, 572, 30, { align: 'right' });
                doc.setFont('helvetica', 'normal');
                doc.setFontSize(10);
                doc.text(subtitle || '', 572, 48, { align: 'right' });
                doc.setTextColor(30, 30, 30);
            },

            docFooter(doc, dateStr) {
                doc.setFontSize(9);
                doc.setTextColor(140, 140, 140);
                doc.text('Generated by Contractor Pro Suite · by TECHGURU · ' + dateStr, 40, 760);
                doc.setTextColor(30, 30, 30);
            },

            buildWorkOrder(c) {
                const doc = this.jspdf();
                if (!doc) return null;
                const dateStr = new Date().toLocaleDateString();
                this.brandHeader(doc, 'WORK ORDER', dateStr);
                let y = 100;
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(13);
                doc.text('Client', 40, y);
                y += 20;
                doc.setFont('helvetica', 'normal');
                doc.setFontSize(11);
                const lines = [c.name || '', c.address || 'No address saved', ((c.phone ? 'Ph: ' + c.phone : '') + (c.email ? '   ' + c.email : ''))];
                lines.forEach(function (ln) { if (ln) { doc.text(String(ln).slice(0, 80), 40, y); y += 16; } });
                y += 10;
                doc.setFillColor(245, 245, 245);
                doc.rect(40, y - 14, 532, 52, 'F');
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(11);
                doc.text('Status: ' + (c.status || 'Lead'), 52, y + 6);
                doc.text('Contract value: ' + formatCurrency(c.invoice_value), 52, y + 26);
                y += 70;
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(13);
                doc.text('Scope of work', 40, y);
                y += 18;
                doc.setFont('helvetica', 'normal');
                doc.setFontSize(11);
                doc.setTextColor(120, 120, 120);
                doc.text('Describe scope, materials, and terms here before sending to the client.', 40, y);
                doc.setTextColor(30, 30, 30);
                y = Math.max(y + 60, 560);
                doc.line(40, y, 260, y);
                doc.line(352, y, 572, y);
                doc.setFontSize(10);
                doc.text('Client signature / date', 40, y + 16);
                doc.text('Contractor signature / date', 352, y + 16);
                this.docFooter(doc, dateStr);
                return doc;
            },

            buildTimesheet(logs) {
                const doc = this.jspdf();
                if (!doc) return null;
                const dateStr = new Date().toLocaleDateString();
                this.brandHeader(doc, 'TIMESHEET REPORT', dateStr);
                let y = 100;
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(10);
                doc.setFillColor(249, 115, 22);
                doc.setTextColor(255, 255, 255);
                doc.rect(40, y - 12, 532, 20, 'F');
                doc.text('Crew', 48, y + 2);
                doc.text('Site', 150, y + 2);
                doc.text('Clock in', 300, y + 2);
                doc.text('Clock out', 420, y + 2);
                doc.text('Hours', 530, y + 2);
                doc.setTextColor(30, 30, 30);
                doc.setFont('helvetica', 'normal');
                y += 22;
                let totalHrs = 0;
                logs.forEach(function (l) {
                    if (y > 720) { doc.addPage(); y = 60; }
                    const hrs = l.clock_out ? (new Date(l.clock_out) - new Date(l.clock_in)) / 3600000 : 0;
                    totalHrs += hrs;
                    doc.setFontSize(9);
                    doc.text(String(l.crew_name || '').slice(0, 18), 48, y);
                    doc.text(String(l.customer_name || 'Overhead').slice(0, 20), 150, y);
                    doc.text(String(new Date(l.clock_in).toLocaleString()).slice(0, 20), 300, y);
                    doc.text(l.clock_out ? String(new Date(l.clock_out).toLocaleString()).slice(0, 20) : 'ON CLOCK', 420, y);
                    doc.text(l.clock_out ? hrs.toFixed(2) : '--', 530, y);
                    y += 16;
                });
                y += 10;
                doc.setFont('helvetica', 'bold');
                doc.setFontSize(11);
                doc.text('Total entries: ' + logs.length + '    Total hours: ' + totalHrs.toFixed(2), 40, y);
                this.docFooter(doc, dateStr);
                return doc;
            },

            openPreview(title, filename, doc) {
                if (!doc) return;
                const blob = doc.output('blob');
                if (this.current && this.current.url) URL.revokeObjectURL(this.current.url);
                const url = URL.createObjectURL(blob);
                this.current = { blob: blob, url: url, filename: filename, title: title };
                let modal = document.getElementById('docModal');
                if (!modal) {
                    modal = document.createElement('div');
                    modal.id = 'docModal';
                    modal.className = 'modal-overlay hidden';
                    document.body.appendChild(modal);
                }
                modal.innerHTML =
                    '<div class="modal-content doc-modal">' +
                    '<h3 style="margin-bottom:4px;font-size:1.15rem;">' + title + '</h3>' +
                    '<p class="subtitle" style="margin-bottom:12px">' + filename + '</p>' +
                    '<iframe class="pdf-frame" src="' + url + '"></iframe>' +
                    '<div class="doc-actions">' +
                    '<button onclick="docs.printDoc()" class="btn btn-primary btn-sm"><i class="fa-solid fa-print"></i> Print</button>' +
                    '<button onclick="docs.shareDoc()" class="btn btn-blue btn-sm"><i class="fa-solid fa-share-nodes"></i> Share</button>' +
                    '<button onclick="docs.emailDoc()" class="btn btn-secondary btn-sm"><i class="fa-solid fa-envelope"></i> Email</button>' +
                    '<button onclick="docs.downloadDoc()" class="btn btn-ghost btn-sm"><i class="fa-solid fa-download"></i> Save</button>' +
                    '</div>' +
                    '<button onclick="this.closest(&quot;.modal-overlay&quot;).classList.add(&quot;hidden&quot;)" class="btn btn-ghost btn-block" style="margin-top:12px">Close</button>' +
                    '</div>';
                modal.classList.remove('hidden');
            },

            printDoc() {
                if (!this.current) return;
                const ifr = document.createElement('iframe');
                ifr.style.position = 'fixed';
                ifr.style.right = '0';
                ifr.style.bottom = '0';
                ifr.style.width = '0';
                ifr.style.height = '0';
                ifr.style.border = '0';
                ifr.src = this.current.url;
                ifr.onload = function () { setTimeout(function () { ifr.contentWindow.focus(); ifr.contentWindow.print(); }, 400); };
                document.body.appendChild(ifr);
                setTimeout(function () { if (ifr.parentNode) ifr.parentNode.removeChild(ifr); }, 60000);
                showToast('Print dialog opened — print it or save as PDF');
            },

            downloadDoc() {
                if (!this.current) return;
                const a = document.createElement('a');
                a.href = this.current.url;
                a.download = this.current.filename;
                document.body.appendChild(a);
                a.click();
                a.remove();
            },

            shareDoc() {
                if (!this.current) return;
                const self = this;
                const file = new File([this.current.blob], this.current.filename, { type: 'application/pdf' });
                if (navigator.canShare && navigator.canShare({ files: [file] })) {
                    navigator.share({ files: [file], title: this.current.title, text: this.current.title + ' — via Contractor Pro Suite' }).catch(function () {});
                } else {
                    self.downloadDoc();
                    showToast('Sharing is not supported here — PDF downloaded instead', 'info');
                }
            },

            emailDoc() {
                if (!this.current) return;
                this.downloadDoc();
                const subject = encodeURIComponent(this.current.title + ' — ' + this.current.filename);
                const body = encodeURIComponent('Hi,\\n\\nPlease see the attached document (' + this.current.filename + '). It was just downloaded to this device — attach it to this email before sending.\\n\\n— Sent via Contractor Pro Suite by TECHGURU');
                window.location.href = 'mailto:?subject=' + subject + '&body=' + body;
                showToast('PDF downloaded — attach it to the email', 'info');
            },

            workOrderByIndex(i) {
                const c = customersData[i];
                if (!c) { showToast('Client not found', 'error'); return; }
                const doc = this.buildWorkOrder(c);
                const safe = String(c.name || 'client').replace(/[^a-z0-9]+/gi, '-').toLowerCase().slice(0, 40);
                this.openPreview('Work Order — ' + c.name, 'work-order-' + safe + '.pdf', doc);
            },

            timesheetReport() {
                if (!lastTimesheetLogs.length) { showToast('No timesheet entries to export', 'info'); return; }
                const doc = this.buildTimesheet(lastTimesheetLogs);
                this.openPreview('Timesheet Report', 'timesheet-report-' + new Date().toISOString().slice(0, 10) + '.pdf', doc);
            }
        };

        // ==========================================
        // CREW FILE UPLOADS — site photos & documents per client
        // ==========================================
        const crewFiles = {
            customerId: null,
            customerName: '',

            esc(s) { return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'); },

            authHeaders() { return { 'Authorization': 'Bearer ' + token }; },

            openByIndex(i) {
                const c = customersData[i];
                if (!c) { showToast('Client not found', 'error'); return; }
                this.customerId = c.id;
                this.customerName = c.name;
                let modal = document.getElementById('filesModal');
                if (!modal) {
                    modal = document.createElement('div');
                    modal.id = 'filesModal';
                    modal.className = 'modal-overlay hidden';
                    document.body.appendChild(modal);
                }
                modal.innerHTML =
                    '<div class="modal-content">' +
                    '<h3 style="margin-bottom:4px;font-size:1.15rem;"><i class="fa-solid fa-folder-open" style="color:var(--accent-brand);margin-right:8px"></i>Files</h3>' +
                    '<p class="subtitle" style="margin-bottom:8px">' + this.esc(c.name) + ' — site photos & documents</p>' +
                    '<div id="fileGrid" class="file-grid"></div>' +
                    '<label class="upload-zone">' +
                    '<i class="fa-solid fa-cloud-arrow-up" style="font-size:1.4rem;color:var(--accent-brand)"></i>' +
                    '<div style="margin-top:8px;font-size:0.85rem">Tap to upload a photo or document</div>' +
                    '<div style="font-size:0.72rem;color:var(--text-muted);margin-top:4px">Images, PDF, Word, text — 10 MB max</div>' +
                    '<input type="file" id="fileInput" accept="image/*,.pdf,.doc,.docx,.txt,.csv" onchange="crewFiles.upload(this)">' +
                    '</label>' +
                    '<div id="uploadStatus" style="margin-top:10px;font-size:0.8rem;color:var(--text-secondary)"></div>' +
                    '<button onclick="this.closest(&quot;.modal-overlay&quot;).classList.add(&quot;hidden&quot;)" class="btn btn-ghost btn-block" style="margin-top:12px">Close</button>' +
                    '</div>';
                modal.classList.remove('hidden');
                this.refresh();
            },

            refresh() {
                const grid = document.getElementById('fileGrid');
                if (!grid) return;
                const self = this;
                grid.innerHTML = '<p class="subtitle">Loading…</p>';
                fetch(API_URL + '/api/uploads?customer_id=' + encodeURIComponent(this.customerId), { headers: this.authHeaders() })
                    .then(function (res) {
                        if (res.status === 501) { grid.innerHTML = '<p class="subtitle">File storage is being connected — check back soon.</p>'; return []; }
                        return res.json();
                    })
                    .then(function (list) {
                        if (!list || !list.length) { grid.innerHTML = '<p class="subtitle" style="grid-column:1/-1">No files yet. Upload the first site photo.</p>'; return; }
                        grid.innerHTML = '';
                        list.forEach(function (f) {
                            const tile = document.createElement('div');
                            tile.className = 'file-tile';
                            const url = API_URL + '/api/uploads/' + f.id;
                            if ((f.content_type || '').indexOf('image/') === 0) {
                                tile.innerHTML = '<img src="' + url + '" alt="' + self.esc(f.filename) + '" loading="lazy">';
                            } else {
                                tile.innerHTML = '<div class="file-icon"><i class="fa-solid fa-file-lines"></i></div><div class="file-name">' + self.esc(f.filename) + '</div>';
                            }
                            const del = document.createElement('button');
                            del.className = 'file-del';
                            del.title = 'Delete';
                            del.innerHTML = '<i class="fa-solid fa-trash"></i>';
                            del.onclick = function (e) { e.stopPropagation(); self.del(f.id); };
                            tile.appendChild(del);
                            tile.onclick = function () { window.open(url, '_blank'); };
                            grid.appendChild(tile);
                        });
                        const badge = document.getElementById('fileCount-' + self.customerId);
                        if (badge) badge.textContent = '(' + list.length + ')';
                    })
                    .catch(function () { grid.innerHTML = '<p class="subtitle">Could not load files.</p>'; });
            },

            upload(input) {
                const file = input.files && input.files[0];
                if (!file) return;
                const self = this;
                if (file.size > 10 * 1024 * 1024) { showToast('File too large (10 MB max)', 'error'); input.value = ''; return; }
                const status = document.getElementById('uploadStatus');
                if (status) status.textContent = 'Uploading ' + file.name + '…';
                const reader = new FileReader();
                reader.onload = function () {
                    const base64 = String(reader.result).split(',')[1];
                    fetch(API_URL + '/api/uploads', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                        body: JSON.stringify({ customer_id: self.customerId, filename: file.name, content_type: file.type || 'application/octet-stream', data: base64 })
                    })
                        .then(function (res) { return res.json().then(function (data) { return { ok: res.ok, data: data }; }); })
                        .then(function (r) {
                            if (!r.ok) { showToast((r.data && r.data.error) || 'Upload failed', 'error'); }
                            else { showToast('File uploaded'); self.refresh(); }
                            if (status) status.textContent = '';
                            input.value = '';
                        })
                        .catch(function () { showToast('Upload failed', 'error'); if (status) status.textContent = ''; input.value = ''; });
                };
                reader.readAsDataURL(file);
            },

            del(id) {
                const self = this;
                if (!confirm('Delete this file?')) return;
                fetch(API_URL + '/api/uploads/' + id, { method: 'DELETE', headers: this.authHeaders() })
                    .then(function () { showToast('File deleted'); self.refresh(); })
                    .catch(function () { showToast('Delete failed', 'error'); });
            }
        };

        // ==========================================
        // BUSINESS BRANDING — per-user logo (login tile, PDFs), swappable anytime
        // ==========================================
        const branding = {
            logoDataUrl: null,
            cacheKey: 'tg_brand_logo',

            applyToTiles() {
                if (!this.logoDataUrl) return;
                const url = this.logoDataUrl;
                document.querySelectorAll('.logo-icon').forEach(function (tile) {
                    tile.innerHTML = '<img src="' + url + '" alt="Business logo">';
                });
            },

            applyCached() {
                try {
                    const cached = localStorage.getItem(this.cacheKey);
                    if (cached) { this.logoDataUrl = cached; this.applyToTiles(); }
                } catch (e) {}
            },

            async load() {
                const gen = (this._gen = (this._gen || 0) + 1);
                try {
                    const res = await fetch(API_URL + '/api/branding/logo', { headers: { 'Authorization': 'Bearer ' + token } });
                    if (!res.ok) return;
                    const data = await res.json();
                    if (!data.has_logo) { this.clear(false); return; }
                    const img = await fetch(API_URL + '/api/branding/logo/file', { headers: { 'Authorization': 'Bearer ' + token } });
                    if (!img.ok) return;
                    const blob = await img.blob();
                    const reader = new FileReader();
                    const self = this;
                    reader.onload = function () {
                        if (gen !== self._gen) return; // a remove/upload happened while loading
                        self.logoDataUrl = String(reader.result);
                        try { localStorage.setItem(self.cacheKey, self.logoDataUrl); } catch (e) {}
                        self.applyToTiles();
                        self.renderPreview();
                    };
                    reader.readAsDataURL(blob);
                } catch (e) {}
            },

            upload(input) {
                const file = input.files && input.files[0];
                const self = this;
                if (!file) return;
                if (!file.type || file.type.indexOf('image/') !== 0) { showToast('Please choose an image file', 'error'); input.value = ''; return; }
                const objUrl = URL.createObjectURL(file);
                const img = new Image();
                img.onload = function () {
                    URL.revokeObjectURL(objUrl);
                    const maxDim = 512;
                    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
                    const w = Math.max(1, Math.round((img.naturalWidth || 512) * scale));
                    const h = Math.max(1, Math.round((img.naturalHeight || 512) * scale));
                    const canvas = document.createElement('canvas');
                    canvas.width = w;
                    canvas.height = h;
                    canvas.getContext('2d').drawImage(img, 0, 0, w, h);
                    const dataUrl = canvas.toDataURL('image/png');
                    const base64 = dataUrl.split(',')[1];
                    const status = document.getElementById('brandStatus');
                    if (status) status.textContent = 'Uploading logo…';
                    fetch(API_URL + '/api/branding/logo', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                        body: JSON.stringify({ filename: file.name, content_type: 'image/png', data: base64 })
                    })
                    .then(function (res) { return res.json().then(function (d) { return { ok: res.ok, d: d }; }); })
                    .then(function (r) {
                        if (!r.ok) { showToast((r.d && r.d.error) || 'Logo upload failed', 'error'); }
                        else {
                            showToast('Logo updated — it is now on your login screen and PDFs');
                            self._gen = (self._gen || 0) + 1; // cancel any in-flight load()
                            self.logoDataUrl = dataUrl;
                            try { localStorage.setItem(self.cacheKey, dataUrl); } catch (e) {}
                            self.applyToTiles();
                            self.renderPreview();
                        }
                        if (status) status.textContent = '';
                        input.value = '';
                    })
                    .catch(function () { showToast('Logo upload failed', 'error'); if (status) status.textContent = ''; input.value = ''; });
                };
                img.onerror = function () { URL.revokeObjectURL(objUrl); showToast('Could not read that image', 'error'); input.value = ''; };
                img.src = objUrl;
            },

            async remove() {
                if (!confirm('Remove your business logo and go back to the default icon?')) return;
                try {
                    await fetch(API_URL + '/api/branding/logo', { method: 'DELETE', headers: { 'Authorization': 'Bearer ' + token } });
                } catch (e) {}
                this.clear(true);
                showToast('Logo removed');
            },

            clear(updatePreview) {
                this._gen = (this._gen || 0) + 1; // cancel any in-flight load()
                this.logoDataUrl = null;
                try { localStorage.removeItem(this.cacheKey); } catch (e) {}
                document.querySelectorAll('.logo-icon').forEach(function (tile) {
                    tile.innerHTML = '<i class="fa-solid fa-hard-hat"></i>';
                });
                if (updatePreview) this.renderPreview();
            },

            renderPreview() {
                const prev = document.getElementById('brandPreviewImg');
                if (!prev) return;
                if (this.logoDataUrl) prev.innerHTML = '<img src="' + this.logoDataUrl + '" alt="Business logo">';
                else prev.innerHTML = '<i class="fa-solid fa-hard-hat"></i>';
                const rm = document.getElementById('brandRemoveBtn');
                if (rm) rm.style.display = this.logoDataUrl ? '' : 'none';
            }
        };

        // ==========================================
        // APP INITIALIZATION
        // ==========================================
        (async function init() {
            // Register the service worker for PWA installability (Microsoft Store)
            if ('serviceWorker' in navigator) {
                window.addEventListener('load', function () {
                    navigator.serviceWorker.register('/sw.js').catch(function () {});
                });
            }
            if (token && currentUser) {
                document.getElementById('navbar').classList.remove('hidden');
                document.body.classList.add('has-navbar');
                if (currentUser.role === 'admin') {
                    document.getElementById('adminTabBtn').classList.remove('hidden');
                }
                // Refresh subscription/trial status (a trial may have expired since last visit)
                try {
                    const meRes = await fetch(API_URL + '/api/auth/me', { headers: { 'Authorization': 'Bearer ' + token } });
                    if (meRes.status === 401) { auth.logout(); return; }
                    if (meRes.ok) {
                        const meData = await meRes.json();
                        if (meData.user) {
                            currentUser = meData.user;
                            localStorage.setItem('user', JSON.stringify(currentUser));
                        }
                    }
                } catch (e) {}
                router.navigate('dashboard');
                branding.load();
            } else {
                document.body.classList.remove('has-navbar');
                router.navigate('login');
            }
        })();
    </script>
</body>
</html>`;
}
