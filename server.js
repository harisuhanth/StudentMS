
require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false
}));

const q = (sql, params = []) => pool.query(sql, params);
const clean = (s, max = 100) => String(s || "").trim().slice(0, max);
const fail = (res, code, message) => res.status(code).json({ error: message });

async function init() {
  const schema = fs.readFileSync(
    path.join(__dirname, "database", "schema.sql"),
    "utf8"
  );

  await q(schema);

  // Safe additive migration. Existing accounts and balances are preserved.
  await q(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0
  `);
}

async function refreshUser(id) {
  const r = await q(`
    SELECT id, username, display_name, role, status,
           credits, permissions, token_version
    FROM users
    WHERE id = $1
  `, [id]);

  return r.rows[0];
}

function publicUser(user) {
  if (!user) return null;

  const {
    token_version,
    ...safeUser
  } = user;

  return safeUser;
}

function setSession(res, user) {
  const token = jwt.sign({
    id: user.id,
    username: user.username,
    role: user.role,
    token_version: user.token_version
  }, JWT_SECRET, { expiresIn: "7d" });

  res.cookie("studentms", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

// Verify the JWT AND check that the account's session version is current.
async function auth(req, res, next) {
  try {
    if (!JWT_SECRET) {
      return fail(res, 500, "Server authentication is not configured.");
    }

    const token = req.cookies.studentms;

    if (!token) return fail(res, 401, "Please sign in.");

    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await refreshUser(decoded.id);

    if (!user) {
      return fail(res, 401, "Account not found. Please sign in again.");
    }

    if (
      Number(decoded.token_version ?? 0) !==
      Number(user.token_version ?? 0)
    ) {
      return fail(res, 401, "Your session is no longer valid. Please sign in again.");
    }

    req.user = user;
    next();
  } catch {
    return fail(res, 401, "Your session expired. Please sign in again.");
  }
}

function active(req, res, next) {
  if (req.user.status !== "active") {
    return fail(res, 403, "Your account is not active.");
  }

  next();
}

function staff(req, res, next) {
  if (!["owner", "admin"].includes(req.user.role)) {
    return fail(res, 403, "Staff access required.");
  }

  next();
}

function owner(req, res, next) {
  if (req.user.role !== "owner") {
    return fail(res, 403, "Owner access required.");
  }

  next();
}

function permission(name) {
  return (req, res, next) => {
    if (
      req.user.role === "owner" ||
      req.user.permissions?.[name] === true
    ) {
      return next();
    }

    return fail(res, 403, "You do not have this permission.");
  };
}

app.get("/api/health", async (req, res) => {
  try {
    await q("SELECT 1");

    res.json({
      status: "ok",
      app: "StudentMS",
      database: "connected"
    });
  } catch {
    res.status(503).json({
      status: "error",
      database: "disconnected"
    });
  }
});

// One-time Owner creation.
app.post(
  "/api/setup-owner",
  rateLimit({ windowMs: 60 * 60 * 1000, limit: 5 }),
  async (req, res) => {
    try {
      if (!process.env.OWNER_SETUP_SECRET) {
        return fail(res, 503, "Owner setup is not configured.");
      }

      const count = await q(
        "SELECT COUNT(*)::int AS n FROM users WHERE role = 'owner'"
      );

      if (count.rows[0].n) {
        return fail(res, 409, "Owner setup has already been completed.");
      }

      const {
        setupSecret,
        username,
        displayName,
        password,
        recoveryKey
      } = req.body;

      if (setupSecret !== process.env.OWNER_SETUP_SECRET) {
        return fail(res, 403, "Invalid setup secret.");
      }

      if (!/^[a-zA-Z0-9_]{3,30}$/.test(username || "")) {
        return fail(res, 400, "Username must be 3–30 letters, numbers or underscores.");
      }

      if (
        !password || password.length < 12 ||
        !recoveryKey || recoveryKey.length < 12
      ) {
        return fail(res, 400, "Use a password and recovery key with at least 12 characters.");
      }

      const ph = await bcrypt.hash(password, 12);
      const rh = await bcrypt.hash(recoveryKey, 12);

      const r = await q(`
        INSERT INTO users
          (username, display_name, password_hash, recovery_hash,
           role, status, credits)
        VALUES ($1, $2, $3, $4, 'owner', 'active', 121)
        RETURNING id, username, display_name, role, status,
                  credits, permissions, token_version
      `, [
        username,
        clean(displayName, 50) || username,
        ph,
        rh
      ]);

      setSession(res, r.rows[0]);

      res.status(201).json({ user: publicUser(r.rows[0]) });
    } catch (e) {
      console.error(e);
      fail(res, 500, "Could not create Owner account. Username may already be taken.");
    }
  }
);

// Student registration.
app.post("/api/register", async (req, res) => {
  try {
    const username = clean(req.body.username, 30);
    const displayName = clean(req.body.displayName, 50);
    const password = req.body.password;
    const recoveryKey = req.body.recoveryKey;

    if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
      return fail(res, 400, "Username must be 3–30 letters, numbers or underscores.");
    }

    if (
      !displayName ||
      !password || password.length < 12 ||
      !recoveryKey || recoveryKey.length < 12
    ) {
      return fail(res, 400, "Enter a display name, and use a password and recovery key with at least 12 characters.");
    }

    const ph = await bcrypt.hash(password, 12);
    const rh = await bcrypt.hash(recoveryKey, 12);

    const r = await q(`
      INSERT INTO users
        (username, display_name, password_hash, recovery_hash)
      VALUES ($1, $2, $3, $4)
      RETURNING id, username, display_name, status
    `, [username, displayName, ph, rh]);

    res.status(201).json({
      message: "Registration submitted. An Owner or authorised admin must approve your account.",
      user: r.rows[0]
    });
  } catch (e) {
    if (e.code === "23505") {
      return fail(res, 409, "That username is already taken.");
    }

    console.error(e);
    fail(res, 500, "Registration failed.");
  }
});

// Login.
app.post("/api/login", async (req, res) => {
  try {
    const username = clean(req.body.username, 30);
    const password = String(req.body.password || "");

    const r = await q(
      "SELECT id, password_hash FROM users WHERE username = $1",
      [username]
    );

    if (
      !r.rows[0] ||
      !(await bcrypt.compare(password, r.rows[0].password_hash))
    ) {
      return fail(res, 401, "Incorrect username or password.");
    }

    const u = await refreshUser(r.rows[0].id);

    if (u.status === "suspended") {
      return fail(res, 403, "This account is suspended.");
    }

    if (u.status === "pending") {
      return fail(res, 403, "Your account is waiting for approval.");
    }

    setSession(res, u);
    res.json({ user: publicUser(u) });
  } catch (e) {
    console.error(e);
    fail(res, 500, "Login failed.");
  }
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("studentms");
  res.json({ ok: true });
});

app.get("/api/me", auth, async (req, res) => {
  res.json({ user: publicUser(req.user) });
});

// Categories.
app.get("/api/categories", async (req, res) => {
  const r = await q("SELECT id, name FROM categories ORDER BY name");
  res.json(r.rows);
});

// Marketplace products. Out-of-stock listings remain visible.
app.get("/api/products", async (req, res) => {
  const search = clean(req.query.search, 80);

  const r = await q(`
    SELECT
      p.id, p.title, p.description, p.price, p.stock,
      p.image_url, p.status,
      c.name AS category,
      s.name AS shop,
      u.display_name AS seller
    FROM products p
    JOIN shops s ON s.id = p.shop_id
    JOIN users u ON u.id = s.owner_id
    LEFT JOIN categories c ON c.id = p.category_id
    WHERE p.status = 'active'
      AND u.status = 'active'
      AND (
        $1 = '' OR
        p.title ILIKE '%' || $1 || '%' OR
        p.description ILIKE '%' || $1 || '%'
      )
    ORDER BY p.created_at DESC
    LIMIT 100
  `, [search]);

  res.json(r.rows);
});

// Shops.
app.get("/api/shops", async (req, res) => {
  const r = await q(`
    SELECT
      s.id, s.name,
      u.display_name AS seller,
      COUNT(p.id)::int AS products
    FROM shops s
    JOIN users u ON u.id = s.owner_id
    LEFT JOIN products p
      ON p.shop_id = s.id AND p.status = 'active'
    WHERE u.status = 'active'
    GROUP BY s.id, u.display_name
    ORDER BY s.created_at DESC
    LIMIT 50
  `);

  res.json(r.rows);
});

app.post("/api/shops", auth, active, async (req, res) => {
  const name = clean(req.body.name, 60);

  if (!name) return fail(res, 400, "Enter a shop name.");

  const c = await q(
    "SELECT COUNT(*)::int AS n FROM shops WHERE owner_id = $1",
    [req.user.id]
  );

  if (c.rows[0].n >= 2) {
    return fail(res, 400, "Each student can have up to two shops.");
  }

  const r = await q(
    "INSERT INTO shops(owner_id, name) VALUES($1, $2) RETURNING *",
    [req.user.id, name]
  );

  res.status(201).json(r.rows[0]);
});

// Create product. Students cannot choose their own stock quantity.
// Staff stock allocation will be added in a later step.
app.post("/api/products", auth, active, async (req, res) => {
  const {
    shopId,
    title,
    description,
    categoryId,
    price,
    imageUrl
  } = req.body;

  const s = await q(
    "SELECT id FROM shops WHERE id = $1 AND owner_id = $2",
    [shopId, req.user.id]
  );

  if (!s.rows[0]) {
    return fail(res, 403, "That shop does not belong to you.");
  }

  if (
    !clean(title, 80) ||
    !Number.isInteger(Number(price)) ||
    Number(price) < 1 ||
    !/^https?:\/\//i.test(imageUrl || "")
  ) {
    return fail(res, 400, "Enter a title, valid credit price and one image URL.");
  }

  const r = await q(`
    INSERT INTO products
      (shop_id, title, description, category_id, price, stock, image_url)
    VALUES ($1, $2, $3, $4, $5, 0, $6)
    RETURNING *
  `, [
    shopId,
    clean(title, 80),
    clean(description, 500),
    categoryId || null,
    Number(price),
    imageUrl
  ]);

  res.status(201).json(r.rows[0]);
});

// Edit product.
app.patch("/api/products/:id", auth, active, async (req, res) => {
  const id = Number(req.params.id);
  const { price, status } = req.body;

  if (!Number.isInteger(id) || id < 1) {
    return fail(res, 400, "Invalid product.");
  }

  if (
    price !== undefined &&
    (!Number.isInteger(Number(price)) || Number(price) < 1)
  ) {
    return fail(res, 400, "Enter a valid price.");
  }

  if (
    status !== undefined &&
    !["active", "unavailable", "deleted"].includes(status)
  ) {
    return fail(res, 400, "Invalid product status.");
  }

  const r = await q(`
    UPDATE products p
    SET
      price = COALESCE($1, p.price),
      status = COALESCE($2, p.status),
      updated_at = NOW()
    FROM shops s
    WHERE p.shop_id = s.id
      AND s.owner_id = $3
      AND p.id = $4
    RETURNING p.*
  `, [
    price === undefined ? null : Number(price),
    status || null,
    req.user.id,
    id
  ]);

  if (!r.rows[0]) {
    return fail(res, 404, "Product not found or update not allowed.");
  }

  res.json(r.rows[0]);
});

// Checkout.
app.post("/api/checkout", auth, active, async (req, res) => {
  const items = Array.isArray(req.body.items) ? req.body.items : [];

  if (!items.length || items.length > 30) {
    return fail(res, 400, "Your cart is empty or too large.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const quantities = new Map();

    for (const item of items) {
      const id = Number(item.productId);
      const qty = Number(item.quantity);

      if (
        !Number.isInteger(id) || id < 1 ||
        !Number.isInteger(qty) || qty < 1
      ) {
        throw new Error("Invalid cart item.");
      }

      quantities.set(id, (quantities.get(id) || 0) + qty);
    }

    const ids = [...quantities.keys()];

    const pr = await client.query(`
      SELECT
        p.*,
        s.owner_id AS seller_id,
        u.status AS seller_status
      FROM products p
      JOIN shops s ON s.id = p.shop_id
      JOIN users u ON u.id = s.owner_id
      WHERE p.id = ANY($1::bigint[])
        AND p.status = 'active'
      FOR UPDATE OF p
    `, [ids]);

    const map = new Map(
      pr.rows.map(p => [String(p.id), p])
    );

    let total = 0;
    const lines = [];

    for (const [id, qty] of quantities) {
      const p = map.get(String(id));

      if (
        !p ||
        p.seller_status !== "active" ||
        String(p.seller_id) === String(req.user.id) ||
        qty > p.stock
      ) {
        throw new Error("A product is unavailable or has insufficient stock.");
      }

      const lineTotal = Number(p.price) * qty;

      if (!Number.isSafeInteger(lineTotal)) {
        throw new Error("Invalid product total.");
      }

      total += lineTotal;

      if (!Number.isSafeInteger(total)) {
        throw new Error("Order total is too large.");
      }

      lines.push({ p, qty });
    }

    const buyer = await client.query(
      "SELECT credits FROM users WHERE id = $1 FOR UPDATE",
      [req.user.id]
    );

    if (!buyer.rows[0] || buyer.rows[0].credits < total) {
      throw new Error("Not enough credits. Your order was not placed.");
    }

    await client.query(
      "UPDATE users SET credits = credits - $1 WHERE id = $2",
      [total, req.user.id]
    );

    const order = await client.query(
      "INSERT INTO orders(buyer_id, total) VALUES($1, $2) RETURNING id",
      [req.user.id, total]
    );

    for (const line of lines) {
      const { p, qty } = line;
      const earned = Number(p.price) * qty;

      await client.query(
        "UPDATE products SET stock = stock - $1 WHERE id = $2",
        [qty, p.id]
      );

      await client.query(
        "UPDATE users SET credits = credits + $1 WHERE id = $2",
        [earned, p.seller_id]
      );

      await client.query(`
        INSERT INTO order_items
          (order_id, product_id, seller_id, product_title, quantity, unit_price)
        VALUES ($1, $2, $3, $4, $5, $6)
      `, [
        order.rows[0].id,
        p.id,
        p.seller_id,
        p.title,
        qty,
        p.price
      ]);

      await client.query(`
        INSERT INTO credit_transactions
          (from_user_id, to_user_id, amount, reason)
        VALUES ($1, $2, $3, $4)
      `, [
        req.user.id,
        p.seller_id,
        earned,
        "Product sale"
      ]);

      await client.query(
        "INSERT INTO notifications(user_id, body) VALUES($1, $2)",
        [
          p.seller_id,
          `You sold ${qty} × ${p.title}. ${earned} credits earned.`
        ]
      );
    }

    await client.query(`
      INSERT INTO credit_transactions(from_user_id, to_user_id, amount, reason)
      VALUES($1, NULL, $2, $3)
    `, [req.user.id, total, "Marketplace purchase"]);

    await client.query(
      "INSERT INTO notifications(user_id, body) VALUES($1, $2)",
      [
        req.user.id,
        `Order #${order.rows[0].id} completed. ${total} credits spent.`
      ]
    );

    await client.query("COMMIT");

    res.status(201).json({
      orderId: order.rows[0].id,
      total
    });
  } catch (e) {
    await client.query("ROLLBACK");
    fail(res, 400, e.message || "Checkout failed.");
  } finally {
    client.release();
  }
});

// Orders.
app.get("/api/orders", auth, active, async (req, res) => {
  const r = await q(`
    SELECT
      o.id, o.total, o.created_at,
      oi.product_title, oi.quantity, oi.unit_price
    FROM orders o
    JOIN order_items oi ON oi.order_id = o.id
    WHERE o.buyer_id = $1
    ORDER BY o.created_at DESC
  `, [req.user.id]);

  res.json(r.rows);
});

// Credit history.
app.get("/api/transactions", auth, active, async (req, res) => {
  const r = await q(`
    SELECT
      t.amount, t.reason, t.created_at,
      fu.username AS sender,
      tu.username AS receiver
    FROM credit_transactions t
    LEFT JOIN users fu ON fu.id = t.from_user_id
    LEFT JOIN users tu ON tu.id = t.to_user_id
    WHERE t.from_user_id = $1 OR t.to_user_id = $1
    ORDER BY t.created_at DESC
    LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
});

// Transfer credits.
app.post("/api/transfer", auth, active, async (req, res) => {
  const to = clean(req.body.username, 30);
  const amount = Number(req.body.amount);

  if (!Number.isInteger(amount) || amount < 1 || amount > 10000) {
    return fail(res, 400, "Enter a valid credit amount.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const a = await client.query(
      "SELECT id, credits FROM users WHERE id = $1 FOR UPDATE",
      [req.user.id]
    );

    const b = await client.query(
      "SELECT id FROM users WHERE username = $1 AND status = 'active' FOR UPDATE",
      [to]
    );

    if (
      !b.rows[0] ||
      String(b.rows[0].id) === String(req.user.id)
    ) {
      throw new Error("Recipient not found.");
    }

    if (a.rows[0].credits < amount) {
      throw new Error("Insufficient credits.");
    }

    await client.query(
      "UPDATE users SET credits = credits - $1 WHERE id = $2",
      [amount, req.user.id]
    );

    await client.query(
      "UPDATE users SET credits = credits + $1 WHERE id = $2",
      [amount, b.rows[0].id]
    );

    await client.query(`
      INSERT INTO credit_transactions
        (from_user_id, to_user_id, amount, reason)
      VALUES ($1, $2, $3, 'Student credit gift')
    `, [req.user.id, b.rows[0].id, amount]);

    await client.query(
      "INSERT INTO notifications(user_id, body) VALUES($1, $2)",
      [b.rows[0].id, `You received ${amount} credits.`]
    );

    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (e) {
    await client.query("ROLLBACK");
    fail(res, 400, e.message);
  } finally {
    client.release();
  }
});

// Staff: list users.
app.get(
  "/api/staff/users",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    const r = await q(`
      SELECT id, username, display_name, role, status,
             credits, created_at
      FROM users
      ORDER BY created_at DESC
      LIMIT 300
    `);

    res.json(r.rows);
  }
);

// Staff: approve students.
app.post(
  "/api/staff/users/:id/approve",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    const r = await q(`
      UPDATE users
      SET status = 'active', token_version = token_version + 1
      WHERE id = $1
        AND role = 'student'
        AND status = 'pending'
      RETURNING id
    `, [req.params.id]);

    if (!r.rows[0]) {
      return fail(res, 404, "Pending student not found.");
    }

    await q(
      "INSERT INTO notifications(user_id, body) VALUES($1, $2)",
      [req.params.id, "Your StudentMS account has been approved."]
    );

    await q(`
      INSERT INTO activity_log(actor_id, action, target_id, reason)
      VALUES($1, 'approve_student', $2, $3)
    `, [
      req.user.id,
      req.params.id,
      clean(req.body.reason, 500)
    ]);

    res.json({ ok: true });
  }
);

// Staff: suspend students.
app.post(
  "/api/staff/users/:id/suspend",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    const reason = clean(req.body.reason, 500);

    if (!reason) return fail(res, 400, "A reason is required.");

    const r = await q(`
      UPDATE users
      SET status = 'suspended', token_version = token_version + 1
      WHERE id = $1 AND role = 'student'
      RETURNING id
    `, [req.params.id]);

    if (!r.rows[0]) {
      return fail(res, 404, "Student not found.");
    }

    await q(
      "INSERT INTO notifications(user_id, body) VALUES($1, $2)",
      [req.params.id, "Your account was suspended. Reason: " + reason]
    );

    await q(`
      INSERT INTO activity_log(actor_id, action, target_id, reason)
      VALUES($1, 'suspend_student', $2, $3)
    `, [req.user.id, req.params.id, reason]);

    res.json({ ok: true });
  }
);

// Staff: award credits.
app.post(
  "/api/staff/credits",
  auth, active, staff, permission("manage_credits"),
  async (req, res) => {
    const id = Number(req.body.userId);
    const amount = Number(req.body.amount);
    const reason = clean(req.body.reason, 500);

    if (
      !Number.isInteger(id) || id < 1 ||
      !Number.isInteger(amount) || amount < 1 ||
      amount > 10000 || !reason
    ) {
      return fail(res, 400, "Enter a valid amount and reason.");
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const u = await client.query(`
        UPDATE users
        SET credits = credits + $1
        WHERE id = $2 AND status = 'active'
          AND role = 'student'
        RETURNING id
      `, [amount, id]);

      if (!u.rows[0]) {
        throw new Error("Student not found.");
      }

      await client.query(`
        INSERT INTO credit_transactions
          (from_user_id, to_user_id, amount, reason)
        VALUES (NULL, $1, $2, $3)
      `, [id, amount, reason]);

      await client.query(
        "INSERT INTO notifications(user_id, body) VALUES($1, $2)",
        [id, `${amount} credits awarded. Reason: ${reason}`]
      );

      await client.query(`
        INSERT INTO activity_log(actor_id, action, target_id, reason)
        VALUES($1, 'award_credits', $2, $3)
      `, [req.user.id, id, reason]);

      await client.query("COMMIT");
      res.json({ ok: true });
    } catch (e) {
      await client.query("ROLLBACK");
      fail(res, 400, e.message);
    } finally {
      client.release();
    }
  }
);

// Staff: activity log.
app.get(
  "/api/staff/activity",
  auth, active, staff, permission("view_logs"),
  async (req, res) => {
    const r = await q(`
      SELECT a.*, u.username AS actor
      FROM activity_log a
      LEFT JOIN users u ON u.id = a.actor_id
      ORDER BY a.created_at DESC
      LIMIT 200
    `);

    res.json(r.rows);
  }
);

// Staff: announcements.
app.post(
  "/api/staff/announcements",
  auth, active, staff, permission("manage_announcements"),
  async (req, res) => {
    const title = clean(req.body.title, 100);
    const body = clean(req.body.body, 2000);

    if (!title || !body) {
      return fail(res, 400, "Enter a title and announcement.");
    }

    const r = await q(`
      INSERT INTO announcements(author_id, title, body)
      VALUES($1, $2, $3)
      RETURNING *
    `, [req.user.id, title, body]);

    res.status(201).json(r.rows[0]);
  }
);

// Public announcements.
app.get("/api/announcements", async (req, res) => {
  const r = await q(`
    SELECT
      a.id, a.title, a.body, a.created_at,
      u.display_name AS author
    FROM announcements a
    JOIN users u ON u.id = a.author_id
    ORDER BY a.created_at DESC
    LIMIT 30
  `);

  res.json(r.rows);
});

// Leaderboards.
app.get("/api/leaderboards", async (req, res) => {
  const [rich, sales, collections, popular] = await Promise.all([
    q(`
      SELECT display_name, credits AS score
      FROM users
      WHERE status = 'active' AND role = 'student'
      ORDER BY credits DESC
      LIMIT 10
    `),

    q(`
      SELECT
        u.display_name,
        COALESCE(SUM(oi.unit_price * oi.quantity), 0)::int AS score
      FROM users u
      LEFT JOIN order_items oi ON oi.seller_id = u.id
      WHERE u.role = 'student'
      GROUP BY u.id
      ORDER BY score DESC
      LIMIT 10
    `),

    q(`
      SELECT
        u.display_name,
        COALESCE(SUM(oi.unit_price * oi.quantity), 0)::int AS score
      FROM users u
      LEFT JOIN orders o ON o.buyer_id = u.id
      LEFT JOIN order_items oi ON oi.order_id = o.id
      WHERE u.role = 'student'
      GROUP BY u.id
      ORDER BY score DESC
      LIMIT 10
    `),

    q(`
      SELECT product_title AS name, COUNT(*)::int AS score
      FROM order_items
      GROUP BY product_title
      ORDER BY score DESC
      LIMIT 10
    `)
  ]);

  res.json({
    richest: rich.rows,
    topSellers: sales.rows,
    collections: collections.rows,
    popular: popular.rows
  });
});

// Notifications.
app.get("/api/notifications", auth, active, async (req, res) => {
  const r = await q(`
    SELECT id, body, read_at, created_at
    FROM notifications
    WHERE user_id = $1
    ORDER BY created_at DESC
    LIMIT 100
  `, [req.user.id]);

  res.json(r.rows);
});

app.post(
  "/api/notifications/:id/read",
  auth, active,
  async (req, res) => {
    await q(`
      UPDATE notifications
      SET read_at = NOW()
      WHERE id = $1 AND user_id = $2
    `, [req.params.id, req.user.id]);

    res.json({ ok: true });
  }
);

// Frontend.
app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

init()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`StudentMS listening on port ${PORT}`);
    });
  })
  .catch(e => {
    console.error("Database setup failed:", e);
    process.exit(1);
  });
