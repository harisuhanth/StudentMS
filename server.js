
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
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

if (!process.env.DATABASE_URL || !JWT_SECRET) {
  console.error("DATABASE_URL or JWT_SECRET is missing.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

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

const clean = (value, max = 100) =>
  String(value ?? "").trim().slice(0, max);

const fail = (res, status, message) =>
  res.status(status).json({ error: message });

function publicUser(row) {
  if (!row) return null;

  return {
    id: row.id,
    username: row.username,
    display_name: row.display_name,
    role: row.role,
    status: row.status,
    credits: row.credits,
    permissions: row.permissions || {}
  };
}

async function refreshUser(id) {
  const result = await q(
    `SELECT id, username, display_name, role, status,
            credits, permissions, token_version
       FROM users
      WHERE id = $1`,
    [id]
  );

  return result.rows[0] || null;
}

function setSession(res, user) {
  const token = jwt.sign(
    {
      id: user.id,
      token_version: user.token_version || 0
    },
    JWT_SECRET,
    { expiresIn: "7d" }
  );

  res.cookie("studentms", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}

async function auth(req, res, next) {
  try {
    const token = req.cookies.studentms;

    if (!token) {
      return fail(res, 401, "Please sign in.");
    }

    const claims = jwt.verify(token, JWT_SECRET);
    const user = await refreshUser(claims.id);

    if (!user) {
      return fail(res, 401, "Account not found.");
    }

    if (
      Number(user.token_version || 0) !==
      Number(claims.token_version || 0)
    ) {
      res.clearCookie("studentms");
      return fail(res, 401, "Your session has expired. Please sign in again.");
    }

    req.user = publicUser(user);
    req.user.token_version = user.token_version || 0;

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

async function logAction(actorId, action, targetId, reason = "") {
  await q(
    `INSERT INTO activity_log(actor_id, action, target_id, reason)
     VALUES($1, $2, $3, $4)`,
    [actorId, action, targetId || null, clean(reason, 500)]
  );
}

async function init() {
  const schemaPath = path.join(
    __dirname,
    "database",
    "schema.sql"
  );

  const schema = fs.readFileSync(schemaPath, "utf8");
  await q(schema);

  await q(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version
    INTEGER NOT NULL DEFAULT 0;

    ALTER TABLE stock_requests
    ADD COLUMN IF NOT EXISTS product_id BIGINT
    REFERENCES products(id) ON DELETE SET NULL;

    ALTER TABLE stock_requests
    ADD COLUMN IF NOT EXISTS request_type
    VARCHAR(10) NOT NULL DEFAULT 'paid';
  `);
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

// ==========================================
// ACCOUNTS
// ==========================================

app.post(
  "/api/setup-owner",
  rateLimit({ windowMs: 3600000, limit: 5 }),
  async (req, res) => {
    try {
      if (!process.env.OWNER_SETUP_SECRET) {
        return fail(res, 503, "Owner setup is not configured.");
      }

      const count = await q(
        "SELECT COUNT(*)::int AS n FROM users WHERE role='owner'"
      );

      if (count.rows[0].n > 0) {
        return fail(res, 409, "Owner setup has already been completed.");
      }

      const {
        setupSecret,
        username,
        displayName,
        password,
        recoveryKey
      } = req.body || {};

      if (setupSecret !== process.env.OWNER_SETUP_SECRET) {
        return fail(res, 403, "Invalid setup secret.");
      }

      if (!/^[a-zA-Z0-9_]{3,30}$/.test(username || "")) {
        return fail(res, 400, "Invalid username.");
      }

      if (
        typeof password !== "string" || password.length < 12 ||
        typeof recoveryKey !== "string" || recoveryKey.length < 12
      ) {
        return fail(res, 400, "Password and recovery key need at least 12 characters.");
      }

      const passwordHash = await bcrypt.hash(password, 12);
      const recoveryHash = await bcrypt.hash(recoveryKey, 12);

      const result = await q(
        `INSERT INTO users
          (username, display_name, password_hash, recovery_hash,
           role, status, credits)
         VALUES($1,$2,$3,$4,'owner','active',121)
         RETURNING id,username,display_name,role,status,
                   credits,permissions,token_version`,
        [
          username,
          clean(displayName, 50) || username,
          passwordHash,
          recoveryHash
        ]
      );

      setSession(res, result.rows[0]);

      res.status(201).json({
        user: publicUser(result.rows[0])
      });
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not create Owner account.");
    }
  }
);

app.post("/api/register", async (req, res) => {
  try {
    const username = clean(req.body?.username, 30);
    const displayName = clean(req.body?.displayName, 50);
    const password = req.body?.password;
    const recoveryKey = req.body?.recoveryKey;

    if (!/^[a-zA-Z0-9_]{3,30}$/.test(username)) {
      return fail(res, 400, "Invalid username.");
    }

    if (
      !displayName ||
      typeof password !== "string" || password.length < 12 ||
      typeof recoveryKey !== "string" || recoveryKey.length < 12
    ) {
      return fail(res, 400, "Enter valid registration details.");
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const recoveryHash = await bcrypt.hash(recoveryKey, 12);

    const result = await q(
      `INSERT INTO users
        (username,display_name,password_hash,recovery_hash)
       VALUES($1,$2,$3,$4)
       RETURNING id,username,display_name,status`,
      [username, displayName, passwordHash, recoveryHash]
    );

    res.status(201).json({
      message: "Registration submitted. Awaiting approval.",
      user: result.rows[0]
    });
  } catch (error) {
    if (error.code === "23505") {
      return fail(res, 409, "That username is already taken.");
    }

    console.error(error);
    fail(res, 500, "Registration failed.");
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const username = clean(req.body?.username, 30);
    const password = String(req.body?.password || "");

    const result = await q(
      "SELECT * FROM users WHERE username=$1",
      [username]
    );

    const row = result.rows[0];

    if (!row || !(await bcrypt.compare(password, row.password_hash))) {
      return fail(res, 401, "Incorrect username or password.");
    }

    if (row.status === "suspended") {
      return fail(res, 403, "This account is suspended.");
    }

    if (row.status === "pending") {
      return fail(res, 403, "Your account is waiting for approval.");
    }

    const user = await refreshUser(row.id);
    setSession(res, user);

    res.json({ user: publicUser(user) });
  } catch (error) {
    console.error(error);
    fail(res, 500, "Login failed.");
  }
});

app.post("/api/logout", (req, res) => {
  res.clearCookie("studentms");
  res.json({ ok: true });
});

app.get("/api/me", auth, async (req, res) => {
  const user = await refreshUser(req.user.id);

  if (!user) {
    return fail(res, 401, "Account not found.");
  }

  res.json({ user: publicUser(user) });
});

 // ==========================================
 // CATEGORIES AND MARKETPLACE
 // ==========================================

app.get("/api/categories", async (req, res) => {
  try {
    const result = await q(
      "SELECT id,name FROM categories ORDER BY name"
    );
    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load categories.");
  }
});

app.get("/api/products", async (req, res) => {
  try {
    const search = clean(req.query.search, 80);

    const result = await q(
      `SELECT p.id,p.title,p.description,p.price,p.stock,
              p.image_url,p.status,c.name AS category,
              s.name AS shop,u.display_name AS seller,
              u.status AS seller_status
         FROM products p
         JOIN shops s ON s.id=p.shop_id
         JOIN users u ON u.id=s.owner_id
         LEFT JOIN categories c ON c.id=p.category_id
        WHERE p.status IN ('active','unavailable')
          AND ($1='' OR p.title ILIKE '%'||$1||'%'
               OR p.description ILIKE '%'||$1||'%')
        ORDER BY p.created_at DESC
        LIMIT 100`,
      [search]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load products.");
  }
});

app.get("/api/shops", async (req, res) => {
  try {
    const result = await q(
      `SELECT s.id,s.name,u.display_name AS seller,
              COUNT(p.id)::int AS products
         FROM shops s
         JOIN users u ON u.id=s.owner_id
         LEFT JOIN products p
           ON p.shop_id=s.id AND p.status='active'
        WHERE u.status='active'
        GROUP BY s.id,u.display_name
        ORDER BY s.created_at DESC
        LIMIT 50`
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load shops.");
  }
});

app.get("/api/my/shops", auth, active, async (req, res) => {
  try {
    const result = await q(
      `SELECT s.id,s.name,s.owner_id,
              COALESCE(
                json_agg(
                  json_build_object(
                    'id',p.id,
                    'title',p.title,
                    'description',p.description,
                    'price',p.price,
                    'stock',p.stock,
                    'image_url',p.image_url,
                    'status',p.status
                  )
                ) FILTER (WHERE p.id IS NOT NULL),
                '[]'::json
              ) AS products
         FROM shops s
         LEFT JOIN products p
           ON p.shop_id=s.id AND p.status<>'deleted'
        WHERE s.owner_id=$1
        GROUP BY s.id
        ORDER BY s.created_at DESC`,
      [req.user.id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load your shops.");
  }
});

app.post("/api/shops", auth, active, async (req, res) => {
  try {
    const name = clean(req.body?.name, 60);

    if (!name) {
      return fail(res, 400, "Enter a shop name.");
    }

    const count = await q(
      "SELECT COUNT(*)::int AS n FROM shops WHERE owner_id=$1",
      [req.user.id]
    );

    if (count.rows[0].n >= 2) {
      return fail(res, 400, "Each student can have up to two shops.");
    }

    const result = await q(
      "INSERT INTO shops(owner_id,name) VALUES($1,$2) RETURNING *",
      [req.user.id, name]
    );

    res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not create shop.");
  }
});


// ==========================================
// PRODUCT CREATION AND EDITING
// ==========================================

app.post("/api/products", auth, active, async (req, res) => {
  try {
    const {
      shopId,
      title,
      description,
      categoryId,
      price,
      imageUrl
    } = req.body || {};

    const shop = await q(
      "SELECT id FROM shops WHERE id=$1 AND owner_id=$2",
      [shopId, req.user.id]
    );

    if (!shop.rows[0]) {
      return fail(res, 403, "That shop does not belong to you.");
    }

    const numericPrice = Number(price);

    if (
      !clean(title, 80) ||
      !Number.isSafeInteger(numericPrice) ||
      numericPrice < 1 ||
      typeof imageUrl !== "string" ||
      !/^https?:\/\//i.test(imageUrl)
    ) {
      return fail(res, 400, "Enter a valid title, price and image URL.");
    }

    const result = await q(
      `INSERT INTO products
        (shop_id,title,description,category_id,price,stock,image_url)
       VALUES($1,$2,$3,$4,$5,0,$6)
       RETURNING *`,
      [
        shopId,
        clean(title, 80),
        clean(description, 500),
        categoryId || null,
        numericPrice,
        imageUrl
      ]
    );

    res.status(201).json(result.rows[0]);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not create product.");
  }
});

app.patch("/api/products/:id", auth, active, async (req, res) => {
  try {
    const id = Number(req.params.id);
    const price = req.body?.price;
    const status = req.body?.status;

    if (!Number.isSafeInteger(id) || id < 1) {
      return fail(res, 400, "Invalid product.");
    }

    if (
      status !== undefined &&
      !["active", "unavailable", "deleted"].includes(status)
    ) {
      return fail(res, 400, "Invalid product status.");
    }

    if (
      price !== undefined &&
      (!Number.isSafeInteger(Number(price)) || Number(price) < 1)
    ) {
      return fail(res, 400, "Invalid price.");
    }

    const result = await q(
      `UPDATE products p
          SET price=COALESCE($1,p.price),
              status=COALESCE($2,p.status),
              updated_at=NOW()
         FROM shops s
        WHERE p.shop_id=s.id
          AND s.owner_id=$3
          AND p.id=$4
       RETURNING p.*`,
      [
        price === undefined ? null : Number(price),
        status ?? null,
        req.user.id,
        id
      ]
    );

    if (!result.rows[0]) {
      return fail(res, 404, "Product not found or update not allowed.");
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not update product.");
  }
});


// ==========================================
// STOCK REQUESTS
// ==========================================

// Student: view their own requests
app.get("/api/my/stock-requests", auth, active, async (req, res) => {
  try {
    const result = await q(
      `SELECT sr.*,p.title AS product_title
         FROM stock_requests sr
         LEFT JOIN products p ON p.id=sr.product_id
        WHERE sr.user_id=$1
        ORDER BY sr.created_at DESC`,
      [req.user.id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load stock requests.");
  }
});

// Student: request free or paid stock
app.post("/api/stock-requests", auth, active, async (req, res) => {
  const productId = Number(req.body?.productId);
  const quantity = Number(req.body?.quantity);
  const type = req.body?.type;

  if (
    !Number.isSafeInteger(productId) || productId < 1 ||
    !Number.isSafeInteger(quantity) || quantity < 1 ||
    quantity > 1000 ||
    !["free", "paid"].includes(type)
  ) {
    return fail(res, 400, "Enter a valid product, quantity and request type.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const product = await client.query(
      `SELECT p.id,p.title,s.owner_id
         FROM products p
         JOIN shops s ON s.id=p.shop_id
        WHERE p.id=$1
        FOR UPDATE OF p`,
      [productId]
    );

    if (
      !product.rows[0] ||
      String(product.rows[0].owner_id) !== String(req.user.id)
    ) {
      throw new Error("Product not found or not owned by you.");
    }

    if (type === "free") {
      const used = await client.query(
        `SELECT COALESCE(SUM(quantity),0)::int AS total
           FROM stock_requests
          WHERE product_id=$1
            AND user_id=$2
            AND request_type='free'
            AND status IN ('pending','approved')`,
        [productId, req.user.id]
      );

      const remaining = Math.max(0, 15 - used.rows[0].total);

      if (quantity > remaining) {
        throw new Error(
          `Only ${remaining} free units remain for this product. Request paid stock instead.`
        );
      }
    }

    const result = await client.query(
      `INSERT INTO stock_requests
        (user_id,product_id,quantity,cost,status,request_type,reason)
       VALUES($1,$2,$3,0,'pending',$4,'')
       RETURNING *`,
      [req.user.id, productId, quantity, type]
    );

    await client.query("COMMIT");

    res.status(201).json({
      message: "Stock request submitted for approval.",
      request: result.rows[0]
    });
  } catch (error) {
    await client.query("ROLLBACK");
    fail(res, 400, error.message);
  } finally {
    client.release();
  }
});

// Staff: view pending requests
app.get(
  "/api/staff/stock-requests",
  auth, active, staff, permission("manage_stock"),
  async (req, res) => {
    try {
      const result = await q(
        `SELECT sr.*,p.title AS product_title,
                u.username,u.display_name
           FROM stock_requests sr
           JOIN products p ON p.id=sr.product_id
           JOIN users u ON u.id=sr.user_id
          WHERE sr.status='pending'
          ORDER BY sr.created_at ASC`
      );

      res.json(result.rows);
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not load stock requests.");
    }
  }
);

// Staff: approve a request
app.post(
  "/api/staff/stock-requests/:id/approve",
  auth, active, staff, permission("manage_stock"),
  async (req, res) => {
    const id = Number(req.params.id);
    const cost = Number(req.body?.cost);

    if (
      !Number.isSafeInteger(id) || id < 1 ||
      !Number.isSafeInteger(cost) || cost < 0 ||
      cost > 1000000
    ) {
      return fail(res, 400, "Enter a valid request ID and cost.");
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const request = await client.query(
        `SELECT sr.*,p.id AS product_id
           FROM stock_requests sr
           JOIN products p ON p.id=sr.product_id
          WHERE sr.id=$1
          FOR UPDATE OF sr,p`,
        [id]
      );

      const r = request.rows[0];

      if (!r || r.status !== "pending") {
        throw new Error("Pending stock request not found.");
      }

      if (r.request_type === "free" && cost !== 0) {
        throw new Error("Free requests must have zero cost.");
      }

      if (r.request_type === "paid" && cost < 1) {
        throw new Error("Paid requests must have a cost greater than zero.");
      }

      if (cost > 0) {
        const charged = await client.query(
          `UPDATE users
              SET credits=credits-$1
            WHERE id=$2
              AND status='active'
              AND credits >= $1
            RETURNING id`,
          [cost, r.user_id]
        );

        if (!charged.rows[0]) {
          throw new Error("Student is inactive or does not have enough credits.");
        }

        await client.query(
          `INSERT INTO credit_transactions
            (from_user_id,to_user_id,amount,reason)
           VALUES($1,NULL,$2,$3)`,
          [r.user_id, cost, `Stock request #${id}`]
        );
      }

      await client.query(
        `UPDATE products
            SET stock=stock+$1,updated_at=NOW()
          WHERE id=$2`,
        [r.quantity, r.product_id]
      );

      await client.query(
        `UPDATE stock_requests
            SET status='approved',cost=$1
          WHERE id=$2`,
        [cost, id]
      );

      await client.query(
        `INSERT INTO notifications(user_id,body)
         VALUES($1,$2)`,
        [
          r.user_id,
          `Your stock request #${id} was approved. ${r.quantity} units added. Cost: ${cost} credits.`
        ]
      );

      await client.query(
        `INSERT INTO activity_log(actor_id,action,target_id,reason)
         VALUES($1,'approve_stock_request',$2,$3)`,
        [
          req.user.id,
          id,
          `Approved ${r.quantity} units for ${cost} credits.`
        ]
      );

      await client.query("COMMIT");
      res.json({ ok: true, message: "Stock request approved." });
    } catch (error) {
      await client.query("ROLLBACK");
      fail(res, 400, error.message);
    } finally {
      client.release();
    }
  }
);

// Staff: reject a request
app.post(
  "/api/staff/stock-requests/:id/reject",
  auth, active, staff, permission("manage_stock"),
  async (req, res) => {
    const id = Number(req.params.id);
    const reason = clean(req.body?.reason, 500);

    if (!Number.isSafeInteger(id) || id < 1 || !reason) {
      return fail(res, 400, "Enter a valid request ID and reason.");
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `UPDATE stock_requests
            SET status='rejected',reason=$1
          WHERE id=$2 AND status='pending'
          RETURNING user_id`,
        [reason, id]
      );

      if (!result.rows[0]) {
        throw new Error("Pending stock request not found.");
      }

      await client.query(
        `INSERT INTO notifications(user_id,body)
         VALUES($1,$2)`,
        [
          result.rows[0].user_id,
          `Your stock request #${id} was rejected. Reason: ${reason}`
        ]
      );

      await client.query(
        `INSERT INTO activity_log(actor_id,action,target_id,reason)
         VALUES($1,'reject_stock_request',$2,$3)`,
        [req.user.id, id, reason]
      );

      await client.query("COMMIT");
      res.json({ ok: true, message: "Stock request rejected." });
    } catch (error) {
      await client.query("ROLLBACK");
      fail(res, 400, error.message);
    } finally {
      client.release();
    }
  }
);

 // ==========================================
 // CHECKOUT
 // ==========================================

app.post("/api/checkout", auth, active, async (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items : [];

  if (!items.length || items.length > 30) {
    return fail(res, 400, "Your cart is empty or too large.");
  }

  const quantities = new Map();

  for (const item of items) {
    const id = Number(item.productId);
    const quantity = Number(item.quantity);

    if (
      !Number.isSafeInteger(id) || id < 1 ||
      !Number.isSafeInteger(quantity) || quantity < 1
    ) {
      return fail(res, 400, "Invalid cart item.");
    }

    quantities.set(id, (quantities.get(id) || 0) + quantity);
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const ids = [...quantities.keys()];

    const products = await client.query(
      `SELECT p.*,s.owner_id AS seller_id,
              u.status AS seller_status
         FROM products p
         JOIN shops s ON s.id=p.shop_id
         JOIN users u ON u.id=s.owner_id
        WHERE p.id=ANY($1::bigint[])
        FOR UPDATE OF p`,
      [ids]
    );

    const byId = new Map(
      products.rows.map(p => [Number(p.id), p])
    );

    let total = 0;
    const lines = [];

    for (const [id, quantity] of quantities) {
      const p = byId.get(id);

      if (
        !p ||
        p.status !== "active" ||
        p.seller_status !== "active" ||
        Number(p.stock) < quantity
      ) {
        throw new Error("A product is unavailable or has insufficient stock.");
      }

      if (String(p.seller_id) === String(req.user.id)) {
        throw new Error("You cannot purchase your own product.");
      }

      const lineTotal = Number(p.price) * quantity;
      total += lineTotal;

      if (!Number.isSafeInteger(lineTotal) ||
          !Number.isSafeInteger(total)) {
        throw new Error("Order total is too large.");
      }

      lines.push({ product: p, quantity, lineTotal });
    }

    const buyer = await client.query(
      "SELECT credits,status FROM users WHERE id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (!buyer.rows[0] || buyer.rows[0].status !== "active") {
      throw new Error("Your account is not active.");
    }

    if (Number(buyer.rows[0].credits) < total) {
      throw new Error("Not enough credits.");
    }

    await client.query(
      "UPDATE users SET credits=credits-$1 WHERE id=$2",
      [total, req.user.id]
    );

    const order = await client.query(
      "INSERT INTO orders(buyer_id,total) VALUES($1,$2) RETURNING id",
      [req.user.id, total]
    );

    for (const line of lines) {
      const p = line.product;

      await client.query(
        "UPDATE products SET stock=stock-$1 WHERE id=$2",
        [line.quantity, p.id]
      );

      await client.query(
        "UPDATE users SET credits=credits+$1 WHERE id=$2",
        [line.lineTotal, p.seller_id]
      );

      await client.query(
        `INSERT INTO order_items
          (order_id,product_id,seller_id,product_title,quantity,unit_price)
         VALUES($1,$2,$3,$4,$5,$6)`,
        [
          order.rows[0].id,
          p.id,
          p.seller_id,
          p.title,
          line.quantity,
          p.price
        ]
      );

      await client.query(
        `INSERT INTO credit_transactions
          (from_user_id,to_user_id,amount,reason)
         VALUES($1,$2,$3,'Product sale')`,
        [req.user.id, p.seller_id, line.lineTotal]
      );

      await client.query(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [
          p.seller_id,
          `You sold ${line.quantity} × ${p.title}. ${line.lineTotal} credits earned.`
        ]
      );
    }

    await client.query(
      `INSERT INTO credit_transactions
        (from_user_id,to_user_id,amount,reason)
       VALUES($1,NULL,$2,'Marketplace purchase')`,
      [req.user.id, total]
    );

    await client.query(
      "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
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
  } catch (error) {
    await client.query("ROLLBACK");
    fail(res, 400, error.message || "Checkout failed.");
  } finally {
    client.release();
  }
});


// ==========================================
// ORDERS AND CREDIT HISTORY
// ==========================================

app.get("/api/orders", auth, active, async (req, res) => {
  try {
    const result = await q(
      `SELECT o.id,o.total,o.created_at,
              oi.product_title,oi.quantity,oi.unit_price
         FROM orders o
         JOIN order_items oi ON oi.order_id=o.id
        WHERE o.buyer_id=$1
        ORDER BY o.created_at DESC`,
      [req.user.id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load orders.");
  }
});

app.get("/api/transactions", auth, active, async (req, res) => {
  try {
    const result = await q(
      `SELECT t.amount,t.reason,t.created_at,
              fu.username AS sender,
              tu.username AS receiver
         FROM credit_transactions t
         LEFT JOIN users fu ON fu.id=t.from_user_id
         LEFT JOIN users tu ON tu.id=t.to_user_id
        WHERE t.from_user_id=$1 OR t.to_user_id=$1
        ORDER BY t.created_at DESC
        LIMIT 100`,
      [req.user.id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load transactions.");
  }
});


// ==========================================
// STUDENT CREDIT TRANSFERS
// ==========================================

app.post("/api/transfer", auth, active, async (req, res) => {
  const username = clean(req.body?.username, 30);
  const amount = Number(req.body?.amount);

  if (
    !Number.isSafeInteger(amount) ||
    amount < 1 ||
    amount > 10000
  ) {
    return fail(res, 400, "Enter a valid credit amount.");
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const sender = await client.query(
      "SELECT id,credits FROM users WHERE id=$1 FOR UPDATE",
      [req.user.id]
    );

    const recipient = await client.query(
      "SELECT id FROM users WHERE username=$1 AND status='active' FOR UPDATE",
      [username]
    );

    if (
      !recipient.rows[0] ||
      String(recipient.rows[0].id) === String(req.user.id)
    ) {
      throw new Error("Recipient not found.");
    }

    if (Number(sender.rows[0].credits) < amount) {
      throw new Error("Insufficient credits.");
    }

    await client.query(
      "UPDATE users SET credits=credits-$1 WHERE id=$2",
      [amount, req.user.id]
    );

    await client.query(
      "UPDATE users SET credits=credits+$1 WHERE id=$2",
      [amount, recipient.rows[0].id]
    );

    await client.query(
      `INSERT INTO credit_transactions
        (from_user_id,to_user_id,amount,reason)
       VALUES($1,$2,$3,'Student credit gift')`,
      [req.user.id, recipient.rows[0].id, amount]
    );

    await client.query(
      "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
      [recipient.rows[0].id, `You received ${amount} credits.`]
    );

    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (error) {
    await client.query("ROLLBACK");
    fail(res, 400, error.message);
  } finally {
    client.release();
  }
});


// ==========================================
// STAFF: VIEW STUDENTS
// ==========================================

app.get(
  "/api/staff/users",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    try {
      const result = await q(
        `SELECT id,username,display_name,role,status,
                credits,created_at
           FROM users
          ORDER BY created_at DESC
          LIMIT 300`
      );

      res.json(result.rows);
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not load students.");
    }
  }
);


// ==========================================
// STAFF: APPROVE STUDENTS
// ==========================================

app.post(
  "/api/staff/users/:id/approve",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    try {
      const id = Number(req.params.id);

      const result = await q(
        `UPDATE users
            SET status='active'
          WHERE id=$1 AND role='student' AND status='pending'
          RETURNING id`,
        [id]
      );

      if (!result.rows[0]) {
        return fail(res, 404, "Pending student not found.");
      }

      await q(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [id, "Your StudentMS account has been approved."]
      );

      await logAction(req.user.id, "approve_student", id);
      res.json({ ok: true });
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not approve student.");
    }
  }
);


// ==========================================
// STAFF: SUSPEND STUDENTS
// ==========================================

app.post(
  "/api/staff/users/:id/suspend",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    try {
      const id = Number(req.params.id);
      const reason = clean(req.body?.reason, 500);

      if (!reason) {
        return fail(res, 400, "A reason is required.");
      }

      const result = await q(
        `UPDATE users
            SET status='suspended',
                token_version=token_version+1
          WHERE id=$1 AND role='student'
          RETURNING id`,
        [id]
      );

      if (!result.rows[0]) {
        return fail(res, 404, "Student not found.");
      }

      await q(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [id, `Your account was suspended. Reason: ${reason}`]
      );

      await logAction(req.user.id, "suspend_student", id, reason);
      res.json({ ok: true });
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not suspend student.");
    }
  }
);


// ==========================================
// STAFF: REACTIVATE STUDENTS
// ==========================================

app.post(
  "/api/staff/users/:id/reactivate",
  auth, active, staff, permission("manage_users"),
  async (req, res) => {
    try {
      const id = Number(req.params.id);

      const result = await q(
        `UPDATE users
            SET status='active',
                token_version=token_version+1
          WHERE id=$1 AND role='student' AND status='suspended'
          RETURNING id`,
        [id]
      );

      if (!result.rows[0]) {
        return fail(res, 404, "Suspended student not found.");
      }

      await q(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [id, "Your StudentMS account has been reactivated."]
      );

      await logAction(
        req.user.id,
        "reactivate_student",
        id,
        req.body?.reason
      );

      res.json({ ok: true });
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not reactivate student.");
    }
  }
);


// ==========================================
// STAFF: AWARD CREDITS
// ==========================================

app.post(
  "/api/staff/credits",
  auth, active, staff, permission("manage_credits"),
  async (req, res) => {
    const id = Number(req.body?.userId);
    const amount = Number(req.body?.amount);
    const reason = clean(req.body?.reason, 500);

    if (
      !Number.isSafeInteger(id) || id < 1 ||
      !Number.isSafeInteger(amount) ||
      amount < 1 || amount > 10000 ||
      !reason
    ) {
      return fail(res, 400, "Enter a valid student, amount and reason.");
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      const result = await client.query(
        `UPDATE users
            SET credits=credits+$1
          WHERE id=$2 AND role='student' AND status='active'
          RETURNING id`,
        [amount, id]
      );

      if (!result.rows[0]) {
        throw new Error("Active student not found.");
      }

      await client.query(
        `INSERT INTO credit_transactions
          (from_user_id,to_user_id,amount,reason)
         VALUES(NULL,$1,$2,$3)`,
        [id, amount, reason]
      );

      await client.query(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [id, `${amount} credits awarded. Reason: ${reason}`]
      );

      await client.query(
        `INSERT INTO activity_log(actor_id,action,target_id,reason)
         VALUES($1,'award_credits',$2,$3)`,
        [req.user.id, id, reason]
      );

      await client.query("COMMIT");
      res.json({ ok: true });
    } catch (error) {
      await client.query("ROLLBACK");
      fail(res, 400, error.message);
    } finally {
      client.release();
    }
  }
);


// ==========================================
// STAFF: ACTIVITY LOG
// ==========================================

app.get(
  "/api/staff/activity",
  auth, active, staff, permission("view_logs"),
  async (req, res) => {
    try {
      const result = await q(
        `SELECT a.*,u.username AS actor
           FROM activity_log a
           LEFT JOIN users u ON u.id=a.actor_id
          ORDER BY a.created_at DESC
          LIMIT 200`
      );

      res.json(result.rows);
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not load activity.");
    }
  }
);


// ==========================================
// ANNOUNCEMENTS
// ==========================================

app.post(
  "/api/staff/announcements",
  auth, active, staff, permission("manage_announcements"),
  async (req, res) => {
    try {
      const title = clean(req.body?.title, 100);
      const body = clean(req.body?.body, 2000);

      if (!title || !body) {
        return fail(res, 400, "Enter a title and announcement.");
      }

      const result = await q(
        `INSERT INTO announcements(author_id,title,body)
         VALUES($1,$2,$3) RETURNING *`,
        [req.user.id, title, body]
      );

      await logAction(
        req.user.id,
        "create_announcement",
        result.rows[0].id,
        title
      );

      res.status(201).json(result.rows[0]);
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not create announcement.");
    }
  }
);

app.get("/api/announcements", async (req, res) => {
  try {
    const result = await q(
      `SELECT a.id,a.title,a.body,a.created_at,
              u.display_name AS author
         FROM announcements a
         JOIN users u ON u.id=a.author_id
        ORDER BY a.created_at DESC
        LIMIT 30`
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load announcements.");
  }
});

// ==========================================
// LEADERBOARDS
// ==========================================

app.get("/api/leaderboards", async (req, res) => {
  try {
    const [richest, sellers, popular] = await Promise.all([
      q(
        `SELECT username,display_name,credits
           FROM users
          WHERE role='student' AND status='active'
          ORDER BY credits DESC
          LIMIT 10`
      ),
      q(
        `SELECT u.username,u.display_name,
                COALESCE(SUM(oi.quantity),0)::integer AS items_sold
           FROM users u
           JOIN shops s ON s.owner_id=u.id
           LEFT JOIN order_items oi ON oi.seller_id=u.id
          WHERE u.role='student' AND u.status='active'
          GROUP BY u.id
          ORDER BY items_sold DESC
          LIMIT 10`
      ),
      q(
        `SELECT p.id,p.title,p.price,p.image_url,
                COALESCE(SUM(oi.quantity),0)::integer AS sold
           FROM products p
           LEFT JOIN order_items oi ON oi.product_id=p.id
          WHERE p.status='active'
          GROUP BY p.id
          ORDER BY sold DESC
          LIMIT 10`
      )
    ]);

    res.json({
      richest: richest.rows,
      topSellers: sellers.rows,
      popularProducts: popular.rows
    });
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load leaderboards.");
  }
});


// ==========================================
// NOTIFICATIONS
// ==========================================

app.get("/api/notifications", auth, async (req, res) => {
  try {
    const result = await q(
      `SELECT id,body,created_at,read_at
         FROM notifications
        WHERE user_id=$1
        ORDER BY created_at DESC
        LIMIT 100`,
      [req.user.id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not load notifications.");
  }
});

app.post("/api/notifications/:id/read", auth, async (req, res) => {
  try {
    const id = Number(req.params.id);

    const result = await q(
      `UPDATE notifications
          SET read_at=COALESCE(read_at,NOW())
        WHERE id=$1 AND user_id=$2
        RETURNING id`,
      [id, req.user.id]
    );

    if (!result.rows[0]) {
      return fail(res, 404, "Notification not found.");
    }

    res.json({ ok: true });
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not update notification.");
  }
});

app.post("/api/notifications/read-all", auth, async (req, res) => {
  try {
    await q(
      `UPDATE notifications
          SET read_at=COALESCE(read_at,NOW())
        WHERE user_id=$1`,
      [req.user.id]
    );

    res.json({ ok: true });
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not update notifications.");
  }
});


// ==========================================
// OWNER: APPOINT ADMIN
// ==========================================

app.post("/api/owner/admins", auth, active, owner, async (req, res) => {
  const username = clean(req.body?.username, 30);

  if (!username) {
    return fail(res, 400, "Enter a username.");
  }

  try {
    const count = await q(
      "SELECT COUNT(*)::integer AS total FROM users WHERE role='admin'"
    );

    if (count.rows[0].total >= 4) {
      return fail(res, 400, "The maximum of 4 admins has been reached.");
    }

    const result = await q(
      `UPDATE users
          SET role='admin',
              permissions='{}'::jsonb
        WHERE username=$1 AND role='student' AND status='active'
        RETURNING id,username,display_name,role,permissions`,
      [username]
    );

    if (!result.rows[0]) {
      return fail(res, 404, "Active student not found.");
    }

    await logAction(
      req.user.id,
      "appoint_admin",
      result.rows[0].id
    );

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not appoint admin.");
  }
});


// ==========================================
// OWNER: CHANGE ADMIN PERMISSIONS
// ==========================================

app.put(
  "/api/owner/admins/:id/permissions",
  auth, active, owner,
  async (req, res) => {
    const id = Number(req.params.id);
    const allowed = [
      "manage_users",
      "manage_credits",
      "view_logs",
      "manage_announcements",
      "manage_stock",
      "manage_categories",
      "moderate_content"
    ];

    const supplied = req.body?.permissions;

    if (
      !Number.isSafeInteger(id) ||
      !Array.isArray(supplied) ||
      supplied.some(p => !allowed.includes(p))
    ) {
      return fail(res, 400, "Invalid permissions.");
    }

    try {
      const permissions = Object.fromEntries(
        allowed.map(p => [p, supplied.includes(p)])
      );

      const result = await q(
        `UPDATE users
            SET permissions=$1::jsonb
          WHERE id=$2 AND role='admin'
          RETURNING id,username,permissions`,
        [JSON.stringify(permissions), id]
      );

      if (!result.rows[0]) {
        return fail(res, 404, "Admin not found.");
      }

      await logAction(
        req.user.id,
        "change_admin_permissions",
        id
      );

      res.json(result.rows[0]);
    } catch (error) {
      console.error(error);
      fail(res, 500, "Could not update permissions.");
    }
  }
);


// ==========================================
// OWNER: REMOVE ADMIN
// ==========================================

app.delete("/api/owner/admins/:id", auth, active, owner, async (req, res) => {
  const id = Number(req.params.id);

  try {
    const result = await q(
      `UPDATE users
          SET role='student',
              permissions='{}'::jsonb
        WHERE id=$1 AND role='admin'
        RETURNING id,username`,
      [id]
    );

    if (!result.rows[0]) {
      return fail(res, 404, "Admin not found.");
    }

    await logAction(
      req.user.id,
      "remove_admin",
      id
    );

    res.json({ ok: true });
  } catch (error) {
    console.error(error);
    fail(res, 500, "Could not remove admin.");
  }
});


// ==========================================
// ERROR HANDLING
// ==========================================

app.use((err, req, res, next) => {
  console.error("Server error:", err);

  if (res.headersSent) {
    return next(err);
  }

  res.status(500).json({
    error: "An unexpected server error occurred."
  });
});


// ==========================================
// WEBSITE FRONTEND
// ==========================================

app.use(express.static(path.join(__dirname, "public")));

app.get(/.*/, (req, res) => {
  const indexPath = path.join(__dirname, "public", "index.html");

  if (fs.existsSync(indexPath)) {
    return res.sendFile(indexPath);
  }

  res.status(404).send("StudentMS frontend not found.");
});


// ==========================================
// START SERVER
// ==========================================

init()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`StudentMS running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error("StudentMS startup failed:", error);
    process.exit(1);
  });
