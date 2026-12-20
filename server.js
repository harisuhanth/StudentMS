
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

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET) {
  console.error("Missing DATABASE_URL or JWT_SECRET environment variable.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "100kb" }));
app.use(cookieParser());

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: "draft-7",
  legacyHeaders: false
}));

const publicDir = path.join(__dirname, "public");

app.use(express.static(publicDir));

const q = (sql, params = []) => pool.query(sql, params);

const clean = (value, max = 200) =>
  typeof value === "string" ? value.trim().slice(0, max) : "";

const number = (value, min = 1, max = 1000000) => {
  const n = Number(value);
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null;
};

const validImage = value => {
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol);
  } catch {
    return false;
  }
};

const fail = (res, status, message) =>
  res.status(status).json({ error: message });

const publicUser = user => ({
  id: user.id,
  username: user.username,
  displayName: user.display_name,
  role: user.role,
  status: user.status,
  credits: user.credits,
  permissions: user.permissions || {},
  createdAt: user.created_at
});

const refreshUser = async id => {
  const result = await q("SELECT * FROM users WHERE id=$1", [id]);
  return result.rows[0] || null;
};

const setSession = (res, user) => {
  const token = jwt.sign(
    { id: user.id, version: user.token_version },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );

  res.cookie("studentms_token", token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 7 * 24 * 60 * 60 * 1000,
    path: "/"
  });
};

const auth = async (req, res, next) => {
  try {
    const token = req.cookies.studentms_token ||
      (req.headers.authorization || "").replace(/^Bearer\s+/i, "");

    if (!token) return fail(res, 401, "Please log in.");

    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const user = await refreshUser(decoded.id);

    if (!user || user.token_version !== decoded.version) {
      return fail(res, 401, "Your session has expired. Please log in again.");
    }

    req.user = user;
    next();
  } catch {
    return fail(res, 401, "Invalid or expired session.");
  }
};

const active = (req, res, next) => {
  if (req.user.status !== "active") {
    return fail(res, 403, "Your account is not active.");
  }
  next();
};

const staff = (req, res, next) => {
  if (!["admin", "owner"].includes(req.user.role)) {
    return fail(res, 403, "Staff access required.");
  }
  next();
};

const owner = (req, res, next) => {
  if (req.user.role !== "owner") {
    return fail(res, 403, "Owner access required.");
  }
  next();
};

const permission = name => (req, res, next) => {
  if (req.user.role === "owner") return next();

  if (req.user.role !== "admin" ||
      req.user.permissions?.[name] !== true) {
    return fail(res, 403, "You do not have permission to do that.");
  }

  next();
};

const wrap = fn => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

const notify = async (userId, body) => {
  await q(
    "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
    [userId, clean(body, 500)]
  );
};

const logAction = async (actorId, action, targetId = null, reason = "") => {
  await q(
    `INSERT INTO activity_log(actor_id,action,target_id,reason)
     VALUES($1,$2,$3,$4)`,
    [actorId, action, targetId, clean(reason, 500)]
  );
};

const transaction = async callback => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");
    const result = await callback(client);
    await client.query("COMMIT");
    return result;
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
};

// --------------------------------------------------
// DATABASE INITIALIZATION
// --------------------------------------------------

async function init() {
  const schemaPath = path.join(__dirname, "database", "schema.sql");

  if (fs.existsSync(schemaPath)) {
    const schema = fs.readFileSync(schemaPath, "utf8");
    await q(schema);
  }

  await q(`
    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0
  `);

  await q(`
    ALTER TABLE stock_requests
    ADD COLUMN IF NOT EXISTS product_id BIGINT
    REFERENCES products(id) ON DELETE SET NULL
  `);

  await q(`
    ALTER TABLE stock_requests
    ADD COLUMN IF NOT EXISTS request_type VARCHAR(10) NOT NULL DEFAULT 'paid'
  `);

  await q(`
    ALTER TABLE messages
    ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ
  `);

  await q(`
    ALTER TABLE reviews
    ADD COLUMN IF NOT EXISTS status VARCHAR(15) NOT NULL DEFAULT 'active'
  `);

  await q(`
    ALTER TABLE reviews
    ADD COLUMN IF NOT EXISTS moderated_by BIGINT REFERENCES users(id)
  `);

  await q(`
    ALTER TABLE reviews
    ADD COLUMN IF NOT EXISTS moderation_reason VARCHAR(500) NOT NULL DEFAULT ''
  `);

  await q(`
    ALTER TABLE products
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  `);

  console.log("StudentMS database ready.");
}

// --------------------------------------------------
// HEALTH
// --------------------------------------------------

app.get("/api/health", wrap(async (req, res) => {
  await q("SELECT 1");
  res.json({
    status: "ok",
    app: "StudentMS",
    database: "connected"
  });
}));

// --------------------------------------------------
// ACCOUNT SETUP AND AUTHENTICATION
// --------------------------------------------------

app.post("/api/setup-owner", wrap(async (req, res) => {
  const secret = clean(req.body.secret, 300);
  const username = clean(req.body.username, 30).toLowerCase();
  const displayName = clean(req.body.displayName, 50);
  const password = req.body.password;
  const recoveryKey = req.body.recoveryKey;

  if (!process.env.OWNER_SETUP_SECRET ||
      secret !== process.env.OWNER_SETUP_SECRET) {
    return fail(res, 403, "Invalid owner setup secret.");
  }

  if (!/^[a-z0-9_]{3,30}$/.test(username) ||
      displayName.length < 2 ||
      typeof password !== "string" || password.length < 10 ||
      typeof recoveryKey !== "string" || recoveryKey.length < 8) {
    return fail(res, 400, "Please provide valid account details.");
  }

  const existing = await q(
    "SELECT id FROM users WHERE role='owner' LIMIT 1"
  );

  if (existing.rows.length) {
    return fail(res, 409, "An owner account already exists.");
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const recoveryHash = await bcrypt.hash(recoveryKey, 12);

  const result = await q(
    `INSERT INTO users
     (username,display_name,password_hash,recovery_hash,role,status)
     VALUES($1,$2,$3,$4,'owner','active')
     RETURNING *`,
    [username, displayName, passwordHash, recoveryHash]
  );

  setSession(res, result.rows[0]);
  res.json({ user: publicUser(result.rows[0]) });
}));

app.post("/api/register", wrap(async (req, res) => {
  const username = clean(req.body.username, 30).toLowerCase();
  const displayName = clean(req.body.displayName, 50);
  const password = req.body.password;
  const recoveryKey = req.body.recoveryKey;

  if (!/^[a-z0-9_]{3,30}$/.test(username)) {
    return fail(res, 400, "Username must use 3–30 letters, numbers or underscores.");
  }

  if (displayName.length < 2 ||
      typeof password !== "string" || password.length < 10 ||
      typeof recoveryKey !== "string" || recoveryKey.length < 8) {
    return fail(res, 400, "Check your display name, password and recovery key.");
  }

  const passwordHash = await bcrypt.hash(password, 12);
  const recoveryHash = await bcrypt.hash(recoveryKey, 12);

  try {
    const result = await q(
      `INSERT INTO users
       (username,display_name,password_hash,recovery_hash)
       VALUES($1,$2,$3,$4)
       RETURNING id,username,display_name,role,status,credits,created_at`,
      [username, displayName, passwordHash, recoveryHash]
    );

    res.status(201).json({
      message: "Registration submitted. Wait for account approval.",
      user: publicUser(result.rows[0])
    });
  } catch (error) {
    if (error.code === "23505") {
      return fail(res, 409, "That username is already taken.");
    }
    throw error;
  }
}));

app.post("/api/login", wrap(async (req, res) => {
  const username = clean(req.body.username, 30).toLowerCase();
  const password = req.body.password;

  const result = await q(
    "SELECT * FROM users WHERE username=$1",
    [username]
  );

  const user = result.rows[0];

  if (!user || typeof password !== "string" ||
      !(await bcrypt.compare(password, user.password_hash))) {
    return fail(res, 401, "Incorrect username or password.");
  }

  if (user.status === "suspended") {
    return fail(res, 403, "This account is suspended.");
  }

  if (user.status !== "active") {
    return fail(res, 403, "Your account is awaiting approval.");
  }

  setSession(res, user);
  res.json({ user: publicUser(user) });
}));

app.post("/api/logout", (req, res) => {
  res.clearCookie("studentms_token", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/"
  });
  res.json({ success: true });
});

app.get("/api/me", auth, (req, res) => {
  res.json({ user: publicUser(req.user) });
});

// Account recovery using the recovery key
app.post("/api/recover", wrap(async (req, res) => {
  const username = clean(req.body.username, 30).toLowerCase();
  const recoveryKey = req.body.recoveryKey;
  const newPassword = req.body.newPassword;

  if (typeof recoveryKey !== "string" ||
      typeof newPassword !== "string" ||
      newPassword.length < 10) {
    return fail(res, 400, "Enter a valid recovery key and a password of at least 10 characters.");
  }

  const result = await q(
    "SELECT * FROM users WHERE username=$1",
    [username]
  );

  const user = result.rows[0];

  if (!user || !(await bcrypt.compare(recoveryKey, user.recovery_hash))) {
    return fail(res, 400, "Username or recovery key is incorrect.");
  }

  const hash = await bcrypt.hash(newPassword, 12);

  await q(
    `UPDATE users
     SET password_hash=$1,token_version=token_version+1
     WHERE id=$2`,
    [hash, user.id]
  );

  res.json({ message: "Password changed. Please log in again." });
}));

app.post("/api/account/password", auth, active, wrap(async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  if (typeof newPassword !== "string" || newPassword.length < 10) {
    return fail(res, 400, "New password must be at least 10 characters.");
  }

  if (!(await bcrypt.compare(currentPassword || "", req.user.password_hash))) {
    return fail(res, 400, "Current password is incorrect.");
  }

  const hash = await bcrypt.hash(newPassword, 12);

  await q(
    `UPDATE users
     SET password_hash=$1,token_version=token_version+1
     WHERE id=$2`,
    [hash, req.user.id]
  );

  res.clearCookie("studentms_token");
  res.json({ message: "Password changed. Please log in again." });
}));

app.post("/api/account/recovery-key", auth, active, wrap(async (req, res) => {
  const { password, newRecoveryKey } = req.body;

  if (!(await bcrypt.compare(password || "", req.user.password_hash))) {
    return fail(res, 400, "Password is incorrect.");
  }

  if (typeof newRecoveryKey !== "string" || newRecoveryKey.length < 8) {
    return fail(res, 400, "Recovery key must be at least 8 characters.");
  }

  const hash = await bcrypt.hash(newRecoveryKey, 12);

  await q(
    "UPDATE users SET recovery_hash=$1 WHERE id=$2",
    [hash, req.user.id]
  );

  res.json({ message: "Recovery key updated." });
}));

// --------------------------------------------------
// CATEGORIES
// --------------------------------------------------

app.get("/api/categories", wrap(async (req, res) => {
  const result = await q("SELECT * FROM categories ORDER BY name");
  res.json({ categories: result.rows });
}));

app.post("/api/staff/categories", auth, active, staff,
  permission("manage_products"),
  wrap(async (req, res) => {
    const name = clean(req.body.name, 40);

    if (name.length < 2) return fail(res, 400, "Category name is too short.");

    try {
      const result = await q(
        "INSERT INTO categories(name) VALUES($1) RETURNING *",
        [name]
      );
      res.status(201).json({ category: result.rows[0] });
    } catch (error) {
      if (error.code === "23505") {
        return fail(res, 409, "That category already exists.");
      }
      throw error;
    }
  })
);

// --------------------------------------------------
// SHOPS AND PRODUCTS
// --------------------------------------------------

app.get("/api/products", wrap(async (req, res) => {
  const search = clean(req.query.search, 80);
  const categoryId = number(req.query.categoryId, 1);

  const result = await q(
    `SELECT p.*,s.name AS shop_name,s.owner_id AS seller_id,
            u.display_name AS seller_name,c.name AS category_name,
            COALESCE(AVG(r.rating) FILTER (WHERE r.status='active'),0) AS rating,
            COUNT(r.id) FILTER (WHERE r.status='active') AS review_count
     FROM products p
     JOIN shops s ON s.id=p.shop_id
     JOIN users u ON u.id=s.owner_id
     LEFT JOIN categories c ON c.id=p.category_id
     LEFT JOIN reviews r ON r.product_id=p.id
     WHERE p.status='active'
       AND ($1='' OR p.title ILIKE '%' || $1 || '%'
            OR p.description ILIKE '%' || $1 || '%')
       AND ($2::bigint IS NULL OR p.category_id=$2)
     GROUP BY p.id,s.id,u.id,c.id
     ORDER BY p.created_at DESC
     LIMIT 200`,
    [search, categoryId]
  );

  res.json({ products: result.rows });
}));

app.get("/api/shops", wrap(async (req, res) => {
  const result = await q(
    `SELECT s.*,u.display_name AS owner_name,
            COUNT(p.id) FILTER (WHERE p.status='active') AS product_count
     FROM shops s
     JOIN users u ON u.id=s.owner_id
     LEFT JOIN products p ON p.shop_id=s.id
     WHERE u.status='active'
     GROUP BY s.id,u.id
     ORDER BY s.created_at DESC`
  );

  res.json({ shops: result.rows });
}));

app.get("/api/my/shops", auth, active, wrap(async (req, res) => {
  const result = await q(
    "SELECT * FROM shops WHERE owner_id=$1 ORDER BY created_at DESC",
    [req.user.id]
  );
  res.json({ shops: result.rows });
}));

app.post("/api/shops", auth, active, wrap(async (req, res) => {
  const name = clean(req.body.name, 60);

  if (name.length < 2) return fail(res, 400, "Shop name is too short.");

  const existing = await q(
    "SELECT id FROM shops WHERE owner_id=$1",
    [req.user.id]
  );

  if (existing.rows.length >= 5) {
    return fail(res, 400, "You can create up to five shops.");
  }

  const result = await q(
    "INSERT INTO shops(owner_id,name) VALUES($1,$2) RETURNING *",
    [req.user.id, name]
  );

  res.status(201).json({ shop: result.rows[0] });
}));

app.post("/api/products", auth, active, wrap(async (req, res) => {
  const shopId = number(req.body.shopId);
  const title = clean(req.body.title, 80);
  const description = clean(req.body.description, 500);
  const categoryId = req.body.categoryId ? number(req.body.categoryId) : null;
  const price = number(req.body.price, 1, 100000);
  const imageUrl = clean(req.body.imageUrl, 2000);

  if (!shopId || title.length < 2 || !price || !validImage(imageUrl)) {
    return fail(res, 400, "Check the product details and image URL.");
  }

  const shop = await q(
    "SELECT id FROM shops WHERE id=$1 AND owner_id=$2",
    [shopId, req.user.id]
  );

  if (!shop.rows.length) return fail(res, 403, "That shop does not belong to you.");

  const result = await q(
    `INSERT INTO products
     (shop_id,title,description,category_id,price,image_url,stock)
     VALUES($1,$2,$3,$4,$5,$6,0)
     RETURNING *`,
    [shopId, title, description, categoryId, price, imageUrl]
  );

  res.status(201).json({
    product: result.rows[0],
    message: "Product created. Submit a stock request to add inventory."
  });
}));

app.patch("/api/products/:id", auth, active, wrap(async (req, res) => {
  const id = number(req.params.id);
  const price = req.body.price === undefined ? null : number(req.body.price, 1, 100000);
  const status = req.body.status;
  const title = req.body.title === undefined ? null : clean(req.body.title, 80);
  const description = req.body.description === undefined ? null : clean(req.body.description, 500);
  const imageUrl = req.body.imageUrl === undefined ? null : clean(req.body.imageUrl, 2000);

  if (!id || (req.body.price !== undefined && !price) ||
      (status !== undefined && !["active", "unavailable", "deleted"].includes(status)) ||
      (imageUrl !== null && !validImage(imageUrl))) {
    return fail(res, 400, "Invalid product update.");
  }

  const result = await q(
    `UPDATE products p SET
       price=COALESCE($1,p.price),
       status=COALESCE($2,p.status),
       title=COALESCE($3,p.title),
       description=COALESCE($4,p.description),
       image_url=COALESCE($5,p.image_url),
       updated_at=NOW()
     FROM shops s
     WHERE p.id=$6 AND p.shop_id=s.id AND s.owner_id=$7
     RETURNING p.*`,
    [price, status || null, title, description, imageUrl, id, req.user.id]
  );

  if (!result.rows.length) return fail(res, 404, "Product not found or not yours.");

  res.json({ product: result.rows[0] });
}));

// --------------------------------------------------
// STOCK REQUESTS
// --------------------------------------------------

app.get("/api/my/stock-requests", auth, active, wrap(async (req, res) => {
  const result = await q(
    `SELECT sr.*,p.title AS product_title
     FROM stock_requests sr
     LEFT JOIN products p ON p.id=sr.product_id
     WHERE sr.user_id=$1
     ORDER BY sr.created_at DESC`,
    [req.user.id]
  );

  res.json({ requests: result.rows });
}));

app.post("/api/stock-requests", auth, active, wrap(async (req, res) => {
  const productId = number(req.body.productId);
  const quantity = number(req.body.quantity, 1, 1000);
  const type = req.body.type === "free" ? "free" : "paid";

  if (!productId || !quantity) return fail(res, 400, "Invalid stock request.");

  const product = await q(
    `SELECT p.*,s.owner_id
     FROM products p JOIN shops s ON s.id=p.shop_id
     WHERE p.id=$1 AND s.owner_id=$2 AND p.status <> 'deleted'`,
    [productId, req.user.id]
  );

  if (!product.rows.length) return fail(res, 404, "Your product was not found.");

  if (type === "free") {
    const used = await q(
      `SELECT COALESCE(SUM(quantity),0) AS total
       FROM stock_requests
       WHERE product_id=$1 AND user_id=$2
         AND request_type='free'
         AND status IN ('pending','approved')`,
      [productId, req.user.id]
    );

    const remaining = 15 - Number(used.rows[0].total);

    if (quantity > remaining || remaining <= 0) {
      return fail(res, 400, `You have ${Math.max(0, remaining)} free stock units remaining for this product.`);
    }
  }

  const result = await q(
    `INSERT INTO stock_requests
     (user_id,product_id,quantity,cost,status,request_type)
     VALUES($1,$2,$3,0,'pending',$4)
     RETURNING *`,
    [req.user.id, productId, quantity, type]
  );

  await notify(req.user.id, `Your stock request for ${product.rows[0].title} was submitted.`);
  res.status(201).json({ request: result.rows[0] });
}));

app.get("/api/staff/stock-requests", auth, active, staff,
  permission("manage_stock"),
  wrap(async (req, res) => {
    const result = await q(
      `SELECT sr.*,u.username,u.display_name,p.title AS product_title
       FROM stock_requests sr
       JOIN users u ON u.id=sr.user_id
       LEFT JOIN products p ON p.id=sr.product_id
       ORDER BY CASE WHEN sr.status='pending' THEN 0 ELSE 1 END,
                sr.created_at DESC`
    );

    res.json({ requests: result.rows });
  })
);

app.post("/api/staff/stock-requests/:id/approve", auth, active, staff,
  permission("manage_stock"),
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const cost = number(req.body.cost ?? 0, 0, 1000000);

    if (!id || cost === null) return fail(res, 400, "Invalid request or cost.");

    await transaction(async client => {
      const found = await client.query(
        `SELECT sr.*,p.title
         FROM stock_requests sr
         JOIN products p ON p.id=sr.product_id
         WHERE sr.id=$1 FOR UPDATE`,
        [id]
      );

      if (!found.rows.length) throw Object.assign(new Error("Request not found."), { status: 404 });

      const request = found.rows[0];

      if (request.status !== "pending") {
        throw Object.assign(new Error("This request has already been handled."), { status: 400 });
      }

      const userResult = await client.query(
        "SELECT * FROM users WHERE id=$1 FOR UPDATE",
        [request.user_id]
      );

      const buyer = userResult.rows[0];

      if (!buyer || buyer.status !== "active") {
        throw Object.assign(new Error("The requester is not active."), { status: 400 });
      }

      if (request.request_type === "free" && cost !== 0) {
        throw Object.assign(new Error("Free stock requests cannot have a cost."), { status: 400 });
      }

      if (cost > 0) {
        if (buyer.credits < cost) {
          throw Object.assign(new Error("The requester does not have enough credits."), { status: 400 });
        }

        await client.query(
          "UPDATE users SET credits=credits-$1 WHERE id=$2",
          [cost, buyer.id]
        );

        await client.query(
          `INSERT INTO credit_transactions(from_user_id,to_user_id,amount,reason)
           VALUES($1,$2,$3,$4)`,
          [buyer.id, req.user.id, cost, `Stock request #${id}`]
        );
      }

      await client.query(
        "UPDATE products SET stock=stock+$1,updated_at=NOW() WHERE id=$2",
        [request.quantity, request.product_id]
      );

      await client.query(
        "UPDATE stock_requests SET status='approved',cost=$1 WHERE id=$2",
        [cost, id]
      );

      await client.query(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [buyer.id, `Your stock request for ${request.title} was approved.`]
      );

      await client.query(
        `INSERT INTO activity_log(actor_id,action,target_id,reason)
         VALUES($1,'stock_request_approved',$2,$3)`,
        [req.user.id, id, `Cost: ${cost}`]
      );
    });

    res.json({ message: "Stock request approved." });
  })
);

app.post("/api/staff/stock-requests/:id/reject", auth, active, staff,
  permission("manage_stock"),
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const reason = clean(req.body.reason || "Request rejected.", 500);

    const result = await q(
      `UPDATE stock_requests
       SET status='rejected',reason=$1
       WHERE id=$2 AND status='pending'
       RETURNING user_id`,
      [reason, id]
    );

    if (!result.rows.length) return fail(res, 404, "Pending request not found.");

    await notify(result.rows[0].user_id, `Your stock request was rejected: ${reason}`);
    await logAction(req.user.id, "stock_request_rejected", id, reason);

    res.json({ message: "Stock request rejected." });
  })
);

// --------------------------------------------------
// CHECKOUT AND ORDERS
// --------------------------------------------------

app.post("/api/checkout", auth, active, wrap(async (req, res) => {
  const items = Array.isArray(req.body.items) ? req.body.items : [];

  if (!items.length || items.length > 30) {
    return fail(res, 400, "Your cart is empty or too large.");
  }

  const normalized = new Map();

  for (const item of items) {
    const productId = number(item.productId);
    const quantity = number(item.quantity, 1, 100);

    if (!productId || !quantity) return fail(res, 400, "Invalid cart item.");

    normalized.set(productId, (normalized.get(productId) || 0) + quantity);
  }

  const result = await transaction(async client => {
    const productIds = [...normalized.keys()].sort((a, b) => a - b);

    const productsResult = await client.query(
      `SELECT p.*,s.owner_id AS seller_id,s.name AS shop_name
       FROM products p
       JOIN shops s ON s.id=p.shop_id
       WHERE p.id=ANY($1::bigint[])
       ORDER BY p.id
       FOR UPDATE OF p`,
      [productIds]
    );

    if (productsResult.rows.length !== productIds.length) {
      throw Object.assign(new Error("One or more products are unavailable."), { status: 400 });
    }

    let total = 0;
    const lines = [];

    for (const product of productsResult.rows) {
      const quantity = normalized.get(Number(product.id));

      if (product.status !== "active" || product.stock < quantity) {
        throw Object.assign(new Error(`${product.title} does not have enough stock.`), { status: 400 });
      }

      if (Number(product.seller_id) === Number(req.user.id)) {
        throw Object.assign(new Error("You cannot buy your own product."), { status: 400 });
      }

      const seller = await client.query(
        "SELECT status FROM users WHERE id=$1",
        [product.seller_id]
      );

      if (!seller.rows.length || seller.rows[0].status !== "active") {
        throw Object.assign(new Error(`${product.title} seller is unavailable.`), { status: 400 });
      }

      total += product.price * quantity;
      lines.push({ ...product, quantity });
    }

    const buyerResult = await client.query(
      "SELECT * FROM users WHERE id=$1 FOR UPDATE",
      [req.user.id]
    );

    const buyer = buyerResult.rows[0];

    if (buyer.credits < total) {
      throw Object.assign(new Error("You do not have enough credits."), { status: 400 });
    }

    await client.query(
      "UPDATE users SET credits=credits-$1 WHERE id=$2",
      [total, buyer.id]
    );

    const orderResult = await client.query(
      `INSERT INTO orders(buyer_id,total)
       VALUES($1,$2) RETURNING *`,
      [buyer.id, total]
    );

    const order = orderResult.rows[0];

    for (const item of lines) {
      await client.query(
        "UPDATE products SET stock=stock-$1,updated_at=NOW() WHERE id=$2",
        [item.quantity, item.id]
      );

      await client.query(
        `UPDATE users SET credits=credits+$1 WHERE id=$2`,
        [item.price * item.quantity, item.seller_id]
      );

      await client.query(
        `INSERT INTO order_items
         (order_id,product_id,seller_id,product_title,quantity,unit_price)
         VALUES($1,$2,$3,$4,$5,$6)`,
        [order.id, item.id, item.seller_id, item.title, item.quantity, item.price]
      );

      await client.query(
        `INSERT INTO credit_transactions(from_user_id,to_user_id,amount,reason)
         VALUES($1,$2,$3,$4)`,
        [buyer.id, item.seller_id, item.price * item.quantity, `Order #${order.id}`]
      );

      await client.query(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [item.seller_id, `You sold ${item.quantity} × ${item.title}.`]
      );
    }

    await client.query(
      "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
      [buyer.id, `Your order #${order.id} was completed.`]
    );

    return order;
  });

  res.json({ message: "Purchase completed.", order: result });
}));

app.get("/api/orders", auth, active, wrap(async (req, res) => {
  const result = await q(
    `SELECT o.*,
       COALESCE(json_agg(json_build_object(
         'productId',oi.product_id,
         'title',oi.product_title,
         'quantity',oi.quantity,
         'unitPrice',oi.unit_price,
         'sellerId',oi.seller_id
       )) FILTER (WHERE oi.id IS NOT NULL),'[]') AS items
     FROM orders o
     LEFT JOIN order_items oi ON oi.order_id=o.id
     WHERE o.buyer_id=$1
        OR EXISTS (
          SELECT 1 FROM order_items x
          WHERE x.order_id=o.id AND x.seller_id=$1
        )
     GROUP BY o.id
     ORDER BY o.created_at DESC`,
    [req.user.id]
  );

  res.json({ orders: result.rows });
}));

app.get("/api/transactions", auth, active, wrap(async (req, res) => {
  const result = await q(
    `SELECT ct.*,
       f.username AS from_username,
       t.username AS to_username
     FROM credit_transactions ct
     LEFT JOIN users f ON f.id=ct.from_user_id
     LEFT JOIN users t ON t.id=ct.to_user_id
     WHERE ct.from_user_id=$1 OR ct.to_user_id=$1
     ORDER BY ct.created_at DESC
     LIMIT 300`,
    [req.user.id]
  );

  res.json({ transactions: result.rows });
}));

app.post("/api/transfer", auth, active, wrap(async (req, res) => {
  const username = clean(req.body.username, 30).toLowerCase();
  const amount = number(req.body.amount, 1, 100000);
  const reason = clean(req.body.reason || "Credit transfer", 200);

  if (!amount) return fail(res, 400, "Invalid transfer amount.");

  await transaction(async client => {
    const users = await client.query(
      `SELECT * FROM users
       WHERE id=$1 OR username=$2
       ORDER BY id FOR UPDATE`,
      [req.user.id, username]
    );

    const sender = users.rows.find(u => Number(u.id) === Number(req.user.id));
    const receiver = users.rows.find(u => u.username === username);

    if (!receiver || receiver.status !== "active") {
      throw Object.assign(new Error("Recipient not found or inactive."), { status: 404 });
    }

    if (Number(receiver.id) === Number(sender.id)) {
      throw Object.assign(new Error("You cannot transfer credits to yourself."), { status: 400 });
    }

    if (sender.credits < amount) {
      throw Object.assign(new Error("Not enough credits."), { status: 400 });
    }

    await client.query("UPDATE users SET credits=credits-$1 WHERE id=$2", [amount, sender.id]);
    await client.query("UPDATE users SET credits=credits+$1 WHERE id=$2", [amount, receiver.id]);

    await client.query(
      `INSERT INTO credit_transactions(from_user_id,to_user_id,amount,reason)
       VALUES($1,$2,$3,$4)`,
      [sender.id, receiver.id, amount, reason]
    );

    await client.query(
      "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
      [receiver.id, `${amount} credits received from ${sender.username}.`]
    );
  });

  res.json({ message: "Credits transferred." });
}));

// --------------------------------------------------
// REVIEWS AND SELLER REPLIES
// --------------------------------------------------

app.get("/api/products/:id/reviews", wrap(async (req, res) => {
  const productId = number(req.params.id);

  if (!productId) return fail(res, 400, "Invalid product.");

  const result = await q(
    `SELECT r.id,r.product_id,r.buyer_id,r.order_id,r.rating,
            r.body,r.seller_reply,r.created_at,
            u.display_name AS buyer_name
     FROM reviews r
     JOIN users u ON u.id=r.buyer_id
     WHERE r.product_id=$1 AND r.status='active'
     ORDER BY r.created_at DESC`,
    [productId]
  );

  res.json({ reviews: result.rows });
}));

app.post("/api/reviews", auth, active, wrap(async (req, res) => {
  const productId = number(req.body.productId);
  const orderId = number(req.body.orderId);
  const rating = number(req.body.rating, 1, 5);
  const body = clean(req.body.body || "", 1000);

  if (!productId || !orderId || !rating) {
    return fail(res, 400, "Invalid review details.");
  }

  const purchased = await q(
    `SELECT 1
     FROM order_items oi
     JOIN orders o ON o.id=oi.order_id
     WHERE oi.product_id=$1 AND o.id=$2 AND o.buyer_id=$3
     LIMIT 1`,
    [productId, orderId, req.user.id]
  );

  if (!purchased.rows.length) {
    return fail(res, 403, "You can only review a product you purchased.");
  }

  try {
    const result = await q(
      `INSERT INTO reviews(product_id,buyer_id,order_id,rating,body)
       VALUES($1,$2,$3,$4,$5) RETURNING *`,
      [productId, req.user.id, orderId, rating, body]
    );

    res.status(201).json({ review: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") {
      return fail(res, 409, "You have already reviewed this product for that order.");
    }
    throw error;
  }
}));

app.post("/api/reviews/:id/reply", auth, active, wrap(async (req, res) => {
  const id = number(req.params.id);
  const reply = clean(req.body.reply, 1000);

  if (!id || reply.length < 1) return fail(res, 400, "Enter a reply.");

  const result = await q(
    `UPDATE reviews r SET seller_reply=$1
     FROM products p JOIN shops s ON s.id=p.shop_id
     WHERE r.id=$2 AND r.product_id=p.id
       AND s.owner_id=$3 AND r.status='active'
     RETURNING r.*`,
    [reply, id, req.user.id]
  );

  if (!result.rows.length) return fail(res, 404, "Review not found or not yours.");

  res.json({ review: result.rows[0] });
}));

app.get("/api/staff/reviews", auth, active, staff,
  permission("moderate_reviews"),
  wrap(async (req, res) => {
    const result = await q(
      `SELECT r.*,p.title AS product_title,u.username,
              u.display_name
       FROM reviews r
       JOIN products p ON p.id=r.product_id
       JOIN users u ON u.id=r.buyer_id
       ORDER BY r.created_at DESC`
    );

    res.json({ reviews: result.rows });
  })
);

app.post("/api/staff/reviews/:id/moderate", auth, active, staff,
  permission("moderate_reviews"),
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const status = req.body.status;
    const reason = clean(req.body.reason || "", 500);

    if (!id || !["active", "hidden"].includes(status)) {
      return fail(res, 400, "Invalid moderation action.");
    }

    const result = await q(
      `UPDATE reviews
       SET status=$1,moderated_by=$2,moderation_reason=$3
       WHERE id=$4 RETURNING *`,
      [status, req.user.id, reason, id]
    );

    if (!result.rows.length) return fail(res, 404, "Review not found.");

    await logAction(req.user.id, "review_moderated", id, `${status}: ${reason}`);
    res.json({ review: result.rows[0] });
  })
);

// --------------------------------------------------
// PRIVATE MESSAGES
// --------------------------------------------------

app.get("/api/messages", auth, active, wrap(async (req, res) => {
  const otherId = number(req.query.with);

  if (!otherId) return fail(res, 400, "Choose a conversation.");

  const result = await q(
    `SELECT m.*,u.display_name AS sender_name
     FROM messages m
     JOIN users u ON u.id=m.sender_id
     WHERE (m.sender_id=$1 AND m.receiver_id=$2)
        OR (m.sender_id=$2 AND m.receiver_id=$1)
     ORDER BY m.created_at ASC
     LIMIT 300`,
    [req.user.id, otherId]
  );

  await q(
    `UPDATE messages SET read_at=NOW()
     WHERE sender_id=$1 AND receiver_id=$2 AND read_at IS NULL`,
    [otherId, req.user.id]
  );

  res.json({ messages: result.rows });
}));

app.post("/api/messages", auth, active, wrap(async (req, res) => {
  const receiverId = number(req.body.receiverId);
  const body = clean(req.body.body, 2000);

  if (!receiverId || body.length < 1) return fail(res, 400, "Enter a message.");

  if (Number(receiverId) === Number(req.user.id)) {
    return fail(res, 400, "You cannot message yourself.");
  }

  const receiver = await q(
    "SELECT id FROM users WHERE id=$1 AND status='active'",
    [receiverId]
  );

  if (!receiver.rows.length) return fail(res, 404, "User not found.");

  const result = await q(
    `INSERT INTO messages(sender_id,receiver_id,body)
     VALUES($1,$2,$3) RETURNING *`,
    [req.user.id, receiverId, body]
  );

  await notify(receiverId, `New message from ${req.user.display_name}.`);
  res.status(201).json({ message: result.rows[0] });
}));

app.get("/api/conversations", auth, active, wrap(async (req, res) => {
  const result = await q(
    `SELECT DISTINCT ON (other_id)
       other_id,u.username,u.display_name,
       m.body,m.created_at,m.sender_id,
       (SELECT COUNT(*) FROM messages unread
        WHERE unread.sender_id=other_id
          AND unread.receiver_id=$1
          AND unread.read_at IS NULL) AS unread_count
     FROM (
       SELECT CASE WHEN sender_id=$1 THEN receiver_id ELSE sender_id END AS other_id,
              id,body,created_at,sender_id
       FROM messages
       WHERE sender_id=$1 OR receiver_id=$1
     ) m
     JOIN users u ON u.id=m.other_id
     ORDER BY other_id,m.created_at DESC`,
    [req.user.id]
  );

  res.json({ conversations: result.rows });
}));

app.get("/api/users/search", auth, active, wrap(async (req, res) => {
  const search = clean(req.query.q, 50);

  if (search.length < 2) return res.json({ users: [] });

  const result = await q(
    `SELECT id,username,display_name
     FROM users
     WHERE status='active' AND id<>$1
       AND (username ILIKE '%' || $2 || '%'
         OR display_name ILIKE '%' || $2 || '%')
     ORDER BY display_name LIMIT 20`,
    [req.user.id, search]
  );

  res.json({ users: result.rows });
}));

// --------------------------------------------------
// REPORTS
// --------------------------------------------------

app.post("/api/reports", auth, active, wrap(async (req, res) => {
  const targetType = req.body.targetType;
  const targetId = number(req.body.targetId);
  const reason = clean(req.body.reason, 500);
  const details = clean(req.body.details || "", 2000);

  if (!["user", "product", "review", "message", "shop"].includes(targetType) ||
      !targetId || reason.length < 3) {
    return fail(res, 400, "Check your report details.");
  }

  const result = await q(
    `INSERT INTO reports
     (reporter_id,target_type,target_id,reason,details)
     VALUES($1,$2,$3,$4,$5) RETURNING *`,
    [req.user.id, targetType, targetId, reason, details]
  );

  res.status(201).json({
    message: "Report submitted for staff review.",
    report: result.rows[0]
  });
}));

app.get("/api/staff/reports", auth, active, staff,
  permission("manage_reports"),
  wrap(async (req, res) => {
    const result = await q(
      `SELECT r.*,u.username,u.display_name AS reporter_name,
              h.username AS handler_name
       FROM reports r
       JOIN users u ON u.id=r.reporter_id
       LEFT JOIN users h ON h.id=r.handled_by
       ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END,
                r.created_at DESC`
    );

    res.json({ reports: result.rows });
  })
);

app.post("/api/staff/reports/:id/handle", auth, active, staff,
  permission("manage_reports"),
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const status = req.body.status;
    const response = clean(req.body.response || "", 1000);

    if (!id || !["resolved", "dismissed"].includes(status)) {
      return fail(res, 400, "Invalid report action.");
    }

    const result = await q(
      `UPDATE reports
       SET status=$1,handled_by=$2,staff_response=$3,handled_at=NOW()
       WHERE id=$4 AND status='pending'
       RETURNING *`,
      [status, req.user.id, response, id]
    );

    if (!result.rows.length) return fail(res, 404, "Pending report not found.");

    await notify(result.rows[0].reporter_id, `Your report #${id} was ${status}.`);
    await logAction(req.user.id, "report_handled", id, response);

    res.json({ report: result.rows[0] });
  })
);

// --------------------------------------------------
// SUSPENSION APPEALS
// --------------------------------------------------

app.post("/api/appeals", auth, wrap(async (req, res) => {
  if (req.user.status !== "suspended") {
    return fail(res, 400, "Only suspended accounts can submit an appeal.");
  }

  const reason = clean(req.body.reason, 2000);

  if (reason.length < 10) return fail(res, 400, "Please explain your appeal in more detail.");

  const pending = await q(
    "SELECT id FROM appeals WHERE user_id=$1 AND status='pending'",
    [req.user.id]
  );

  if (pending.rows.length) return fail(res, 409, "You already have a pending appeal.");

  const result = await q(
    "INSERT INTO appeals(user_id,reason) VALUES($1,$2) RETURNING *",
    [req.user.id, reason]
  );

  res.status(201).json({ appeal: result.rows[0] });
}));

app.get("/api/my/appeals", auth, wrap(async (req, res) => {
  const result = await q(
    "SELECT * FROM appeals WHERE user_id=$1 ORDER BY created_at DESC",
    [req.user.id]
  );

  res.json({ appeals: result.rows });
}));

app.get("/api/staff/appeals", auth, active, staff,
  permission("manage_reports"),
  wrap(async (req, res) => {
    const result = await q(
      `SELECT a.*,u.username,u.display_name
       FROM appeals a
       JOIN users u ON u.id=a.user_id
       ORDER BY CASE WHEN a.status='pending' THEN 0 ELSE 1 END,
                a.created_at DESC`
    );

    res.json({ appeals: result.rows });
  })
);

app.post("/api/staff/appeals/:id/handle", auth, active, staff,
  permission("manage_reports"),
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const status = req.body.status;
    const response = clean(req.body.response || "", 1000);

    if (!id || !["approved", "rejected"].includes(status)) {
      return fail(res, 400, "Invalid appeal action.");
    }

    await transaction(async client => {
      const result = await client.query(
        "SELECT * FROM appeals WHERE id=$1 FOR UPDATE",
        [id]
      );

      if (!result.rows.length || result.rows[0].status !== "pending") {
        throw Object.assign(new Error("Pending appeal not found."), { status: 404 });
      }

      const appeal = result.rows[0];

      await client.query(
        `UPDATE appeals
         SET status=$1,handled_by=$2,staff_response=$3,handled_at=NOW()
         WHERE id=$4`,
        [status, req.user.id, response, id]
      );

      if (status === "approved") {
        await client.query(
          "UPDATE users SET status='active',token_version=token_version+1 WHERE id=$1",
          [appeal.user_id]
        );
      }

      await client.query(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [appeal.user_id, `Your suspension appeal was ${status}. ${response}`]
      );
    });

    await logAction(req.user.id, "appeal_handled", id, status);
    res.json({ message: `Appeal ${status}.` });
  })
);

// --------------------------------------------------
// NOTIFICATIONS
// --------------------------------------------------

app.get("/api/notifications", auth, active, wrap(async (req, res) => {
  const result = await q(
    `SELECT * FROM notifications
     WHERE user_id=$1
     ORDER BY created_at DESC LIMIT 100`,
    [req.user.id]
  );

  res.json({ notifications: result.rows });
}));

app.post("/api/notifications/:id/read", auth, active, wrap(async (req, res) => {
  const id = number(req.params.id);

  await q(
    "UPDATE notifications SET read_at=NOW() WHERE id=$1 AND user_id=$2",
    [id, req.user.id]
  );

  res.json({ success: true });
}));

app.post("/api/notifications/read-all", auth, active, wrap(async (req, res) => {
  await q(
    "UPDATE notifications SET read_at=NOW() WHERE user_id=$1 AND read_at IS NULL",
    [req.user.id]
  );

  res.json({ success: true });
}));

// --------------------------------------------------
// ANNOUNCEMENTS
// --------------------------------------------------

app.get("/api/announcements", wrap(async (req, res) => {
  const result = await q(
    `SELECT a.*,u.display_name AS author_name
     FROM announcements a
     JOIN users u ON u.id=a.author_id
     ORDER BY a.created_at DESC LIMIT 100`
  );

  res.json({ announcements: result.rows });
}));

app.post("/api/staff/announcements", auth, active, staff,
  permission("manage_announcements"),
  wrap(async (req, res) => {
    const title = clean(req.body.title, 100);
    const body = clean(req.body.body, 2000);

    if (title.length < 2 || body.length < 2) {
      return fail(res, 400, "Enter an announcement title and message.");
    }

    const result = await q(
      `INSERT INTO announcements(author_id,title,body)
       VALUES($1,$2,$3) RETURNING *`,
      [req.user.id, title, body]
    );

    await q(
      `INSERT INTO notifications(user_id,body)
       SELECT id,$1 FROM users WHERE status='active'`,
      [`New announcement: ${title}`]
    );

    res.status(201).json({ announcement: result.rows[0] });
  })
);

// --------------------------------------------------
// LEADERBOARDS
// --------------------------------------------------

app.get("/api/leaderboards", wrap(async (req, res) => {
  const [richest, topSellers, popularProducts] = await Promise.all([
    q(
      `SELECT id,username,display_name,credits
       FROM users WHERE status='active'
       ORDER BY credits DESC LIMIT 10`
    ),
    q(
      `SELECT u.id,u.username,u.display_name,
              COALESCE(SUM(oi.quantity),0) AS sales
       FROM users u
       LEFT JOIN order_items oi ON oi.seller_id=u.id
       WHERE u.status='active'
       GROUP BY u.id
       ORDER BY sales DESC LIMIT 10`
    ),
    q(
      `SELECT p.id,p.title,p.price,p.image_url,
              COALESCE(SUM(oi.quantity),0) AS sold
       FROM products p
       LEFT JOIN order_items oi ON oi.product_id=p.id
       WHERE p.status='active'
       GROUP BY p.id
       ORDER BY sold DESC LIMIT 10`
    )
  ]);

  res.json({
    richest: richest.rows,
    topSellers: topSellers.rows,
    popularProducts: popularProducts.rows
  });
}));

// --------------------------------------------------
// STAFF USER MANAGEMENT
// --------------------------------------------------

app.get("/api/staff/users", auth, active, staff,
  permission("manage_users"),
  wrap(async (req, res) => {
    const result = await q(
      `SELECT id,username,display_name,role,status,credits,
              permissions,created_at
       FROM users ORDER BY created_at DESC`
    );

    res.json({ users: result.rows });
  })
);

app.post("/api/staff/users/:id/approve", auth, active, staff,
  permission("manage_users"),
  wrap(async (req, res) => {
    const id = number(req.params.id);

    const result = await q(
      `UPDATE users SET status='active'
       WHERE id=$1 AND status='pending' AND role='student'
       RETURNING id`,
      [id]
    );

    if (!result.rows.length) return fail(res, 404, "Pending student not found.");

    await notify(id, "Your StudentMS account has been approved.");
    await logAction(req.user.id, "user_approved", id);

    res.json({ message: "Student approved." });
  })
);

app.post("/api/staff/users/:id/suspend", auth, active, staff,
  permission("manage_users"),
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const reason = clean(req.body.reason || "Account suspended by staff.", 500);

    if (Number(id) === Number(req.user.id)) {
      return fail(res, 400, "You cannot suspend yourself.");
    }

    const result = await q(
      `UPDATE users SET status='suspended',token_version=token_version+1
       WHERE id=$1 AND role='student'
       RETURNING id`,
      [id]
    );

    if (!result.rows.length) return fail(res, 404, "Student not found.");

    await notify(id, `Your account was suspended. Reason: ${reason}`);
    await logAction(req.user.id, "user_suspended", id, reason);

    res.json({ message: "Student suspended." });
  })
);

app.post("/api/staff/users/:id/reactivate", auth, active, staff,
  permission("manage_users"),
  wrap(async (req, res) => {
    const id = number(req.params.id);

    const result = await q(
      `UPDATE users SET status='active',token_version=token_version+1
       WHERE id=$1 AND role='student' AND status='suspended'
       RETURNING id`,
      [id]
    );

    if (!result.rows.length) return fail(res, 404, "Suspended student not found.");

    await notify(id, "Your StudentMS account has been reactivated.");
    await logAction(req.user.id, "user_reactivated", id);

    res.json({ message: "Student reactivated." });
  })
);

app.post("/api/staff/credits", auth, active, staff,
  permission("manage_credits"),
  wrap(async (req, res) => {
    const userId = number(req.body.userId);
    const amount = number(req.body.amount, 1, 100000);
    const reason = clean(req.body.reason || "Staff credit adjustment.", 200);

    if (!userId || !amount) return fail(res, 400, "Invalid credit adjustment.");

    await transaction(async client => {
      const result = await client.query(
        "SELECT * FROM users WHERE id=$1 FOR UPDATE",
        [userId]
      );

      if (!result.rows.length) {
        throw Object.assign(new Error("User not found."), { status: 404 });
      }

      await client.query(
        "UPDATE users SET credits=credits+$1 WHERE id=$2",
        [amount, userId]
      );

      await client.query(
        `INSERT INTO credit_transactions(from_user_id,to_user_id,amount,reason)
         VALUES(NULL,$1,$2,$3)`,
        [userId, amount, reason]
      );

      await client.query(
        "INSERT INTO notifications(user_id,body) VALUES($1,$2)",
        [userId, `${amount} credits were added to your account. Reason: ${reason}`]
      );
    });

    await logAction(req.user.id, "credits_added", userId, reason);
    res.json({ message: "Credits added." });
  })
);

app.get("/api/staff/activity", auth, active, staff,
  permission("view_activity"),
  wrap(async (req, res) => {
    const result = await q(
      `SELECT a.*,u.username,u.display_name
       FROM activity_log a
       LEFT JOIN users u ON u.id=a.actor_id
       ORDER BY a.created_at DESC LIMIT 300`
    );

    res.json({ activity: result.rows });
  })
);

// --------------------------------------------------
// OWNER ADMIN MANAGEMENT
// --------------------------------------------------

app.post("/api/owner/admins", auth, active, owner,
  wrap(async (req, res) => {
    const userId = number(req.body.userId);

    if (!userId) return fail(res, 400, "Invalid user.");

    const result = await q(
      `UPDATE users SET role='admin',permissions='{}'::jsonb
       WHERE id=$1 AND role='student' AND status='active'
       RETURNING id,username,display_name,role,permissions`,
      [userId]
    );

    if (!result.rows.length) {
      return fail(res, 404, "Active student not found.");
    }

    await logAction(req.user.id, "admin_created", userId);
    res.json({ admin: result.rows[0] });
  })
);

app.put("/api/owner/admins/:id/permissions", auth, active, owner,
  wrap(async (req, res) => {
    const id = number(req.params.id);
    const permissions = req.body.permissions;

    const allowed = [
      "manage_users",
      "manage_products",
      "manage_stock",
      "manage_credits",
      "manage_announcements",
      "view_activity",
      "moderate_reviews",
      "manage_reports"
    ];

    if (!id || !permissions || typeof permissions !== "object" ||
        Array.isArray(permissions)) {
      return fail(res, 400, "Invalid permissions.");
    }

    const safePermissions = {};

    for (const key of allowed) {
      safePermissions[key] = permissions[key] === true;
    }

    const result = await q(
      `UPDATE users SET permissions=$1::jsonb
       WHERE id=$2 AND role='admin'
       RETURNING id,username,display_name,permissions`,
      [JSON.stringify(safePermissions), id]
    );

    if (!result.rows.length) return fail(res, 404, "Admin not found.");

    await logAction(req.user.id, "admin_permissions_updated", id);
    res.json({ admin: result.rows[0] });
  })
);

app.delete("/api/owner/admins/:id", auth, active, owner,
  wrap(async (req, res) => {
    const id = number(req.params.id);

    const result = await q(
      `UPDATE users SET role='student',permissions='{}'::jsonb
       WHERE id=$1 AND role='admin'
       RETURNING id`,
      [id]
    );

    if (!result.rows.length) return fail(res, 404, "Admin not found.");

    await logAction(req.user.id, "admin_removed", id);
    res.json({ message: "Admin privileges removed." });
  })
);

// --------------------------------------------------
// ERROR HANDLING
// --------------------------------------------------

app.use("/api", (req, res) => {
  res.status(404).json({ error: "API endpoint not found." });
});

app.use((err, req, res, next) => {
  console.error("StudentMS error:", err.message);

  if (res.headersSent) return next(err);

  const status = err.status || 500;

  res.status(status).json({
    error: status === 500
      ? "Something went wrong. Please try again."
      : err.message
  });
});

// --------------------------------------------------
// FRONTEND
// --------------------------------------------------

app.get("*", (req, res) => {
  res.sendFile(path.join(publicDir, "index.html"));
});

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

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
