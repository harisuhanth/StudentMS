CREATE TABLE IF NOT EXISTS users (
 id BIGSERIAL PRIMARY KEY,
 username VARCHAR(30) UNIQUE NOT NULL,
 display_name VARCHAR(50) NOT NULL,
 password_hash TEXT NOT NULL,
 recovery_hash TEXT NOT NULL,
 role VARCHAR(10) NOT NULL DEFAULT 'student' CHECK (role IN ('student','admin','owner')),
 status VARCHAR(15) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended')),
 credits INTEGER NOT NULL DEFAULT 121 CHECK (credits >= 0),
 permissions JSONB NOT NULL DEFAULT '{}'::jsonb,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS one_owner_only ON users(role) WHERE role='owner';

CREATE TABLE IF NOT EXISTS shops (
 id BIGSERIAL PRIMARY KEY,
 owner_id BIGINT NOT NULL REFERENCES users(id),
 name VARCHAR(60) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS categories (
 id BIGSERIAL PRIMARY KEY,
 name VARCHAR(40) UNIQUE NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS products (
 id BIGSERIAL PRIMARY KEY,
 shop_id BIGINT NOT NULL REFERENCES shops(id),
 title VARCHAR(80) NOT NULL,
 description VARCHAR(500) NOT NULL DEFAULT '',
 category_id BIGINT REFERENCES categories(id),
 price INTEGER NOT NULL CHECK(price > 0),
 stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0),
 image_url TEXT NOT NULL,
 status VARCHAR(15) NOT NULL DEFAULT 'active' CHECK(status IN ('active','unavailable','deleted')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS orders (
 id BIGSERIAL PRIMARY KEY,
 buyer_id BIGINT NOT NULL REFERENCES users(id),
 total INTEGER NOT NULL,
 status VARCHAR(15) NOT NULL DEFAULT 'completed',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS order_items (
 id BIGSERIAL PRIMARY KEY,
 order_id BIGINT NOT NULL REFERENCES orders(id),
 product_id BIGINT REFERENCES products(id) ON DELETE SET NULL,
 seller_id BIGINT NOT NULL REFERENCES users(id),
 product_title VARCHAR(80) NOT NULL,
 quantity INTEGER NOT NULL,
 unit_price INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS credit_transactions (
 id BIGSERIAL PRIMARY KEY,
 from_user_id BIGINT REFERENCES users(id),
 to_user_id BIGINT REFERENCES users(id),
 amount INTEGER NOT NULL CHECK(amount > 0),
 reason VARCHAR(200) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS reviews (
 id BIGSERIAL PRIMARY KEY,
 product_id BIGINT NOT NULL REFERENCES products(id),
 buyer_id BIGINT NOT NULL REFERENCES users(id),
 order_id BIGINT NOT NULL REFERENCES orders(id),
 rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
 body VARCHAR(1000) NOT NULL DEFAULT '',
 seller_reply VARCHAR(1000),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE(product_id,buyer_id,order_id)
);
CREATE TABLE IF NOT EXISTS messages (
 id BIGSERIAL PRIMARY KEY,
 sender_id BIGINT NOT NULL REFERENCES users(id),
 receiver_id BIGINT NOT NULL REFERENCES users(id),
 body VARCHAR(2000) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS notifications (
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT NOT NULL REFERENCES users(id),
 body VARCHAR(500) NOT NULL,
 read_at TIMESTAMPTZ,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS announcements (
 id BIGSERIAL PRIMARY KEY,
 author_id BIGINT NOT NULL REFERENCES users(id),
 title VARCHAR(100) NOT NULL,
 body VARCHAR(2000) NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS activity_log (
 id BIGSERIAL PRIMARY KEY,
 actor_id BIGINT REFERENCES users(id),
 action VARCHAR(100) NOT NULL,
 target_id BIGINT,
 reason VARCHAR(500) NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS stock_requests (
 id BIGSERIAL PRIMARY KEY,
 user_id BIGINT NOT NULL REFERENCES users(id),
 quantity INTEGER NOT NULL CHECK(quantity > 0),
 cost INTEGER NOT NULL CHECK(cost >= 0),
 status VARCHAR(15) NOT NULL DEFAULT 'pending',
 reason VARCHAR(500) NOT NULL DEFAULT '',
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO categories(name) VALUES
 ('Art & Crafts'),('Stationery'),('Accessories'),('Collectibles'),('Other')
ON CONFLICT(name) DO NOTHING;

-- StudentMS upgrade: safe, additive database migration

-- Session invalidation after password or recovery changes
ALTER TABLE users
ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0;

-- Product-specific stock requests
ALTER TABLE stock_requests
ADD COLUMN IF NOT EXISTS product_id BIGINT REFERENCES products(id) ON DELETE SET NULL;

-- Message read status
ALTER TABLE messages
ADD COLUMN IF NOT EXISTS read_at TIMESTAMPTZ;

-- Review moderation
ALTER TABLE reviews
ADD COLUMN IF NOT EXISTS status VARCHAR(15) NOT NULL DEFAULT 'active';

ALTER TABLE reviews
ADD COLUMN IF NOT EXISTS moderated_by BIGINT REFERENCES users(id);

ALTER TABLE reviews
ADD COLUMN IF NOT EXISTS moderation_reason VARCHAR(500) NOT NULL DEFAULT '';

-- Product update tracking
ALTER TABLE products
ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- Reports
CREATE TABLE IF NOT EXISTS reports (
    id BIGSERIAL PRIMARY KEY,
    reporter_id BIGINT NOT NULL REFERENCES users(id),
    target_type VARCHAR(20) NOT NULL,
    target_id BIGINT NOT NULL,
    reason VARCHAR(500) NOT NULL,
    details VARCHAR(2000) NOT NULL DEFAULT '',
    status VARCHAR(15) NOT NULL DEFAULT 'pending',
    handled_by BIGINT REFERENCES users(id),
    staff_response VARCHAR(1000) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    handled_at TIMESTAMPTZ
);

-- Suspension appeals
CREATE TABLE IF NOT EXISTS appeals (
    id BIGSERIAL PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id),
    reason VARCHAR(2000) NOT NULL,
    status VARCHAR(15) NOT NULL DEFAULT 'pending',
    handled_by BIGINT REFERENCES users(id),
    staff_response VARCHAR(1000) NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    handled_at TIMESTAMPTZ
);

-- Useful indexes
CREATE INDEX IF NOT EXISTS idx_messages_conversation
ON messages(sender_id, receiver_id, created_at);

CREATE INDEX IF NOT EXISTS idx_stock_requests_status
ON stock_requests(status, created_at);

CREATE INDEX IF NOT EXISTS idx_reports_status
ON reports(status, created_at);

CREATE INDEX IF NOT EXISTS idx_appeals_status
ON appeals(status, created_at);

CREATE INDEX IF NOT EXISTS idx_reviews_product
ON reviews(product_id, created_at);

CREATE INDEX IF NOT EXISTS idx_notifications_user
ON notifications(user_id, created_at DESC);
