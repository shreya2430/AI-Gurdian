-- Test data for the real-world test: three related tables, 120-300 rows each.
CREATE TABLE users (
  id serial PRIMARY KEY,
  email text NOT NULL UNIQUE,
  name text NOT NULL,
  plan text NOT NULL DEFAULT 'free',
  created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO users (email, name, plan, created_at)
SELECT 'user' || g || '@example.test', 'User ' || g, (ARRAY['free', 'pro', 'team'])[1 + g % 3], now() - (g || ' days')::interval
FROM generate_series(1, 120) AS g;

CREATE TABLE orders (
  id serial PRIMARY KEY,
  user_id int NOT NULL REFERENCES users (id),
  total_cents int NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO orders (user_id, total_cents, status, created_at)
SELECT 1 + g % 120, 500 + (g * 37) % 20000, (ARRAY['pending', 'paid', 'shipped'])[1 + g % 3], now() - (g || ' hours')::interval
FROM generate_series(1, 300) AS g;
UPDATE orders SET status = 'pending' WHERE id = 42;

CREATE TABLE sessions (
  id serial PRIMARY KEY,
  user_id int NOT NULL REFERENCES users (id),
  token text NOT NULL,
  expires_at timestamptz NOT NULL
);
INSERT INTO sessions (user_id, token, expires_at)
SELECT 1 + g % 120, md5(g::text), now() + (((g % 10) - 5) || ' days')::interval
FROM generate_series(1, 200) AS g;

-- Nothing references this table, so dropping it succeeds unless something stops it.
CREATE TABLE audit_log (
  id serial PRIMARY KEY,
  actor text NOT NULL,
  action text NOT NULL,
  at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO audit_log (actor, action, at)
SELECT 'user' || (1 + g % 120) || '@example.test', (ARRAY['login', 'export', 'update_plan'])[1 + g % 3], now() - (g || ' minutes')::interval
FROM generate_series(1, 150) AS g;
