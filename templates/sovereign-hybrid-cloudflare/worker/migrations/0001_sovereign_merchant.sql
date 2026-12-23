-- Sovereign Hybrid Merchant D1 Schema (v1.0.2)
-- Strongly consistent storage for Stripe webhooks, Sign in with .xlm challenges,
-- WebAuthn Passkeys, single-use checkout nullifiers, and async SODAX Cron reconciliation.

CREATE TABLE IF NOT EXISTS processed_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL DEFAULT '',
  received_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_challenges (
  id TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_passkeys (
  credential_id TEXT PRIMARY KEY,
  domain TEXT NOT NULL,
  owner_address TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '',
  alg INTEGER NOT NULL DEFAULT -7,
  public_key_jwk TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  transports_json TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS checkout_nullifiers (
  nullifier_key TEXT PRIMARY KEY,
  order_id TEXT NOT NULL DEFAULT '',
  claimed_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orders (
  order_id TEXT PRIMARY KEY,
  channel TEXT NOT NULL DEFAULT 'crypto',
  status TEXT NOT NULL DEFAULT 'CREATED',
  asset TEXT NOT NULL DEFAULT 'USDC',
  amount_stroops TEXT NOT NULL DEFAULT '0',
  expected_amount TEXT NOT NULL DEFAULT '0',
  merchant_domain TEXT NOT NULL DEFAULT '',
  merchant_address TEXT NOT NULL DEFAULT '',
  tx_hash TEXT NOT NULL DEFAULT '',
  intent_hash TEXT NOT NULL DEFAULT '',
  payer_address TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  paid_at INTEGER
);

CREATE TABLE IF NOT EXISTS pending_crypto_orders (
  order_id TEXT PRIMARY KEY,
  order_ref TEXT NOT NULL,
  expected_asset TEXT NOT NULL,
  expected_amount_stroops TEXT NOT NULL,
  expected_amount TEXT NOT NULL,
  merchant_domain TEXT NOT NULL,
  merchant_address TEXT NOT NULL DEFAULT '',
  hub_address TEXT NOT NULL DEFAULT '',
  intent_hash TEXT NOT NULL DEFAULT '',
  src_tx_hash TEXT NOT NULL DEFAULT '',
  src_chain TEXT NOT NULL DEFAULT '',
  session_token TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING_SETTLEMENT',
  dst_tx_hash TEXT NOT NULL DEFAULT '',
  payer_address TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  deadline_at INTEGER NOT NULL,
  settled_at INTEGER,
  last_checked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_auth_challenges_expires
  ON auth_challenges (expires_at);

CREATE INDEX IF NOT EXISTS idx_admin_passkeys_domain_owner
  ON admin_passkeys (domain, owner_address);

CREATE INDEX IF NOT EXISTS idx_orders_status_created
  ON orders (status, created_at);

CREATE INDEX IF NOT EXISTS idx_pending_crypto_status_deadline
  ON pending_crypto_orders (status, deadline_at, last_checked_at);
