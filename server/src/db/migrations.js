/**
 * AegisRisk AI - Database Schema Migrations & Indexing
 * Creates all enterprise tables with strict relational integrity and fast indices.
 */

const { execute } = require('./database');

const runMigrations = async () => {
  console.log('🔄 Running database migrations...');

  // Users Table
  await execute(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      full_name TEXT NOT NULL,
      merchant_name TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'merchant', -- 'admin', 'risk_officer', 'merchant', 'auditor'
      is_email_verified INTEGER NOT NULL DEFAULT 1,
      email_verification_token TEXT,
      two_factor_secret TEXT,
      is_two_factor_enabled INTEGER NOT NULL DEFAULT 0,
      backup_codes TEXT, -- JSON array of hashed recovery codes
      failed_login_attempts INTEGER NOT NULL DEFAULT 0,
      lockout_until INTEGER NOT NULL DEFAULT 0,
      password_reset_token TEXT,
      password_reset_expires INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
  `);

  // Sessions Table
  await execute(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      refresh_token_hash TEXT NOT NULL,
      ip_address TEXT,
      user_agent TEXT,
      is_revoked INTEGER NOT NULL DEFAULT 0,
      expires_at INTEGER NOT NULL,
      last_active_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // API Keys Table
  await execute(`
    CREATE TABLE IF NOT EXISTS api_keys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      key_name TEXT NOT NULL,
      key_prefix TEXT NOT NULL,
      key_hash TEXT NOT NULL,
      permissions TEXT NOT NULL, -- JSON array e.g. ["risk:read", "risk:write", "dispute:write"]
      rate_limit_rpm INTEGER NOT NULL DEFAULT 600,
      last_used_at INTEGER,
      is_revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // Audit Logs Table
  await execute(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      resource_id TEXT,
      ip_address TEXT,
      status TEXT NOT NULL, -- 'SUCCESS', 'FAILURE', 'BLOCKED'
      details TEXT, -- JSON sanitized
      tamper_hash TEXT NOT NULL, -- SHA256 chain hash for tamper evidence
      created_at INTEGER NOT NULL
    );
  `);

  // Transactions Table
  await execute(`
    CREATE TABLE IF NOT EXISTS transactions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      amount REAL NOT NULL,
      currency TEXT NOT NULL DEFAULT 'INR',
      payment_method TEXT NOT NULL, -- 'upi', 'card', 'netbanking', 'wallet', 'cod'
      customer_id TEXT NOT NULL,
      customer_email TEXT NOT NULL,
      customer_phone TEXT NOT NULL,
      upi_vpa TEXT,
      card_bin TEXT,
      card_last4 TEXT,
      card_network TEXT, -- 'Visa', 'Mastercard', 'RuPay'
      ip_address TEXT NOT NULL,
      device_fingerprint TEXT NOT NULL,
      shipping_pincode TEXT NOT NULL,
      shipping_address TEXT,
      risk_score REAL NOT NULL, -- 0.0 to 100.0
      risk_level TEXT NOT NULL, -- 'SAFE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
      decision TEXT NOT NULL, -- 'ALLOW', 'CHALLENGE_2FA', 'PREPAID_ONLY', 'BLOCK'
      risk_factors TEXT NOT NULL, -- JSON array of SHAP explanations
      status TEXT NOT NULL DEFAULT 'captured', -- 'captured', 'failed', 'refunded', 'disputed', 'blocked'
      is_ground_truth_fraud INTEGER NOT NULL DEFAULT 0,
      is_cod INTEGER NOT NULL DEFAULT 0,
      razorpay_order_id TEXT,
      razorpay_payment_id TEXT,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // Disputes Table (Chargeback Responder Engine)
  await execute(`
    CREATE TABLE IF NOT EXISTS disputes (
      id TEXT PRIMARY KEY,
      transaction_id TEXT NOT NULL,
      user_id TEXT NOT NULL,
      amount REAL NOT NULL,
      currency TEXT NOT NULL DEFAULT 'INR',
      reason_code TEXT NOT NULL, -- '10.4', '4837', '13.1', 'UPI_FRAUD'
      reason_description TEXT NOT NULL,
      network TEXT NOT NULL, -- 'Visa', 'Mastercard', 'RuPay', 'NPCI_UPI'
      phase TEXT NOT NULL DEFAULT 'chargeback', -- 'retrieval', 'chargeback', 'pre_arbitration', 'arbitration'
      status TEXT NOT NULL DEFAULT 'open', -- 'open', 'under_review', 'submitted', 'won', 'lost'
      due_by INTEGER NOT NULL,
      win_probability REAL NOT NULL DEFAULT 0.5, -- 0.0 to 1.0
      evidence_status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'compiled', 'submitted'
      dossier_data TEXT, -- JSON structured evidence package & representment letter
      submitted_at INTEGER,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (transaction_id) REFERENCES transactions(id) ON DELETE CASCADE,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // RTO Orders Table (Return-to-Origin Scorer Engine)
  await execute(`
    CREATE TABLE IF NOT EXISTS rto_orders (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      order_amount REAL NOT NULL,
      customer_name TEXT NOT NULL,
      customer_phone TEXT NOT NULL,
      customer_email TEXT NOT NULL,
      delivery_pincode TEXT NOT NULL,
      delivery_city TEXT NOT NULL,
      delivery_state TEXT NOT NULL,
      address_line TEXT NOT NULL,
      payment_type TEXT NOT NULL, -- 'COD', 'PREPAID'
      rto_risk_score REAL NOT NULL, -- 0.0 to 100.0
      rto_risk_category TEXT NOT NULL, -- 'SAFE', 'MODERATE', 'HIGH', 'EXTREME'
      recommended_action TEXT NOT NULL, -- 'APPROVE_COD', 'NUDGE_PREPAID_DISCOUNT', 'REQUIRE_WHATSAPP_OTP', 'BLOCK_COD'
      courier_partner TEXT NOT NULL DEFAULT 'Delhivery',
      delivery_status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'in_transit', 'delivered', 'rto_initiated', 'rto_delivered'
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // Fraud Rules & Circuit Breakers Table
  await execute(`
    CREATE TABLE IF NOT EXISTS fraud_rules (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      name TEXT NOT NULL,
      description TEXT,
      condition_dsl TEXT NOT NULL,
      action TEXT NOT NULL, -- 'BLOCK', 'CHALLENGE_2FA', 'REQUIRE_PREPAID', 'FLAG'
      priority INTEGER NOT NULL DEFAULT 10,
      is_active INTEGER NOT NULL DEFAULT 1,
      trigger_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // Syndicate Graph Intelligence Nodes Table
  await execute(`
    CREATE TABLE IF NOT EXISTS syndicate_nodes (
      id TEXT PRIMARY KEY,
      label TEXT NOT NULL,
      type TEXT NOT NULL, -- 'device', 'ip', 'vpa', 'email_domain', 'card_bin', 'merchant'
      risk_score REAL NOT NULL,
      cluster_id TEXT NOT NULL,
      metadata TEXT, -- JSON
      created_at INTEGER NOT NULL
    );
  `);

  // Syndicate Graph Intelligence Edges Table
  await execute(`
    CREATE TABLE IF NOT EXISTS syndicate_edges (
      id TEXT PRIMARY KEY,
      source TEXT NOT NULL,
      target TEXT NOT NULL,
      relation TEXT NOT NULL, -- 'USED_SAME_DEVICE', 'SHARED_VPA', 'SAME_IP_SUBNET', 'CROSS_MERCHANT_ATTACK'
      weight REAL NOT NULL DEFAULT 1.0,
      cluster_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      FOREIGN KEY (source) REFERENCES syndicate_nodes(id) ON DELETE CASCADE,
      FOREIGN KEY (target) REFERENCES syndicate_nodes(id) ON DELETE CASCADE
    );
  `);

  // Idempotency Keys Table
  await execute(`
    CREATE TABLE IF NOT EXISTS idempotency_keys (
      key TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      request_hash TEXT NOT NULL,
      response_status INTEGER NOT NULL,
      response_body TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);

  // Indexes for high-speed indexing & audit
  console.log('⚡ Creating database indexes for sub-millisecond query execution...');
  await execute('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);');
  await execute('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id, is_revoked);');
  await execute('CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash, is_revoked);');
  await execute('CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);');
  await execute('CREATE INDEX IF NOT EXISTS idx_txn_user_created ON transactions(user_id, created_at DESC);');
  await execute('CREATE INDEX IF NOT EXISTS idx_txn_device ON transactions(device_fingerprint);');
  await execute('CREATE INDEX IF NOT EXISTS idx_txn_ip ON transactions(ip_address);');
  await execute('CREATE INDEX IF NOT EXISTS idx_txn_vpa ON transactions(upi_vpa);');
  await execute('CREATE INDEX IF NOT EXISTS idx_txn_pincode ON transactions(shipping_pincode);');
  await execute('CREATE INDEX IF NOT EXISTS idx_txn_risk ON transactions(risk_score);');
  await execute('CREATE INDEX IF NOT EXISTS idx_disputes_txn ON disputes(transaction_id);');
  await execute('CREATE INDEX IF NOT EXISTS idx_disputes_user ON disputes(user_id, status);');
  await execute('CREATE INDEX IF NOT EXISTS idx_rto_pincode ON rto_orders(delivery_pincode);');
  await execute('CREATE INDEX IF NOT EXISTS idx_rto_user ON rto_orders(user_id, delivery_status);');
  await execute('CREATE INDEX IF NOT EXISTS idx_rules_user ON fraud_rules(user_id, is_active);');
  await execute('CREATE INDEX IF NOT EXISTS idx_syndicate_cluster ON syndicate_nodes(cluster_id);');
  await execute('CREATE INDEX IF NOT EXISTS idx_idempotency_exp ON idempotency_keys(expires_at);');

  console.log('✅ Database schema and indexes initialized successfully.');
};

module.exports = { runMigrations };
