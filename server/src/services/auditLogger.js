/**
 * AegisRisk AI - Tamper-Evident Audit Logging Service
 * Records structured security and administrative events with chained SHA-256 integrity hashes
 * and automatic PII / credential redaction.
 */

const crypto = require('crypto');
const { execute, getOne } = require('../db/database');

// Sensitive keys to scrub from all logs
const SENSITIVE_KEYS = new Set([
  'password', 'password_hash', 'token', 'access_token', 'refresh_token',
  'two_factor_secret', 'secret', 'jwt_secret', 'key_hash', 'cvv', 'card_number',
  'api_key', 'razorpay_key_secret', 'razorpay_webhook_secret'
]);

/**
 * Deeply scrubs sensitive fields from objects
 */
const redactSensitiveData = (obj) => {
  if (!obj || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) return obj.map(redactSensitiveData);

  const clean = {};
  for (const [key, value] of Object.entries(obj)) {
    if (SENSITIVE_KEYS.has(key.toLowerCase())) {
      clean[key] = '[REDACTED_BY_AEGIS_SECURITY]';
    } else if (typeof value === 'object' && value !== null) {
      clean[key] = redactSensitiveData(value);
    } else {
      clean[key] = value;
    }
  }
  return clean;
};

class AuditLogger {
  /**
   * Logs an audited security/admin event
   */
  static async log(event) {
    const {
      user_id = 'SYSTEM',
      action,
      resource,
      resource_id = null,
      ip_address = '127.0.0.1',
      status = 'SUCCESS',
      details = {}
    } = event;

    const cleanDetails = redactSensitiveData(details);
    const detailsJson = JSON.stringify(cleanDetails);
    const now = Date.now();
    const eventId = `audit_${crypto.randomBytes(8).toString('hex')}`;

    try {
      // Get last audit hash to maintain tamper-evident blockchain-like chain
      const lastLog = await getOne('SELECT tamper_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1');
      const prevHash = lastLog ? lastLog.tamper_hash : '0000000000000000000000000000000000000000000000000000000000000000';

      const tamperHash = crypto
        .createHash('sha256')
        .update(`${prevHash}:${eventId}:${user_id}:${action}:${status}:${detailsJson}:${now}`)
        .digest('hex');

      await execute(`
        INSERT INTO audit_logs (id, user_id, action, resource, resource_id, ip_address, status, details, tamper_hash, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, [eventId, user_id, action, resource, resource_id, ip_address, status, detailsJson, tamperHash, now]);

      return { eventId, tamperHash };
    } catch (err) {
      console.error('❌ Failed to write audit log:', err.message);
      return null;
    }
  }

  /**
   * Verifies the cryptographic chain of audit logs to ensure zero tampering
   */
  static async verifyAuditIntegrity() {
    const { query } = require('../db/database');
    const logs = await query('SELECT * FROM audit_logs ORDER BY rowid ASC');
    let prevHash = '0000000000000000000000000000000000000000000000000000000000000000';

    for (let i = 0; i < logs.length; i++) {
      const log = logs[i];
      const expectedHash = crypto
        .createHash('sha256')
        .update(`${prevHash}:${log.id}:${log.user_id}:${log.action}:${log.status}:${log.details}:${log.created_at}`)
        .digest('hex');

      if (expectedHash !== log.tamper_hash) {
        return {
          is_valid: false,
          compromised_log_id: log.id,
          tampered_at_index: i
        };
      }
      prevHash = log.tamper_hash;
    }

    return {
      is_valid: true,
      verified_records_count: logs.length
    };
  }
}

module.exports = {
  AuditLogger,
  redactSensitiveData
};
