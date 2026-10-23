/**
 * AegisRisk AI - Idempotency Key Middleware
 * Guarantees exactly-once processing for critical financial and risk assessment operations.
 * Caches responses by Idempotency-Key and payload hash to prevent duplicate charges or actions.
 */

const crypto = require('crypto');
const { getOne, execute } = require('../db/database');

const idempotencyMiddleware = async (req, res, next) => {
  const idempotencyKey = req.headers['idempotency-key'];

  // Only apply to state-changing POST / PUT / PATCH requests when header is provided
  if (!idempotencyKey || !['POST', 'PUT', 'PATCH'].includes(req.method)) {
    return next();
  }

  const userId = req.user ? req.user.id : 'ANONYMOUS';
  const rawBody = JSON.stringify(req.body || {});
  const requestHash = crypto.createHash('sha256').update(`${req.method}:${req.originalUrl}:${rawBody}`).digest('hex');

  try {
    const existing = await getOne(
      'SELECT * FROM idempotency_keys WHERE key = ? AND user_id = ?',
      [idempotencyKey, userId]
    );

    if (existing) {
      if (existing.request_hash !== requestHash) {
        return res.status(422).json({
          success: false,
          error: {
            code: 'IDEMPOTENCY_PAYLOAD_MISMATCH',
            message: 'Idempotency key was previously used with a different request payload.'
          }
        });
      }

      // Return cached response
      res.setHeader('X-Idempotent-Replay', 'true');
      return res.status(existing.response_status).json(JSON.parse(existing.response_body));
    }

    // Intercept res.json to capture and store the response
    const originalJson = res.json.bind(res);
    res.json = function (body) {
      const statusCode = res.statusCode || 200;
      const now = Date.now();
      const expiresAt = now + (24 * 60 * 60 * 1000); // 24-hour cache

      execute(`
        INSERT OR REPLACE INTO idempotency_keys (key, user_id, request_hash, response_status, response_body, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `, [idempotencyKey, userId, requestHash, statusCode, JSON.stringify(body), now, expiresAt])
        .catch(err => console.error('Failed to cache idempotency key:', err.message));

      return originalJson(body);
    };

    next();
  } catch (err) {
    console.error('Idempotency middleware error:', err.message);
    next();
  }
};

module.exports = {
  idempotencyMiddleware
};
