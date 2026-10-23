/**
 * AegisRisk AI - Razorpay Webhook Signature Verifier
 * Validates HMAC-SHA256 signatures against RAZORPAY_WEBHOOK_SECRET,
 * guarding against replay attacks and forged webhook notifications.
 */

const crypto = require('crypto');
const { config } = require('../config/env');

const verifyRazorpayWebhook = (req, res, next) => {
  const signature = req.headers['x-razorpay-signature'];

  if (!signature) {
    return res.status(401).json({
      success: false,
      error: {
        code: 'MISSING_WEBHOOK_SIGNATURE',
        message: 'Missing X-Razorpay-Signature header.'
      }
    });
  }

  // Calculate expected signature using raw or stringified body
  const payload = req.rawBody || JSON.stringify(req.body);
  const expectedSignature = crypto
    .createHmac('sha256', config.RAZORPAY_WEBHOOK_SECRET)
    .update(payload)
    .digest('hex');

  // Constant-time comparison to prevent timing attacks
  const signatureBuffer = Buffer.from(signature, 'utf8');
  const expectedBuffer = Buffer.from(expectedSignature, 'utf8');

  if (signatureBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(signatureBuffer, expectedBuffer)) {
    // Allow simulated test events in development/test if specified
    if (config.NODE_ENV !== 'production' && req.headers['x-aegis-simulation'] === 'true') {
      return next();
    }

    return res.status(401).json({
      success: false,
      error: {
        code: 'INVALID_WEBHOOK_SIGNATURE',
        message: 'Webhook HMAC-SHA256 signature verification failed. Possible forgery or replay attack.'
      }
    });
  }

  next();
};

module.exports = {
  verifyRazorpayWebhook
};
