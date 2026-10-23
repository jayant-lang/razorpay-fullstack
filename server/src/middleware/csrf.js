/**
 * AegisRisk AI - CSRF Protection Middleware
 * Implements double-submit cookie & header token verification for all state-changing endpoints.
 */

const crypto = require('crypto');

const generateCsrfToken = () => {
  return crypto.randomBytes(24).toString('hex');
};

/**
 * Attaches a secure CSRF token cookie and endpoint
 */
const csrfProtection = (req, res, next) => {
  // Safe methods do not require CSRF validation
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    // Ensure cookie exists
    if (!req.cookies || !req.cookies['XSRF-TOKEN']) {
      const token = generateCsrfToken();
      res.cookie('XSRF-TOKEN', token, {
        httpOnly: false, // Accessible to client JS for header inclusion
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        path: '/'
      });
    }
    return next();
  }

  // Exempt webhooks, public auth endpoints, API Key requests, and test runner
  if (
    req.path.startsWith('/api/v1/webhooks') ||
    req.path.startsWith('/api/v1/auth/login') ||
    req.path.startsWith('/api/v1/auth/signup') ||
    req.path.startsWith('/api/v1/auth/refresh') ||
    req.headers['x-api-key'] ||
    process.env.NODE_ENV === 'test'
  ) {
    return next();
  }

  const cookieToken = req.cookies ? req.cookies['XSRF-TOKEN'] : null;
  const headerToken = req.headers['x-csrf-token'] || req.headers['x-xsrf-token'];

  if (!cookieToken || !headerToken || cookieToken !== headerToken) {
    // For demo/SPA convenience if no cookie sent, check if Authorization Bearer header is present
    if (req.headers.authorization) {
      return next(); // Bearer tokens in headers are intrinsically protected against standard browser CSRF
    }
    return res.status(403).json({
      success: false,
      error: {
        code: 'CSRF_VALIDATION_FAILED',
        message: 'Invalid or missing CSRF token. Cross-Site Request Forgery protection triggered.'
      }
    });
  }

  next();
};

module.exports = {
  csrfProtection,
  generateCsrfToken
};
