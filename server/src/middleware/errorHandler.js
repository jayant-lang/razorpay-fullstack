/**
 * AegisRisk AI - Centralized Error Handler Middleware
 * Sanitizes production errors, hides internal stack traces, and logs structured security events.
 */

const { config } = require('../config/env');
const { AuditLogger } = require('../services/auditLogger');

const errorHandler = (err, req, res, next) => {
  const statusCode = err.status || err.statusCode || 500;
  const isProd = config.NODE_ENV === 'production';

  // Log error details securely
  console.error(`❌ [${new Date().toISOString()}] ${req.method} ${req.originalUrl} - Error:`, err.message);
  if (!isProd && err.stack) {
    console.error(err.stack);
  }

  // Audit log server errors
  if (statusCode >= 500) {
    AuditLogger.log({
      user_id: req.user ? req.user.id : 'ANONYMOUS',
      action: 'INTERNAL_SERVER_ERROR',
      resource: req.originalUrl,
      ip_address: req.ip || '127.0.0.1',
      status: 'FAILURE',
      details: {
        error_message: err.message,
        method: req.method,
        status_code: statusCode
      }
    }).catch(() => {});
  }

  // Format sanitized error response
  res.status(statusCode).json({
    success: false,
    error: {
      code: err.code || (statusCode === 404 ? 'NOT_FOUND' : 'INTERNAL_SERVER_ERROR'),
      message: (isProd && statusCode >= 500) ? 'An internal error occurred. Our security operations team has been notified.' : err.message,
      ...(isProd ? {} : { stack: err.stack })
    }
  });
};

const notFoundHandler = (req, res) => {
  res.status(404).json({
    success: false,
    error: {
      code: 'ROUTE_NOT_FOUND',
      message: `The requested endpoint ${req.method} ${req.originalUrl} does not exist.`
    }
  });
};

module.exports = {
  errorHandler,
  notFoundHandler
};
