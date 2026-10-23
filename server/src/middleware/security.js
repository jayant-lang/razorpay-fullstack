/**
 * AegisRisk AI - Security Middlewares
 * Implements bank-grade HTTP headers, strict Content Security Policy (CSP),
 * HSTS, XSS protection, MIME sniffing prevention, Clickjacking defense, and CORS.
 */

const helmet = require('helmet');
const cors = require('cors');
const { config } = require('../config/env');

const corsOptions = {
  origin: (origin, callback) => {
    // Allow local development and same-origin requests
    if (!origin || origin === config.APP_BASE_URL || origin.startsWith('http://localhost') || origin.startsWith('http://127.0.0.1')) {
      return callback(null, true);
    }
    // In production, restrict strictly to whitelist
    if (config.NODE_ENV === 'production') {
      return callback(new Error('CORS policy violation: Unauthorized origin'));
    }
    return callback(null, true);
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'X-CSRF-Token',
    'Idempotency-Key',
    'X-Razorpay-Signature',
    'X-API-Key',
    'X-Requested-With'
  ],
  exposedHeaders: ['X-RateLimit-Limit', 'X-RateLimit-Remaining', 'X-RateLimit-Reset']
};

const helmetMiddleware = helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "blob:", "https://*"],
      connectSrc: ["'self'", config.API_BASE_URL, "https://api.razorpay.com"],
      frameSrc: ["'none'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: config.NODE_ENV === 'production' ? [] : null
    }
  },
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: { policy: 'cross-origin' },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  },
  frameguard: { action: 'deny' },
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  dnsPrefetchControl: { allow: false }
});

module.exports = {
  corsMiddleware: cors(corsOptions),
  helmetMiddleware
};
