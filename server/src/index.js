/**
 * AegisRisk AI - Server Entry Point
 * Enterprise AI Risk Manager & Fraud Defense Platform for Razorpay / Indian BFSI
 */

const express = require('express');
const path = require('path');
const cookieParser = require('cookie-parser');
const { config } = require('./config/env');
const { corsMiddleware, helmetMiddleware } = require('./middleware/security');
const { csrfProtection } = require('./middleware/csrf');
const { rateLimiter } = require('./middleware/rateLimiter');
const { errorHandler, notFoundHandler } = require('./middleware/errorHandler');
const { runMigrations } = require('./db/migrations');
const { db } = require('./db/database');

// Import Route Handlers
const authRoutes = require('./routes/auth.routes');
const riskRoutes = require('./routes/risk.routes');
const disputesRoutes = require('./routes/disputes.routes');
const rtoRoutes = require('./routes/rto.routes');
const velocityRoutes = require('./routes/velocity.routes');
const syndicateRoutes = require('./routes/syndicate.routes');
const benchmarksRoutes = require('./routes/benchmarks.routes');
const webhooksRoutes = require('./routes/webhooks.routes');
const simulatorRoutes = require('./routes/simulator.routes');
const adminRoutes = require('./routes/admin.routes');

const app = express();

// Trust proxy in production for accurate IP rate limiting behind reverse proxies (Nginx/Cloudflare)
app.set('trust proxy', 1);

// Security & Header Middlewares
app.use(helmetMiddleware);
app.use(corsMiddleware);
app.use(cookieParser(config.COOKIE_SECRET));

// Parse JSON and Raw Body for Webhooks (HMAC verification)
app.use(express.json({
  limit: '2mb',
  verify: (req, res, buf) => {
    req.rawBody = buf.toString('utf8');
  }
}));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

// Global Rate Limiter & CSRF
app.use('/api/', rateLimiter.apiLimiter());
app.use(csrfProtection);

// Serve static frontend assets
app.use(express.static(path.resolve(process.cwd(), 'public'), {
  maxAge: config.NODE_ENV === 'production' ? '1d' : 0,
  etag: true
}));

// API v1 Routes
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/risk', riskRoutes);
app.use('/api/v1/disputes', disputesRoutes);
app.use('/api/v1/rto', rtoRoutes);
app.use('/api/v1/velocity', velocityRoutes);
app.use('/api/v1', velocityRoutes); // alias for /api/v1/rules
app.use('/api/v1/syndicates', syndicateRoutes);
app.use('/api/v1/benchmarks', benchmarksRoutes);
app.use('/api/v1/webhooks', webhooksRoutes);
app.use('/api/v1/simulator', simulatorRoutes);
app.use('/api/v1', adminRoutes);

// Fallback to index.html for SPA client-side routing
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) {
    return next();
  }
  res.sendFile(path.resolve(process.cwd(), 'public/index.html'));
});

// Centralized 404 & Error Handlers
app.use(notFoundHandler);
app.use(errorHandler);

// Start Server & Initialize Database
const startServer = async () => {
  try {
    await runMigrations();
    
    const server = app.listen(config.PORT, config.HOST, () => {
      console.log(`
================================================================================
🛡️  AEGISRISK AI - ENTERPRISE FRAUD DEFENSE & RISK MANAGER
================================================================================
🚀 Server Listening on: http://${config.HOST}:${config.PORT}
📊 Threat Operations Center: ${config.APP_BASE_URL}
📚 API Documentation: ${config.API_BASE_URL}
🔒 Security Posture: BANK-GRADE (CSP, HSTS, 2FA, RBAC, HMAC Webhooks, IDOR Defense)
🧠 AI Risk Engines: 
   1. DefendAI (Chargeback Auto-Responder)
   2. ReturnGuard (RTO & Wardrobe Abuse Scorer)
   3. SpikeShield (Velocity & BIN Botnet Sentinel)
   4. RingHunter (Graph Syndicate Intelligence)
   5. The Bar (Honest Precision/Recall & Net Profit Optimizer)
================================================================================
      `);
    });

    // Graceful Shutdown
    const shutdown = () => {
      console.log('🛑 Received termination signal. Shutting down gracefully...');
      server.close(() => {
        db.close((err) => {
          if (err) console.error('Error closing SQLite DB:', err.message);
          console.log('✅ SQLite database connection closed cleanly.');
          process.exit(0);
        });
      });
    };

    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);

    return server;
  } catch (err) {
    console.error('❌ FATAL: Server failed to start:', err);
    process.exit(1);
  }
};

if (require.main === module) {
  startServer();
}

module.exports = { app, startServer };
