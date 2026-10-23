/**
 * AegisRisk AI - Environment Configuration & Security Validator
 * Enforces strict typing, length constraints, and production security rules.
 */

const { z } = require('zod');
const dotenv = require('dotenv');
const path = require('path');

dotenv.config({ path: path.resolve(process.cwd(), '.env') });

const envSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().min(1000).max(65535).default(3000),
  HOST: z.string().default('0.0.0.0'),
  APP_BASE_URL: z.string().url().default('http://localhost:3000'),
  API_BASE_URL: z.string().default('http://localhost:3000/api/v1'),
  
  JWT_SECRET: z.string().min(32, 'JWT_SECRET must be at least 32 characters for 256-bit cryptographic strength'),
  JWT_EXPIRES_IN: z.string().default('1h'),
  JWT_REFRESH_SECRET: z.string().min(32, 'JWT_REFRESH_SECRET must be at least 32 characters'),
  JWT_REFRESH_EXPIRES_IN: z.string().default('7d'),
  COOKIE_SECRET: z.string().min(32, 'COOKIE_SECRET must be at least 32 characters'),
  SESSION_SECRET: z.string().min(32, 'SESSION_SECRET must be at least 32 characters'),

  RAZORPAY_KEY_ID: z.string().default('rzp_test_aegis_mock_key_id'),
  RAZORPAY_KEY_SECRET: z.string().default('rzp_test_secret_for_webhook_signature_verification_demo'),
  RAZORPAY_WEBHOOK_SECRET: z.string().min(16, 'RAZORPAY_WEBHOOK_SECRET must be configured for signature validation').default('webhook_secret_hmac_sha256_verification_key_32c'),

  GEMINI_API_KEY: z.string().optional().default(''),

  DB_FILE_PATH: z.string().default('./server/data/aegisrisk.sqlite'),

  RATE_LIMIT_WINDOW_MS: z.coerce.number().default(900000),
  RATE_LIMIT_MAX_REQUESTS: z.coerce.number().default(200),
  AUTH_RATE_LIMIT_MAX: z.coerce.number().default(10),
  AUTH_LOCKOUT_DURATION_MS: z.coerce.number().default(900000),

  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),
  ENABLE_AUDIT_LOGGING: z.preprocess((val) => val === 'true' || val === true, z.boolean().default(true)),
  PROMETHEUS_METRICS_ENABLED: z.preprocess((val) => val === 'true' || val === true, z.boolean().default(true)),
});

const parseEnv = () => {
  const result = envSchema.safeParse(process.env);
  if (!result.success) {
    console.error('❌ FATAL: Invalid environment configuration:');
    result.error.errors.forEach((err) => {
      console.error(`  - ${err.path.join('.')}: ${err.message}`);
    });
    if (process.env.NODE_ENV === 'production') {
      process.exit(1);
    }
  }
  return result.data || process.env;
};

const config = parseEnv();

module.exports = { config };
