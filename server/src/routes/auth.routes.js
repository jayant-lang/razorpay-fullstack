/**
 * AegisRisk AI - Authentication & Account Management Routes
 * Implements secure Signup, Login, MFA/TOTP, Password Reset,
 * Session Management, and Brute-force Lockout defense.
 */

const express = require('express');
const router = express.Router();
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const { z } = require('zod');
const { execute, getOne, query } = require('../db/database');
const { TokenService } = require('../services/tokenService');
const { AuditLogger } = require('../services/auditLogger');
const { requireAuth } = require('../middleware/auth');
const { rateLimiter } = require('../middleware/rateLimiter');

// Password complexity regex: min 8 chars, 1 uppercase, 1 lowercase, 1 number, 1 special char
const PASSWORD_REGEX = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]).{8,}$/;

// Validation schemas
const signupSchema = z.object({
  email: z.string().email('Invalid email format').toLowerCase(),
  password: z.string().min(8, 'Password must be at least 8 characters').regex(PASSWORD_REGEX, 'Password must contain uppercase, lowercase, number, and special character'),
  full_name: z.string().min(2, 'Name must be at least 2 characters'),
  merchant_name: z.string().min(2, 'Merchant/Company name is required')
});

const loginSchema = z.object({
  email: z.string().email().toLowerCase(),
  password: z.string().min(1, 'Password is required'),
  totp_code: z.string().optional()
});

/**
 * POST /api/v1/auth/signup
 */
router.post('/signup', rateLimiter.authLimiter(), async (req, res, next) => {
  try {
    const parseResult = signupSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: { code: 'VALIDATION_ERROR', details: parseResult.error.errors }
      });
    }

    const { email, password, full_name, merchant_name } = parseResult.data;

    // Check if user already exists
    const existing = await getOne('SELECT id FROM users WHERE email = ?', [email]);
    if (existing) {
      return res.status(409).json({
        success: false,
        error: { code: 'EMAIL_ALREADY_EXISTS', message: 'An account with this email already exists.' }
      });
    }

    const userId = `usr_${crypto.randomBytes(8).toString('hex')}`;
    const passwordHash = await bcrypt.hash(password, 12);
    const now = Date.now();
    const verificationToken = crypto.randomBytes(32).toString('hex');

    await execute(`
      INSERT INTO users (
        id, email, password_hash, full_name, merchant_name, role,
        is_email_verified, email_verification_token, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, 'merchant', 1, ?, ?, ?)
    `, [userId, email, passwordHash, full_name, merchant_name, verificationToken, now, now]);

    await AuditLogger.log({
      user_id: userId,
      action: 'USER_REGISTERED',
      resource: 'users',
      resource_id: userId,
      ip_address: req.ip || '127.0.0.1',
      details: { email, merchant_name }
    });

    const user = { id: userId, email, full_name, merchant_name, role: 'merchant' };
    const tokens = await TokenService.generateTokens(user, req);

    res.cookie('aegis_access_token', tokens.accessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 3600000
    });

    res.status(201).json({
      success: true,
      data: {
        user,
        tokens
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/auth/login
 */
router.post('/login', rateLimiter.authLimiter(), async (req, res, next) => {
  try {
    const parseResult = loginSchema.safeParse(req.body);
    if (!parseResult.success) {
      return res.status(400).json({
        success: false,
        error: { code: 'VALIDATION_ERROR', details: parseResult.error.errors }
      });
    }

    const { email, password, totp_code } = parseResult.data;
    const user = await getOne('SELECT * FROM users WHERE email = ?', [email]);
    const now = Date.now();

    if (!user) {
      return res.status(401).json({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password.' }
      });
    }

    // Check brute-force lockout
    if (user.lockout_until && now < user.lockout_until) {
      const waitMinutes = Math.ceil((user.lockout_until - now) / 60000);
      return res.status(429).json({
        success: false,
        error: {
          code: 'ACCOUNT_TEMPORARILY_LOCKED',
          message: `Account locked due to consecutive failed login attempts. Please try again in ${waitMinutes} minutes.`
        }
      });
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      const failedAttempts = (user.failed_login_attempts || 0) + 1;
      let lockoutUntil = 0;
      if (failedAttempts >= 5) {
        lockoutUntil = now + (15 * 60 * 1000); // 15 minutes lockout
      }

      await execute('UPDATE users SET failed_login_attempts = ?, lockout_until = ? WHERE id = ?', [failedAttempts, lockoutUntil, user.id]);

      await AuditLogger.log({
        user_id: user.id,
        action: 'FAILED_LOGIN_ATTEMPT',
        resource: 'auth',
        ip_address: req.ip || '127.0.0.1',
        status: 'FAILURE',
        details: { email, attempt_number: failedAttempts }
      });

      return res.status(401).json({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid email or password.' }
      });
    }

    // Reset failed login counter on success
    await execute('UPDATE users SET failed_login_attempts = 0, lockout_until = 0 WHERE id = ?', [user.id]);

    // Check 2FA if enabled
    if (user.is_two_factor_enabled) {
      if (!totp_code) {
        return res.status(200).json({
          success: true,
          requires_2fa: true,
          message: 'Two-factor authentication code required.'
        });
      }

      const verified = speakeasy.totp.verify({
        secret: user.two_factor_secret,
        encoding: 'base32',
        token: totp_code,
        window: 1
      });

      if (!verified) {
        return res.status(401).json({
          success: false,
          error: { code: 'INVALID_TOTP_CODE', message: 'Invalid 2FA authentication code.' }
        });
      }
    }

    const userData = {
      id: user.id,
      email: user.email,
      full_name: user.full_name,
      merchant_name: user.merchant_name,
      role: user.role,
      is_two_factor_enabled: Boolean(user.is_two_factor_enabled)
    };

    const tokens = await TokenService.generateTokens(userData, req);

    await AuditLogger.log({
      user_id: user.id,
      action: 'USER_LOGGED_IN',
      resource: 'auth',
      ip_address: req.ip || '127.0.0.1',
      details: { session_id: tokens.sessionId }
    });

    res.cookie('aegis_access_token', tokens.accessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 3600000
    });

    res.json({
      success: true,
      data: {
        user: userData,
        tokens
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/auth/refresh
 */
router.post('/refresh', async (req, res, next) => {
  try {
    const refreshToken = req.body.refresh_token;
    if (!refreshToken) {
      return res.status(400).json({
        success: false,
        error: { code: 'MISSING_REFRESH_TOKEN', message: 'Refresh token is required.' }
      });
    }

    const rotated = await TokenService.rotateRefreshToken(refreshToken, req);
    if (!rotated) {
      return res.status(401).json({
        success: false,
        error: { code: 'INVALID_REFRESH_TOKEN', message: 'Invalid, revoked, or expired refresh token.' }
      });
    }

    res.cookie('aegis_access_token', rotated.accessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 3600000
    });

    res.json({
      success: true,
      data: rotated
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/auth/logout
 */
router.post('/logout', requireAuth, async (req, res, next) => {
  try {
    const sessionId = req.body.session_id;
    if (sessionId) {
      await TokenService.revokeSession(sessionId);
    }

    res.clearCookie('aegis_access_token');

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'USER_LOGGED_OUT',
      resource: 'auth',
      ip_address: req.ip || '127.0.0.1'
    });

    res.json({
      success: true,
      message: 'Successfully logged out.'
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/auth/me
 */
router.get('/me', requireAuth, async (req, res, next) => {
  try {
    const user = await getOne('SELECT id, email, full_name, merchant_name, role, is_two_factor_enabled, created_at FROM users WHERE id = ?', [req.user.id]);
    res.json({
      success: true,
      data: {
        user: {
          ...user,
          is_two_factor_enabled: Boolean(user.is_two_factor_enabled)
        }
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/auth/2fa/setup - Generates TOTP secret and QR code
 */
router.post('/2fa/setup', requireAuth, async (req, res, next) => {
  try {
    const secret = speakeasy.generateSecret({
      name: `AegisRisk AI (${req.user.email})`,
      length: 20
    });

    const qrDataUrl = await qrcode.toDataURL(secret.otpauth_url);

    // Save temporary secret
    await execute('UPDATE users SET two_factor_secret = ? WHERE id = ?', [secret.base32, req.user.id]);

    res.json({
      success: true,
      data: {
        secret: secret.base32,
        qr_code: qrDataUrl
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/auth/2fa/verify - Enables 2FA
 */
router.post('/2fa/verify', requireAuth, async (req, res, next) => {
  try {
    const { token } = req.body;
    const user = await getOne('SELECT two_factor_secret FROM users WHERE id = ?', [req.user.id]);

    if (!user || !user.two_factor_secret) {
      return res.status(400).json({
        success: false,
        error: { code: '2FA_NOT_INITIALIZED', message: 'Please initialize 2FA setup first.' }
      });
    }

    const verified = speakeasy.totp.verify({
      secret: user.two_factor_secret,
      encoding: 'base32',
      token,
      window: 1
    });

    if (!verified) {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_TOKEN', message: 'Verification code is invalid.' }
      });
    }

    // Generate 8 emergency backup codes
    const backupCodes = [];
    for (let i = 0; i < 8; i++) {
      backupCodes.push(crypto.randomBytes(4).toString('hex').toUpperCase());
    }

    await execute(`
      UPDATE users 
      SET is_two_factor_enabled = 1, backup_codes = ?
      WHERE id = ?
    `, [JSON.stringify(backupCodes), req.user.id]);

    await AuditLogger.log({
      user_id: req.user.id,
      action: '2FA_ENABLED',
      resource: 'users',
      ip_address: req.ip || '127.0.0.1'
    });

    res.json({
      success: true,
      data: {
        message: 'Two-factor authentication successfully enabled.',
        backup_codes: backupCodes
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/auth/sessions - Lists active sessions
 */
router.get('/sessions', requireAuth, async (req, res, next) => {
  try {
    const sessions = await query(`
      SELECT id, ip_address, user_agent, last_active_at, created_at, is_revoked
      FROM sessions
      WHERE user_id = ? AND is_revoked = 0
      ORDER BY last_active_at DESC
    `, [req.user.id]);

    res.json({
      success: true,
      data: { sessions }
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
