/**
 * AegisRisk AI - Token & Session Security Service
 * Handles cryptographic JWT signing, session generation, refresh rotation,
 * and session revocation checks.
 */

const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { config } = require('../config/env');
const { execute, getOne } = require('../db/database');

class TokenService {
  /**
   * Generates an access token and a cryptographically random refresh token
   */
  static async generateTokens(user, req) {
    const payload = {
      sub: user.id,
      email: user.email,
      role: user.role,
      merchant_name: user.merchant_name,
      is_two_factor_verified: user.is_two_factor_verified || false
    };

    const accessToken = jwt.sign(payload, config.JWT_SECRET, {
      expiresIn: config.JWT_EXPIRES_IN,
      algorithm: 'HS256'
    });

    const rawRefreshToken = crypto.randomBytes(40).toString('hex');
    const refreshTokenHash = crypto.createHash('sha256').update(rawRefreshToken).digest('hex');

    const sessionId = `sess_${crypto.randomBytes(16).toString('hex')}`;
    const ipAddress = req?.ip || req?.headers['x-forwarded-for'] || '127.0.0.1';
    const userAgent = req?.headers['user-agent'] || 'Unknown Agent';
    const now = Date.now();
    const expiresAt = now + (7 * 24 * 60 * 60 * 1000); // 7 days

    await execute(`
      INSERT INTO sessions (id, user_id, refresh_token_hash, ip_address, user_agent, is_revoked, expires_at, last_active_at, created_at)
      VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)
    `, [sessionId, user.id, refreshTokenHash, ipAddress, userAgent, expiresAt, now, now]);

    return {
      accessToken,
      refreshToken: `${sessionId}.${rawRefreshToken}`,
      sessionId,
      expiresIn: config.JWT_EXPIRES_IN
    };
  }

  /**
   * Verifies access token
   */
  static verifyAccessToken(token) {
    try {
      return jwt.verify(token, config.JWT_SECRET, { algorithms: ['HS256'] });
    } catch (err) {
      return null;
    }
  }

  /**
   * Rotates a refresh token
   */
  static async rotateRefreshToken(fullRefreshToken, req) {
    const parts = fullRefreshToken.split('.');
    if (parts.length !== 2) return null;

    const [sessionId, rawToken] = parts;
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');

    const session = await getOne('SELECT * FROM sessions WHERE id = ?', [sessionId]);
    if (!session || session.is_revoked || session.expires_at < Date.now()) {
      return null;
    }

    if (session.refresh_token_hash !== tokenHash) {
      // Possible token reuse attack! Revoke entire session immediately
      await execute('UPDATE sessions SET is_revoked = 1 WHERE id = ?', [sessionId]);
      return null;
    }

    const user = await getOne('SELECT * FROM users WHERE id = ?', [session.user_id]);
    if (!user) return null;

    // Generate new refresh token and update existing session
    const newRawToken = crypto.randomBytes(40).toString('hex');
    const newHash = crypto.createHash('sha256').update(newRawToken).digest('hex');
    const now = Date.now();

    await execute(`
      UPDATE sessions 
      SET refresh_token_hash = ?, last_active_at = ?, ip_address = ?
      WHERE id = ?
    `, [newHash, now, req?.ip || '127.0.0.1', sessionId]);

    const newAccessToken = jwt.sign({
      sub: user.id,
      email: user.email,
      role: user.role,
      merchant_name: user.merchant_name
    }, config.JWT_SECRET, { expiresIn: config.JWT_EXPIRES_IN });

    return {
      accessToken: newAccessToken,
      refreshToken: `${sessionId}.${newRawToken}`
    };
  }

  /**
   * Revokes a session (Logout)
   */
  static async revokeSession(sessionId) {
    await execute('UPDATE sessions SET is_revoked = 1 WHERE id = ?', [sessionId]);
  }

  /**
   * Revokes all active sessions for a user (Security reset)
   */
  static async revokeAllUserSessions(userId) {
    await execute('UPDATE sessions SET is_revoked = 1 WHERE user_id = ?', [userId]);
  }
}

module.exports = {
  TokenService
};
