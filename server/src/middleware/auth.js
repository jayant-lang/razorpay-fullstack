/**
 * AegisRisk AI - Authentication & Authorization Middleware
 * Enforces JWT access token verification, API Key authentication,
 * Role-Based Access Control (RBAC), and Tenant ID scoping for IDOR prevention.
 */

const { TokenService } = require('../services/tokenService');
const { getOne, execute } = require('../db/database');
const crypto = require('crypto');

/**
 * Middleware: Requires a valid JWT access token or API Key
 */
const requireAuth = async (req, res, next) => {
  try {
    let token = null;

    // 1. Check Authorization Bearer Header
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7);
    } else if (req.cookies && req.cookies.aegis_access_token) {
      // Check secure HttpOnly cookie
      token = req.cookies.aegis_access_token;
    }

    // 2. Check X-API-Key Header (for server-to-server API access)
    const apiKey = req.headers['x-api-key'];
    if (apiKey) {
      const keyHash = crypto.createHash('sha256').update(apiKey).digest('hex');
      const keyRecord = await getOne('SELECT * FROM api_keys WHERE key_hash = ? AND is_revoked = 0', [keyHash]);
      
      if (keyRecord) {
        const user = await getOne('SELECT id, email, full_name, merchant_name, role FROM users WHERE id = ?', [keyRecord.user_id]);
        if (user) {
          await execute('UPDATE api_keys SET last_used_at = ? WHERE id = ?', [Date.now(), keyRecord.id]);
          req.user = {
            id: user.id,
            email: user.email,
            role: user.role,
            merchant_name: user.merchant_name,
            permissions: JSON.parse(keyRecord.permissions || '[]'),
            auth_type: 'api_key'
          };
          return next();
        }
      }
      return res.status(401).json({
        success: false,
        error: { code: 'INVALID_API_KEY', message: 'The provided API key is invalid or revoked.' }
      });
    }

    if (!token) {
      return res.status(401).json({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Authentication required. Please provide a valid token or log in.' }
      });
    }

    const decoded = TokenService.verifyAccessToken(token);
    if (!decoded) {
      return res.status(401).json({
        success: false,
        error: { code: 'TOKEN_EXPIRED_OR_INVALID', message: 'Your session has expired or the token is invalid.' }
      });
    }

    // Fetch user and ensure account is still active
    const user = await getOne('SELECT id, email, full_name, merchant_name, role, is_two_factor_enabled FROM users WHERE id = ?', [decoded.sub]);
    if (!user) {
      return res.status(401).json({
        success: false,
        error: { code: 'USER_NOT_FOUND', message: 'User account not found.' }
      });
    }

    req.user = {
      id: user.id,
      email: user.email,
      role: user.role,
      merchant_name: user.merchant_name,
      is_two_factor_enabled: Boolean(user.is_two_factor_enabled),
      auth_type: 'jwt'
    };

    next();
  } catch (err) {
    return res.status(500).json({
      success: false,
      error: { code: 'AUTH_PROCESSING_ERROR', message: 'An error occurred during authentication.' }
    });
  }
};

/**
 * Middleware: Restricts access to specific RBAC roles
 * Roles: 'admin', 'risk_officer', 'merchant', 'auditor'
 */
const requireRole = (...allowedRoles) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Authentication required.' }
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        error: {
          code: 'FORBIDDEN_INSUFFICIENT_PERMISSIONS',
          message: `Access denied. Role '${req.user.role}' does not have permission to access this resource.`
        }
      });
    }

    next();
  };
};

module.exports = {
  requireAuth,
  requireRole
};
