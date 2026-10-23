/**
 * AegisRisk AI - SpikeShield Velocity & Custom Fraud Rules Routes
 */

const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const { query, getOne, execute } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { spikeShield } = require('../engines/spikeShield');
const { AuditLogger } = require('../services/auditLogger');

/**
 * GET /api/v1/velocity/status
 * Real-time spike status and active circuit breakers
 */
router.get('/status', requireAuth, async (req, res) => {
  res.json({
    success: true,
    data: {
      circuit_breaker: {
        is_active: spikeShield.circuitBreakerActive,
        reason: spikeShield.circuitBreakerReason,
        activated_at: spikeShield.circuitBreakerActivatedAt
      },
      active_tracked_keys: spikeShield.velocityStore.size,
      tracked_bin_ips: spikeShield.binAttackStore.size
    }
  });
});

/**
 * POST /api/v1/velocity/circuit-breaker/toggle
 * Manually toggle circuit breaker
 */
router.post('/circuit-breaker/toggle', requireAuth, async (req, res, next) => {
  try {
    const { active, reason } = req.body;
    spikeShield.circuitBreakerActive = Boolean(active);
    spikeShield.circuitBreakerActivatedAt = active ? Date.now() : 0;
    spikeShield.circuitBreakerReason = reason || (active ? 'Manual Merchant Emergency Killswitch Triggered' : '');

    await AuditLogger.log({
      user_id: req.user.id,
      action: active ? 'CIRCUIT_BREAKER_ENGAGED' : 'CIRCUIT_BREAKER_DISENGAGED',
      resource: 'circuit_breaker',
      ip_address: req.ip || '127.0.0.1',
      details: { reason: spikeShield.circuitBreakerReason }
    });

    res.json({
      success: true,
      data: {
        circuit_breaker: {
          is_active: spikeShield.circuitBreakerActive,
          reason: spikeShield.circuitBreakerReason
        }
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/rules
 * List custom fraud rules
 */
router.get('/rules', requireAuth, async (req, res, next) => {
  try {
    const rules = await query('SELECT * FROM fraud_rules WHERE user_id = ? ORDER BY priority ASC', [req.user.id]);
    res.json({
      success: true,
      data: { rules }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/rules
 * Create custom fraud rule
 */
router.post('/rules', requireAuth, async (req, res, next) => {
  try {
    const { name, description, condition_dsl, action, priority = 10 } = req.body;
    const ruleId = `rule_${crypto.randomBytes(4).toString('hex')}`;
    const now = Date.now();

    await execute(`
      INSERT INTO fraud_rules (id, user_id, name, description, condition_dsl, action, priority, is_active, trigger_count, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
    `, [ruleId, req.user.id, name, description, condition_dsl, action, priority, now]);

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'FRAUD_RULE_CREATED',
      resource: 'fraud_rules',
      resource_id: ruleId,
      ip_address: req.ip || '127.0.0.1',
      details: { name, condition_dsl, action }
    });

    res.status(201).json({
      success: true,
      data: {
        id: ruleId,
        name,
        condition_dsl,
        action
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * DELETE /api/v1/rules/:id
 */
router.delete('/rules/:id', requireAuth, async (req, res, next) => {
  try {
    await execute('DELETE FROM fraud_rules WHERE id = ? AND user_id = ?', [req.params.id, req.user.id]);

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'FRAUD_RULE_DELETED',
      resource: 'fraud_rules',
      resource_id: req.params.id,
      ip_address: req.ip || '127.0.0.1'
    });

    res.json({
      success: true,
      message: 'Rule deleted successfully.'
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
