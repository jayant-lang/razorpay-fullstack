/**
 * AegisRisk AI - Real-time Risk Assessment & Transaction Intelligence Routes
 */

const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const { query, getOne, execute } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { spikeShield } = require('../engines/spikeShield');
const { ReturnGuardEngine } = require('../engines/returnGuard');
const { ringHunter } = require('../engines/ringHunter');
const { MLEvaluationEngine } = require('../engines/mlEvaluation');
const { idempotencyMiddleware } = require('../middleware/idempotency');
const { AuditLogger } = require('../services/auditLogger');

/**
 * POST /api/v1/risk/evaluate
 * Real-time payment pre-score / inline risk evaluation API
 */
router.post('/evaluate', requireAuth, idempotencyMiddleware, async (req, res, next) => {
  try {
    const {
      amount,
      currency = 'INR',
      payment_method = 'upi',
      customer_id = `cust_${Date.now()}`,
      customer_email,
      customer_phone,
      upi_vpa,
      card_bin,
      card_last4,
      shipping_pincode = '110001',
      shipping_address = '',
      device_fingerprint = `dev_${crypto.randomBytes(6).toString('hex')}`
    } = req.body;

    const ipAddress = req.ip || req.headers['x-forwarded-for'] || '103.21.244.18';

    // 1. Fetch Merchant Custom Rules
    const customRules = await query('SELECT * FROM fraud_rules WHERE user_id = ? AND is_active = 1', [req.user.id]);

    // 2. Evaluate SpikeShield (Velocity + BIN anomaly)
    const velocityResult = spikeShield.evaluateTransaction({
      amount,
      payment_method,
      ip_address: ipAddress,
      device_fingerprint,
      upi_vpa,
      card_bin,
      card_last4
    }, customRules);

    // 3. Evaluate ReturnGuard if COD
    let rtoResult = null;
    if (payment_method === 'cod') {
      rtoResult = ReturnGuardEngine.scoreOrder({
        order_amount: amount,
        payment_type: 'COD',
        delivery_pincode: shipping_pincode,
        address_line: shipping_address,
        customer_phone,
        customer_email
      });
    }

    // 4. Check RingHunter Syndicate status
    const syndicateCheck = ringHunter.checkEntityRisk(`dev_${device_fingerprint}`);

    // 5. Synthesize Combined Risk Score & Decision
    let combinedScore = velocityResult.risk_score;
    if (rtoResult && rtoResult.rto_risk_score > 60) {
      combinedScore = Math.max(combinedScore, rtoResult.rto_risk_score);
    }
    if (syndicateCheck.is_syndicate_member) {
      combinedScore = Math.min(99.9, combinedScore * syndicateCheck.syndicate_multiplier);
    }

    combinedScore = parseFloat(combinedScore.toFixed(1));

    let finalDecision = velocityResult.decision;
    if (combinedScore >= 80) finalDecision = 'BLOCK';
    else if (combinedScore >= 50 && finalDecision === 'ALLOW') finalDecision = 'CHALLENGE_2FA';
    else if (payment_method === 'cod' && combinedScore >= 35) finalDecision = 'PREPAID_ONLY';

    const riskFactors = [
      ...velocityResult.risk_factors,
      ...(rtoResult ? rtoResult.explanations.map(e => ({ factor: e.feature, impact: e.impact, detail: e.description })) : [])
    ];

    if (syndicateCheck.is_syndicate_member) {
      riskFactors.push({
        factor: 'SYNDICATE_RING_MEMBER',
        impact: `x${syndicateCheck.syndicate_multiplier} Multiplier`,
        detail: `Associated with high-risk fraud cluster ${syndicateCheck.cluster_id}`
      });
    }

    const txnId = `pay_rzp_${Date.now()}`;
    const now = Date.now();

    // Ingest into syndicate graph
    ringHunter.ingestTransaction({
      device_fingerprint,
      ip_address: ipAddress,
      customer_phone: customer_phone || '9876543210',
      upi_vpa,
      risk_score: combinedScore
    });

    // Record in DB
    await execute(`
      INSERT INTO transactions (
        id, user_id, amount, currency, payment_method, customer_id, customer_email, customer_phone,
        upi_vpa, card_bin, card_last4, card_network, ip_address, device_fingerprint, shipping_pincode,
        shipping_address, risk_score, risk_level, decision, risk_factors, status, is_ground_truth_fraud,
        is_cod, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
    `, [
      txnId, req.user.id, amount, currency, payment_method, customer_id, customer_email || 'anonymous@domain.com',
      customer_phone || '+91 9800000000', upi_vpa, card_bin, card_last4, 'Visa', ipAddress, device_fingerprint,
      shipping_pincode, shipping_address, combinedScore,
      combinedScore >= 75 ? 'CRITICAL' : combinedScore >= 50 ? 'HIGH' : combinedScore >= 30 ? 'MEDIUM' : 'SAFE',
      finalDecision, JSON.stringify(riskFactors),
      finalDecision === 'BLOCK' ? 'blocked' : 'captured',
      payment_method === 'cod' ? 1 : 0, now
    ]);

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'RISK_EVALUATION',
      resource: 'transactions',
      resource_id: txnId,
      ip_address: ipAddress,
      details: { amount, decision: finalDecision, score: combinedScore }
    });

    res.json({
      success: true,
      data: {
        transaction_id: txnId,
        risk_score: combinedScore,
        risk_level: combinedScore >= 75 ? 'CRITICAL' : combinedScore >= 50 ? 'HIGH' : combinedScore >= 30 ? 'MEDIUM' : 'SAFE',
        decision: finalDecision,
        risk_factors: riskFactors,
        rto_analysis: rtoResult,
        velocity_metrics: velocityResult.velocity_metrics,
        syndicate_detected: syndicateCheck.is_syndicate_member
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/risk/transactions
 * Paginated transaction telemetry list
 */
router.get('/transactions', requireAuth, async (req, res, next) => {
  try {
    const page = Math.max(1, parseInt(req.query.page || '1'));
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit || '20')));
    const offset = (page - 1) * limit;

    const riskLevel = req.query.risk_level;
    const status = req.query.status;
    const search = req.query.search;

    let sql = 'SELECT * FROM transactions WHERE 1=1';
    const params = [];

    // Enforce tenant scoping for non-admins to prevent IDOR
    if (req.user.role === 'merchant') {
      sql += ' AND user_id = ?';
      params.push(req.user.id);
    }

    if (riskLevel) {
      sql += ' AND risk_level = ?';
      params.push(riskLevel);
    }
    if (status) {
      sql += ' AND status = ?';
      params.push(status);
    }
    if (search) {
      sql += ' AND (id LIKE ? OR customer_email LIKE ? OR customer_phone LIKE ? OR upi_vpa LIKE ?)';
      const term = `%${search}%`;
      params.push(term, term, term, term);
    }

    const countSql = sql.replace('SELECT *', 'SELECT COUNT(*) as total');
    const totalRow = await getOne(countSql, params);
    const total = totalRow ? totalRow.total : 0;

    sql += ' ORDER BY created_at DESC LIMIT ? OFFSET ?';
    params.push(limit, offset);

    const rows = await query(sql, params);

    const transactions = rows.map(r => ({
      ...r,
      risk_factors: JSON.parse(r.risk_factors || '[]')
    }));

    res.json({
      success: true,
      data: {
        transactions,
        pagination: {
          page,
          limit,
          total,
          total_pages: Math.ceil(total / limit)
        }
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/risk/transactions/:id
 * Detailed transaction view with SHAP feature explainability
 */
router.get('/transactions/:id', requireAuth, async (req, res, next) => {
  try {
    let sql = 'SELECT * FROM transactions WHERE id = ?';
    const params = [req.params.id];

    if (req.user.role === 'merchant') {
      sql += ' AND user_id = ?';
      params.push(req.user.id);
    }

    const txn = await getOne(sql, params);
    if (!txn) {
      return res.status(404).json({
        success: false,
        error: { code: 'TRANSACTION_NOT_FOUND', message: 'Transaction not found or access denied.' }
      });
    }

    const shapExplanation = MLEvaluationEngine.explainScore(txn);

    res.json({
      success: true,
      data: {
        transaction: {
          ...txn,
          risk_factors: JSON.parse(txn.risk_factors || '[]')
        },
        shap_explanation: shapExplanation
      }
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
