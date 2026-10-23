/**
 * AegisRisk AI - ReturnGuard: RTO & Return Abuse Routes
 */

const express = require('express');
const router = express.Router();
const { query, execute } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { ReturnGuardEngine, PINCODE_RISK_DB } = require('../engines/returnGuard');

/**
 * POST /api/v1/rto/score
 * Scorer endpoint for eCommerce orders
 */
router.post('/score', requireAuth, async (req, res, next) => {
  try {
    const {
      order_amount,
      payment_type = 'COD',
      delivery_pincode = '110001',
      address_line = '',
      customer_phone = '',
      customer_email = '',
      customer_name = 'Customer'
    } = req.body;

    const result = ReturnGuardEngine.scoreOrder({
      order_amount,
      payment_type,
      delivery_pincode,
      address_line,
      customer_phone,
      customer_email
    });

    res.json({
      success: true,
      data: {
        order_risk: result
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/rto/orders
 * List RTO analyzed orders
 */
router.get('/orders', requireAuth, async (req, res, next) => {
  try {
    let sql = 'SELECT * FROM rto_orders WHERE 1=1';
    const params = [];

    if (req.user.role === 'merchant') {
      sql += ' AND user_id = ?';
      params.push(req.user.id);
    }

    sql += ' ORDER BY created_at DESC LIMIT 50';
    const orders = await query(sql, params);

    res.json({
      success: true,
      data: { orders }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/rto/pincodes
 * Returns Indian pincode database with risk levels
 */
router.get('/pincodes', requireAuth, async (req, res) => {
  res.json({
    success: true,
    data: {
      pincodes: PINCODE_RISK_DB
    }
  });
});

module.exports = router;
