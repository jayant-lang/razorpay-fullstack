/**
 * AegisRisk AI - Razorpay Webhook Ingestion Routes
 * Listens for payment and dispute lifecycle webhooks with HMAC-SHA256 signature verification.
 */

const express = require('express');
const router = express.Router();
const { execute, getOne } = require('../db/database');
const { verifyRazorpayWebhook } = require('../middleware/webhookVerifier');
const { DefendAIEngine } = require('../engines/defendAI');
const { AuditLogger } = require('../services/auditLogger');

/**
 * POST /api/v1/webhooks/razorpay
 */
router.post('/razorpay', verifyRazorpayWebhook, async (req, res, next) => {
  try {
    const event = req.body.event;
    const payload = req.body.payload;
    const now = Date.now();

    console.log(`📥 Ingested Razorpay Webhook Event: ${event}`);

    if (event === 'payment.captured') {
      const payment = payload.payment?.entity;
      if (payment) {
        await execute('UPDATE transactions SET status = "captured" WHERE razorpay_payment_id = ? OR id = ?', [payment.id, payment.id]);
      }
    } else if (event === 'payment.failed') {
      const payment = payload.payment?.entity;
      if (payment) {
        await execute('UPDATE transactions SET status = "failed" WHERE razorpay_payment_id = ? OR id = ?', [payment.id, payment.id]);
      }
    } else if (event === 'dispute.created') {
      const dispute = payload.dispute?.entity;
      if (dispute) {
        const txnId = dispute.payment_id;
        const txn = await getOne('SELECT * FROM transactions WHERE id = ?', [txnId]);
        const reasonCode = dispute.reason_code || '10.4';
        const dispId = dispute.id || `disp_${Date.now()}`;

        const compiledDossier = DefendAIEngine.evaluateAndCompileDossier(
          { id: dispId, reason_code: reasonCode, amount: dispute.amount / 100 },
          txn || { id: txnId, amount: dispute.amount / 100 },
          { successful_orders_count: 3 },
          { pod_status: 'DELIVERED_SIGNED', courier: 'Delhivery Logistics', awb: 'DEL-AWB-AUTO', delivered: true }
        );

        await execute(`
          INSERT INTO disputes (
            id, transaction_id, user_id, amount, currency, reason_code, reason_description,
            network, phase, status, due_by, win_probability, evidence_status, dossier_data, created_at
          ) VALUES (?, ?, ?, ?, 'INR', ?, ?, 'Visa', 'chargeback', 'open', ?, ?, 'compiled', ?, ?)
        `, [
          dispId, txnId, txn ? txn.user_id : 'usr_merchant_003', (dispute.amount || 100000) / 100,
          reasonCode, dispute.reason_description || 'Unauthorized Transaction',
          now + 604800000, compiledDossier.win_probability, JSON.stringify(compiledDossier), now
        ]);

        await execute('UPDATE transactions SET status = "disputed" WHERE id = ?', [txnId]);
      }
    } else if (event === 'dispute.won') {
      const dispute = payload.dispute?.entity;
      if (dispute) {
        await execute('UPDATE disputes SET status = "won" WHERE id = ? OR transaction_id = ?', [dispute.id, dispute.payment_id]);
      }
    } else if (event === 'dispute.lost') {
      const dispute = payload.dispute?.entity;
      if (dispute) {
        await execute('UPDATE disputes SET status = "lost" WHERE id = ? OR transaction_id = ?', [dispute.id, dispute.payment_id]);
      }
    }

    await AuditLogger.log({
      user_id: 'RAZORPAY_WEBHOOK',
      action: `WEBHOOK_${event.toUpperCase().replace(/\./g, '_')}`,
      resource: 'webhooks',
      ip_address: req.ip || '127.0.0.1',
      details: { event }
    });

    res.json({
      success: true,
      status: 'WEBHOOK_PROCESSED',
      event
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
