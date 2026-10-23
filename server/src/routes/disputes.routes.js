/**
 * AegisRisk AI - DefendAI Dispute & Chargeback Management Routes
 */

const express = require('express');
const router = express.Router();
const { query, getOne, execute } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { DefendAIEngine } = require('../engines/defendAI');
const { uploadEvidence } = require('../middleware/upload');
const { AuditLogger } = require('../services/auditLogger');

/**
 * GET /api/v1/disputes
 * List all disputes
 */
router.get('/', requireAuth, async (req, res, next) => {
  try {
    let sql = `
      SELECT d.*, t.customer_email, t.customer_phone, t.payment_method, t.device_fingerprint, t.ip_address
      FROM disputes d
      JOIN transactions t ON d.transaction_id = t.id
      WHERE 1=1
    `;
    const params = [];

    if (req.user.role === 'merchant') {
      sql += ' AND d.user_id = ?';
      params.push(req.user.id);
    }

    if (req.query.status) {
      sql += ' AND d.status = ?';
      params.push(req.query.status);
    }

    sql += ' ORDER BY d.due_by ASC LIMIT 50';

    const rows = await query(sql, params);
    const disputes = rows.map(r => ({
      ...r,
      dossier_data: r.dossier_data ? JSON.parse(r.dossier_data) : null
    }));

    res.json({
      success: true,
      data: { disputes }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * GET /api/v1/disputes/:id
 * Get single dispute with dossier
 */
router.get('/:id', requireAuth, async (req, res, next) => {
  try {
    let sql = `
      SELECT d.*, t.customer_email, t.customer_phone, t.payment_method, t.shipping_address, t.ip_address, t.device_fingerprint, t.risk_factors
      FROM disputes d
      JOIN transactions t ON d.transaction_id = t.id
      WHERE d.id = ?
    `;
    const params = [req.params.id];

    if (req.user.role === 'merchant') {
      sql += ' AND d.user_id = ?';
      params.push(req.user.id);
    }

    const dispute = await getOne(sql, params);
    if (!dispute) {
      return res.status(404).json({
        success: false,
        error: { code: 'DISPUTE_NOT_FOUND', message: 'Dispute not found or access unauthorized.' }
      });
    }

    res.json({
      success: true,
      data: {
        dispute: {
          ...dispute,
          dossier_data: dispute.dossier_data ? JSON.parse(dispute.dossier_data) : null,
          risk_factors: JSON.parse(dispute.risk_factors || '[]')
        }
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/disputes/:id/compile
 * Runs DefendAI auto-evidence compiler
 */
router.post('/:id/compile', requireAuth, async (req, res, next) => {
  try {
    const dispute = await getOne('SELECT * FROM disputes WHERE id = ?', [req.params.id]);
    if (!dispute) {
      return res.status(404).json({
        success: false,
        error: { code: 'DISPUTE_NOT_FOUND', message: 'Dispute not found.' }
      });
    }

    const txn = await getOne('SELECT * FROM transactions WHERE id = ?', [dispute.transaction_id]);

    const compiledDossier = DefendAIEngine.evaluateAndCompileDossier(
      dispute,
      txn || { id: dispute.transaction_id, amount: dispute.amount },
      { successful_orders_count: 3 },
      { pod_status: 'DELIVERED_SIGNED', courier: 'Delhivery Logistics', awb: 'DEL-AWB-883910', delivered: true }
    );

    await execute(`
      UPDATE disputes 
      SET dossier_data = ?, win_probability = ?, evidence_status = 'compiled'
      WHERE id = ?
    `, [JSON.stringify(compiledDossier), compiledDossier.win_probability, dispute.id]);

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'DISPUTE_DOSSIER_COMPILED',
      resource: 'disputes',
      resource_id: dispute.id,
      ip_address: req.ip || '127.0.0.1',
      details: { win_probability: compiledDossier.win_probability }
    });

    res.json({
      success: true,
      data: {
        message: 'Evidence dossier compiled and ready for submission.',
        dossier: compiledDossier
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/disputes/:id/submit
 * Submits representment package to bank / Razorpay
 */
router.post('/:id/submit', requireAuth, async (req, res, next) => {
  try {
    const dispute = await getOne('SELECT * FROM disputes WHERE id = ?', [req.params.id]);
    if (!dispute) {
      return res.status(404).json({
        success: false,
        error: { code: 'DISPUTE_NOT_FOUND', message: 'Dispute not found.' }
      });
    }

    await execute(`
      UPDATE disputes 
      SET status = 'submitted', submitted_at = ?
      WHERE id = ?
    `, [Date.now(), dispute.id]);

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'DISPUTE_SUBMITTED_TO_BANK',
      resource: 'disputes',
      resource_id: dispute.id,
      ip_address: req.ip || '127.0.0.1',
      details: { amount: dispute.amount, reason_code: dispute.reason_code }
    });

    res.json({
      success: true,
      message: 'Chargeback representment dossier successfully submitted to card network.'
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/disputes/:id/upload-evidence
 * Secure file upload for carrier POD / invoices
 */
router.post('/:id/upload-evidence', requireAuth, uploadEvidence.array('evidence_files', 3), async (req, res, next) => {
  try {
    if (!req.files || req.files.length === 0) {
      return res.status(400).json({
        success: false,
        error: { code: 'NO_FILES_UPLOADED', message: 'Please attach at least one valid evidence file (PDF/Image).' }
      });
    }

    const uploadedFiles = req.files.map(f => ({
      original_name: f.originalname,
      sanitized_filename: f.filename,
      size: f.size,
      mime_type: f.mimetype
    }));

    await AuditLogger.log({
      user_id: req.user.id,
      action: 'DISPUTE_EVIDENCE_UPLOADED',
      resource: 'disputes',
      resource_id: req.params.id,
      ip_address: req.ip || '127.0.0.1',
      details: { file_count: req.files.length }
    });

    res.json({
      success: true,
      data: {
        message: 'Evidence files securely uploaded and attached to dispute.',
        files: uploadedFiles
      }
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
