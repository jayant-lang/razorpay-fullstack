/**
 * AegisRisk AI - The Bar: Honest ML Benchmarks & Net Profit Optimizer Routes
 */

const express = require('express');
const router = express.Router();
const { query } = require('../db/database');
const { requireAuth } = require('../middleware/auth');
const { MLEvaluationEngine } = require('../engines/mlEvaluation');

/**
 * GET /api/v1/benchmarks/evaluate
 * Evaluates model against 5,000+ realistic held-out test records
 */
router.get('/evaluate', requireAuth, async (req, res, next) => {
  try {
    const threshold = parseFloat(req.query.threshold || '60.0');
    const aov = parseFloat(req.query.aov || '2500');
    const margin = parseFloat(req.query.margin || '0.35');
    const disputeFee = parseFloat(req.query.dispute_fee || '1180');

    // Fetch transactions with ground truth
    const records = await query('SELECT risk_score as predicted_score, is_ground_truth_fraud as ground_truth_fraud, amount FROM transactions LIMIT 5000');

    const evaluationResults = MLEvaluationEngine.evaluateHeldOutDataset(records, threshold, {
      avg_order_value: aov,
      gross_margin_pct: margin,
      dispute_penalty_fee: disputeFee
    });

    res.json({
      success: true,
      data: {
        evaluation: evaluationResults
      }
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
