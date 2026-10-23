/**
 * AegisRisk AI - Interactive Checkout & Attack Simulation Sandbox
 * Allows security evaluators and merchants to simulate legitimate transactions,
 * high-velocity bot bursts, card testing BIN attacks, and dispute webhooks.
 */

const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const { requireAuth } = require('../middleware/auth');
const { spikeShield } = require('../engines/spikeShield');
const { ReturnGuardEngine } = require('../engines/returnGuard');
const { DefendAIEngine } = require('../engines/defendAI');
const { ringHunter } = require('../engines/ringHunter');
const { execute, getOne } = require('../db/database');
const { AuditLogger } = require('../services/auditLogger');

/**
 * POST /api/v1/simulator/checkout
 * Simulates standard checkout order evaluation
 */
router.post('/checkout', requireAuth, async (req, res, next) => {
  try {
    const {
      amount = 1499,
      payment_method = 'upi',
      upi_vpa = 'customer@okhdfcbank',
      card_number = '4111111111114242',
      pincode = '110001',
      address = 'Flat 402, Lotus Greens, Sector 78',
      phone = '+91 98100 23456',
      email = 'buyer@gmail.com'
    } = req.body;

    const ip = req.ip || '103.21.244.18';
    const deviceFp = `dev_sim_${crypto.randomBytes(4).toString('hex')}`;
    const cardLast4 = card_number ? card_number.slice(-4) : null;
    const cardBin = card_number ? card_number.slice(0, 6) : null;

    // Velocity evaluation
    const velocity = spikeShield.evaluateTransaction({
      amount,
      payment_method,
      ip_address: ip,
      device_fingerprint: deviceFp,
      upi_vpa,
      card_bin: cardBin,
      card_last4: cardLast4
    });

    let rtoAnalysis = null;
    if (payment_method === 'cod') {
      rtoAnalysis = ReturnGuardEngine.scoreOrder({
        order_amount: amount,
        payment_type: 'COD',
        delivery_pincode: pincode,
        address_line: address,
        customer_phone: phone,
        customer_email: email
      });
    }

    const txnId = `pay_sim_${Date.now()}`;
    const now = Date.now();
    const finalScore = rtoAnalysis && rtoAnalysis.rto_risk_score > velocity.risk_score ? rtoAnalysis.rto_risk_score : velocity.risk_score;
    const finalDecision = velocity.decision === 'BLOCK' ? 'BLOCK' : (rtoAnalysis && rtoAnalysis.recommended_action === 'BLOCK_COD') ? 'PREPAID_ONLY' : velocity.decision;

    await execute(`
      INSERT INTO transactions (
        id, user_id, amount, currency, payment_method, customer_id, customer_email, customer_phone,
        upi_vpa, card_bin, card_last4, card_network, ip_address, device_fingerprint, shipping_pincode,
        shipping_address, risk_score, risk_level, decision, risk_factors, status, is_ground_truth_fraud,
        is_cod, created_at
      ) VALUES (?, ?, ?, 'INR', ?, 'cust_sim', ?, ?, ?, ?, ?, 'Visa', ?, ?, ?, ?, ?, ?, ?, ?, 'captured', 0, ?, ?)
    `, [
      txnId, req.user.id, amount, payment_method, email, phone, upi_vpa, cardBin, cardLast4,
      ip, deviceFp, pincode, address, finalScore,
      finalScore >= 75 ? 'CRITICAL' : finalScore >= 50 ? 'HIGH' : finalScore >= 30 ? 'MEDIUM' : 'SAFE',
      finalDecision, JSON.stringify(velocity.risk_factors), payment_method === 'cod' ? 1 : 0, now
    ]);

    res.json({
      success: true,
      data: {
        transaction_id: txnId,
        risk_score: finalScore,
        decision: finalDecision,
        velocity_metrics: velocity.velocity_metrics,
        rto_analysis: rtoAnalysis,
        risk_factors: velocity.risk_factors
      }
    });
  } catch (err) {
    next(err);
  }
});

/**
 * POST /api/v1/simulator/attack
 * Executes a simulated attack scenario to test AegisRisk defense in real time
 */
router.post('/attack', requireAuth, async (req, res, next) => {
  try {
    const { attack_type } = req.body;
    const now = Date.now();
    const attackResults = [];

    if (attack_type === 'BIN_ATTACK_BURST') {
      // Emulate 8 rapid card attempts across different cards from same IP
      const attackIp = `185.220.101.${Math.floor(Math.random() * 100)}`;
      const devFp = `dev_botnet_${Date.now()}`;

      for (let i = 1; i <= 8; i++) {
        const cardLast4 = (1000 + Math.floor(Math.random() * 8999)).toString();
        const txnId = `pay_atk_${now}_${i}`;
        const amount = 50 + (i * 10);

        const evalResult = spikeShield.evaluateTransaction({
          amount,
          payment_method: 'card',
          ip_address: attackIp,
          device_fingerprint: devFp,
          card_bin: '411111',
          card_last4: cardLast4
        });

        await execute(`
          INSERT INTO transactions (
            id, user_id, amount, currency, payment_method, customer_id, customer_email, customer_phone,
            card_bin, card_last4, card_network, ip_address, device_fingerprint, shipping_pincode,
            risk_score, risk_level, decision, risk_factors, status, is_ground_truth_fraud, created_at
          ) VALUES (?, ?, ?, 'INR', 'card', 'bot_attacker', 'bot@darknet.io', '+91 9999999999', '411111', ?, 'Visa', ?, ?, '110001', ?, 'CRITICAL', ?, ?, 'blocked', 1, ?)
        `, [txnId, req.user.id, amount, cardLast4, attackIp, devFp, evalResult.risk_score, evalResult.decision, JSON.stringify(evalResult.risk_factors), now + (i * 200)]);

        attackResults.push({
          step: i,
          txn_id: txnId,
          card: `411111******${cardLast4}`,
          score: evalResult.risk_score,
          decision: evalResult.decision,
          is_bin_attack: evalResult.is_bin_attack
        });
      }

      await AuditLogger.log({
        user_id: req.user.id,
        action: 'ATTACK_SIMULATION_EXECUTED',
        resource: 'simulator',
        ip_address: req.ip || '127.0.0.1',
        details: { type: 'BIN_ATTACK_BURST', attempts_blocked: attackResults.filter(r => r.decision === 'BLOCK').length }
      });

      return res.json({
        success: true,
        data: {
          scenario: 'Card-Testing / BIN Botnet Attack Burst',
          total_attempts: 8,
          blocked_attempts: attackResults.filter(r => r.decision === 'BLOCK').length,
          circuit_breaker_status: spikeShield.circuitBreakerActive ? 'ENGAGED' : 'STANDBY',
          steps: attackResults
        }
      });
    }

    if (attack_type === 'RTO_WARDROBING_SCAM') {
      const rtoResult = ReturnGuardEngine.scoreOrder({
        order_amount: 8500,
        payment_type: 'COD',
        delivery_pincode: '847101', // High risk Darbhanga hub
        address_line: 'Near temple, no house number, xyz street',
        customer_phone: '+91 98000 00000',
        customer_email: 'temp.wardrobe@mailinator.com'
      }, {
        total_orders: 4,
        returned_orders: 3 // Serial returner
      });

      return res.json({
        success: true,
        data: {
          scenario: 'High-Value Wardrobing COD Abuse on Remote Pincode',
          rto_analysis: rtoResult,
          action_taken: rtoResult.recommended_action
        }
      });
    }

    if (attack_type === 'DISPUTE_WEBHOOK_SIMULATION') {
      const dispId = `disp_live_${Date.now()}`;
      const txnId = `pay_live_dsp_${Date.now()}`;

      // Insert parent transaction first to satisfy Foreign Key integrity
      await execute(`
        INSERT INTO transactions (
          id, user_id, amount, currency, payment_method, customer_id, customer_email, customer_phone,
          card_bin, card_last4, card_network, ip_address, device_fingerprint, shipping_pincode,
          shipping_address, risk_score, risk_level, decision, risk_factors, status, is_ground_truth_fraud,
          created_at
        ) VALUES (?, ?, 4500, 'INR', 'card', 'cust_dispute_target', 'cardholder.victim@gmail.com', '+91 98110 99887',
          '411111', '4001', 'Visa', '103.21.244.18', 'dev_fp_99a8', '110001', 'Connaught Place, New Delhi', 
          25.0, 'SAFE', 'ALLOW', '[]', 'disputed', 0, ?
        )
      `, [txnId, req.user.id, now - 86400000]);

      const dossier = DefendAIEngine.evaluateAndCompileDossier(
        { id: dispId, reason_code: '10.4', amount: 4500 },
        { id: txnId, amount: 4500, ip_address: '103.21.244.18', device_fingerprint: 'dev_fp_99a8' },
        { successful_orders_count: 4 },
        { pod_status: 'DELIVERED_SIGNED', courier: 'Delhivery Express', awb: 'DEL-AWB-LIVE99', delivered: true }
      );

      await execute(`
        INSERT INTO disputes (
          id, transaction_id, user_id, amount, currency, reason_code, reason_description,
          network, phase, status, due_by, win_probability, evidence_status, dossier_data, created_at
        ) VALUES (?, ?, ?, 4500, 'INR', '10.4', 'Visa 10.4 Fraud - Card Absent Environment', 'Visa', 'chargeback', 'open', ?, ?, 'compiled', ?, ?)
      `, [dispId, txnId, req.user.id, now + 604800000, dossier.win_probability, JSON.stringify(dossier), now]);

      await AuditLogger.log({
        user_id: req.user.id,
        action: 'WEBHOOK_DISPUTE_INGESTED',
        resource: 'disputes',
        resource_id: dispId,
        ip_address: req.ip || '127.0.0.1',
        details: { dispute_id: dispId, transaction_id: txnId, win_probability: dossier.win_probability }
      });

      return res.json({
        success: true,
        data: {
          scenario: 'Incoming Visa 10.4 Chargeback Dispute Webhook',
          dispute_id: dispId,
          transaction_id: txnId,
          win_probability: dossier.win_probability,
          expected_recovery: dossier.expected_recovery_roi,
          dossier
        }
      });
    }

    res.status(400).json({
      success: false,
      error: { code: 'UNKNOWN_ATTACK_SCENARIO', message: 'Supported scenarios: BIN_ATTACK_BURST, RTO_WARDROBING_SCAM, DISPUTE_WEBHOOK_SIMULATION' }
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
