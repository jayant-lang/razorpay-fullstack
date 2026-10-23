/**
 * AegisRisk AI - Unit Tests for Core AI Risk Engines
 */

const { describe, it } = require('node:test');
const assert = require('node:assert');
const { DefendAIEngine } = require('../../server/src/engines/defendAI');
const { ReturnGuardEngine } = require('../../server/src/engines/returnGuard');
const { SpikeShieldEngine } = require('../../server/src/engines/spikeShield');
const { RingHunterEngine } = require('../../server/src/engines/ringHunter');
const { MLEvaluationEngine } = require('../../server/src/engines/mlEvaluation');

describe('AI Risk Engines Unit Tests', () => {

  describe('Engine 1: DefendAI (Chargeback Evidence Auto-Responder)', () => {
    it('should calculate high win probability and generate representment dossier for Visa 10.4 fraud with 3DS2 & POD', () => {
      const dispute = { id: 'disp_test_01', reason_code: '10.4', amount: 5000 };
      const transaction = { id: 'pay_test_01', amount: 5000, risk_factors: [{ factor: '3ds2_verified' }], card_network: 'Visa' };
      const customer = { successful_orders_count: 5 };
      const shipping = { pod_status: 'DELIVERED_SIGNED', delivered: true, gps_matched: true };

      const dossier = DefendAIEngine.evaluateAndCompileDossier(dispute, transaction, customer, shipping);

      assert.strictEqual(typeof dossier.dossier_id, 'string');
      assert.strictEqual(dossier.reason_code, '10.4');
      assert.ok(dossier.win_probability >= 0.75, `Win probability ${dossier.win_probability} should be >= 0.75`);
      assert.ok(dossier.expected_recovery_roi > 0, 'Expected recovery ROI should be positive');
      assert.ok(dossier.representment_letter.includes('OFFICIAL CHARGEBACK REBUTTAL'));
      assert.ok(dossier.representment_letter.includes('Visa'));
    });

    it('should adjust evidence weighting for fulfillment reason code 13.1 (Merchandise Not Received)', () => {
      const dispute = { id: 'disp_test_02', reason_code: '13.1', amount: 2500 };
      const transaction = { id: 'pay_test_02', amount: 2500 };
      const shipping = { pod_status: 'DELIVERED_SIGNED', delivered: true, gps_matched: true };

      const dossier = DefendAIEngine.evaluateAndCompileDossier(dispute, transaction, {}, shipping);
      assert.strictEqual(dossier.category, 'FULFILLMENT');
      assert.ok(dossier.win_probability >= 0.8, 'Signed POD should yield > 80% win probability');
    });
  });

  describe('Engine 2: ReturnGuard (RTO & Return Abuse Scorer)', () => {
    it('should assign high RTO risk to COD orders in high-risk regional hubs with vague addresses', () => {
      const order = {
        order_amount: 4500,
        payment_type: 'COD',
        delivery_pincode: '847101', // Darbhanga high risk hub
        address_line: 'Near temple, no house number, xyz street',
        customer_phone: '+91 98000 00000',
        customer_email: 'buyer@test.com'
      };

      const result = ReturnGuardEngine.scoreOrder(order, { total_orders: 5, returned_orders: 4 });

      assert.ok(result.rto_risk_score >= 70.0, `Score ${result.rto_risk_score} should be >= 70`);
      assert.strictEqual(result.recommended_action, 'BLOCK_COD');
      assert.ok(result.explanations.length >= 3, 'Should provide multiple contributing drivers');
    });

    it('should give low RTO risk and prepaid discount to Metro Tier 1 complete addresses', () => {
      const order = {
        order_amount: 1200,
        payment_type: 'PREPAID',
        delivery_pincode: '560001', // Bengaluru Tier 1
        address_line: 'Flat 402, Prestige Tower, 5th Cross Road, Indiranagar',
        customer_phone: '+91 98110 00000',
        customer_email: 'goodbuyer@gmail.com'
      };

      const result = ReturnGuardEngine.scoreOrder(order, { total_orders: 10, returned_orders: 0 });

      assert.ok(result.rto_risk_score < 30.0, `Score ${result.rto_risk_score} should be < 30`);
      assert.strictEqual(result.rto_risk_category, 'SAFE');
    });
  });

  describe('Engine 3: SpikeShield (Fraud-Spike & Velocity Sentinel)', () => {
    it('should detect card-testing BIN attacks on rapid consecutive card charges from single IP', () => {
      const sentinel = new SpikeShieldEngine();
      const ip = '185.220.101.5';
      const now = Date.now();

      // Fire 6 rapid attempts with different cards
      let lastResult = null;
      for (let i = 1; i <= 6; i++) {
        lastResult = sentinel.evaluateTransaction({
          amount: 50,
          ip_address: ip,
          device_fingerprint: 'dev_bot_01',
          card_bin: '411111',
          card_last4: `100${i}`
        });
      }

      assert.strictEqual(lastResult.is_bin_attack, true);
      assert.strictEqual(lastResult.decision, 'BLOCK');
      assert.ok(lastResult.risk_score >= 80.0);
    });

    it('should evaluate custom merchant DSL rules correctly', () => {
      const sentinel = new SpikeShieldEngine();
      const rule = {
        name: 'Block Above 50K',
        condition_dsl: 'amount > 50000',
        action: 'BLOCK',
        is_active: 1
      };

      const result = sentinel.evaluateTransaction({
        amount: 60000,
        ip_address: '103.21.244.1',
        device_fingerprint: 'dev_custom_01'
      }, [rule]);

      assert.strictEqual(result.decision, 'BLOCK');
      assert.ok(result.risk_factors.some(f => f.factor.includes('BLOCK_ABOVE_50K')));
    });
  });

  describe('Engine 4: RingHunter (Abuse-Ring Sentinel & Graph Intelligence)', () => {
    it('should cluster connected devices, IPs, and mule VPAs into syndicates', () => {
      const hunter = new RingHunterEngine();

      hunter.addNode({ id: 'dev_01', type: 'device', risk_score: 90 });
      hunter.addNode({ id: 'ip_01', type: 'ip', risk_score: 85 });
      hunter.addNode({ id: 'vpa_mule', type: 'vpa', risk_score: 95 });

      hunter.addEdge({ source: 'dev_01', target: 'ip_01', relation: 'SAME_IP' });
      hunter.addEdge({ source: 'dev_01', target: 'vpa_mule', relation: 'USED_VPA' });

      const syndicates = hunter.detectSyndicates();
      assert.strictEqual(syndicates.length, 1);
      assert.strictEqual(syndicates[0].member_count, 3);
      assert.strictEqual(syndicates[0].threat_level, 'CRITICAL');

      const check = hunter.checkEntityRisk('dev_01');
      assert.strictEqual(check.is_syndicate_member, true);
      assert.ok(check.syndicate_multiplier > 1.0);
    });
  });

  describe('Engine 5: The Bar (Honest ML Benchmarks & Net Profit Optimizer)', () => {
    it('should calculate precision, recall, ROC-AUC, and find the optimal net profit threshold', () => {
      // Create a dataset of 100 test samples (10 fraud, 90 legit)
      const records = [];
      for (let i = 1; i <= 100; i++) {
        const isFraud = i <= 10 ? 1 : 0;
        const score = isFraud ? (70 + (i % 25)) : (10 + (i % 30));
        records.push({ predicted_score: score, ground_truth_fraud: isFraud, amount: 2000 });
      }

      const results = MLEvaluationEngine.evaluateHeldOutDataset(records, 60.0, {
        avg_order_value: 2000,
        gross_margin_pct: 0.30,
        dispute_penalty_fee: 1000
      });

      assert.ok(results.current_metrics.precision > 0.8, 'Precision should be > 0.8');
      assert.ok(results.current_metrics.recall > 0.8, 'Recall should be > 0.8');
      assert.ok(results.roc_auc > 0.85, 'ROC-AUC should be > 0.85');
      assert.ok(results.optimal_threshold >= 10 && results.optimal_threshold <= 90);
      assert.strictEqual(results.defense_only_audit.status, 'PASSED');
    });
  });
});
