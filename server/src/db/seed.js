/**
 * AegisRisk AI - Database Seeder & Benchmark Data Generator
 * Populates 5,000+ realistic transactions with ground-truth fraud labels,
 * historical chargeback disputes, Indian pincode RTO orders, custom fraud rules,
 * syndicate graph nodes/edges, and secure default enterprise users with bcrypt hashes.
 */

const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const { execute, transaction } = require('./database');
const { runMigrations } = require('./migrations');
const { DefendAIEngine } = require('../engines/defendAI');
const { ReturnGuardEngine } = require('../engines/returnGuard');

const seedDatabase = async () => {
  await runMigrations();
  console.log('🌱 Seeding AegisRisk AI enterprise database...');

  // 1. Create Default Role-Based Users
  const adminPassHash = await bcrypt.hash('Admin@Pass1234!', 10);
  const officerPassHash = await bcrypt.hash('RiskOfficer@1234!', 10);
  const merchantPassHash = await bcrypt.hash('Merchant@1234!', 10);

  const now = Date.now();
  const adminId = 'usr_admin_001';
  const officerId = 'usr_officer_002';
  const merchantId = 'usr_merchant_003';

  await execute(`
    INSERT OR REPLACE INTO users (
      id, email, password_hash, full_name, merchant_name, role,
      is_email_verified, is_two_factor_enabled, created_at, updated_at
    ) VALUES 
    (?, 'admin@aegisrisk.ai', ?, 'Aegis Security Admin', 'Aegis Sentinel HQ', 'admin', 1, 0, ?, ?),
    (?, 'officer@aegisrisk.ai', ?, 'Devansh Verma (Lead Risk Analyst)', 'Razorpay Merchant Guild', 'risk_officer', 1, 0, ?, ?),
    (?, 'merchant@fashionkart.in', ?, 'Rohan Malhotra', 'FashionKart India Pvt Ltd', 'merchant', 1, 0, ?, ?)
  `, [adminId, adminPassHash, now, now, officerId, officerPassHash, now, now, merchantId, merchantPassHash, now, now]);

  // 2. Pre-configure Custom Merchant Fraud Rules
  await execute(`
    INSERT OR REPLACE INTO fraud_rules (id, user_id, name, description, condition_dsl, action, priority, is_active, trigger_count, created_at)
    VALUES
    ('rule_01', ?, 'Block High Velocity Card Testing', 'Immediately block automated bot bursts from single IP', 'is_bin_attack == true', 'BLOCK', 1, 1, 142, ?),
    ('rule_02', ?, 'Step-Up 2FA for High-Ticket Orders', 'Trigger mandatory biometric/3DS challenge above ₹50,000', 'amount > 50000', 'CHALLENGE_2FA', 2, 1, 89, ?),
    ('rule_03', ?, 'Enforce Prepaid on Critical Device Velocity', 'Disable COD when device fingerprint velocity exceeds threshold', 'device_velocity_1h > 3', 'REQUIRE_PREPAID', 3, 1, 57, ?)
  `, [merchantId, now, merchantId, now, merchantId, now]);

  // 3. Pre-seed Syndicate Graph Intelligence Nodes and Edges
  const syndicateNodes = [
    { id: 'dev_syn_alpha_01', label: 'Device: OnePlus 11 (Spoofed)', type: 'device', risk_score: 95.0, cluster_id: 'SYN-RING-01' },
    { id: 'dev_syn_alpha_02', label: 'Device: Samsung A54 (Emulator)', type: 'device', risk_score: 92.0, cluster_id: 'SYN-RING-01' },
    { id: 'ip_syn_alpha', label: 'IP: 185.220.101.5 (Tor Exit)', type: 'ip', risk_score: 98.0, cluster_id: 'SYN-RING-01' },
    { id: 'vpa_syn_alpha_mule', label: 'VPA: fastcash991@ybl (Mule)', type: 'vpa', risk_score: 96.0, cluster_id: 'SYN-RING-01' },
    { id: 'phone_syn_alpha_01', label: 'Phone: +91 98110 01122', type: 'phone', risk_score: 88.0, cluster_id: 'SYN-RING-01' },
    
    { id: 'dev_syn_beta_01', label: 'Device: iPhone 14 Pro (Wardrobing Ring)', type: 'device', risk_score: 85.0, cluster_id: 'SYN-RING-02' },
    { id: 'ip_syn_beta', label: 'IP: 103.44.112.9 (Shared Subnet)', type: 'ip', risk_score: 75.0, cluster_id: 'SYN-RING-02' },
    { id: 'phone_syn_beta_01', label: 'Phone: +91 98765 43210', type: 'phone', risk_score: 82.0, cluster_id: 'SYN-RING-02' },
    { id: 'phone_syn_beta_02', label: 'Phone: +91 98765 43211', type: 'phone', risk_score: 80.0, cluster_id: 'SYN-RING-02' }
  ];

  for (const n of syndicateNodes) {
    await execute(`
      INSERT OR REPLACE INTO syndicate_nodes (id, label, type, risk_score, cluster_id, created_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `, [n.id, n.label, n.type, n.risk_score, n.cluster_id, now]);
  }

  const syndicateEdges = [
    { source: 'dev_syn_alpha_01', target: 'ip_syn_alpha', relation: 'CONNECTED_FROM_IP', cluster_id: 'SYN-RING-01' },
    { source: 'dev_syn_alpha_02', target: 'ip_syn_alpha', relation: 'CONNECTED_FROM_IP', cluster_id: 'SYN-RING-01' },
    { source: 'phone_syn_alpha_01', target: 'dev_syn_alpha_01', relation: 'USED_DEVICE', cluster_id: 'SYN-RING-01' },
    { source: 'phone_syn_alpha_01', target: 'vpa_syn_alpha_mule', relation: 'LINKED_MULE_VPA', cluster_id: 'SYN-RING-01' },
    
    { source: 'phone_syn_beta_01', target: 'dev_syn_beta_01', relation: 'USED_DEVICE', cluster_id: 'SYN-RING-02' },
    { source: 'phone_syn_beta_02', target: 'dev_syn_beta_01', relation: 'USED_DEVICE', cluster_id: 'SYN-RING-02' },
    { source: 'dev_syn_beta_01', target: 'ip_syn_beta', relation: 'CONNECTED_FROM_IP', cluster_id: 'SYN-RING-02' }
  ];

  for (const e of syndicateEdges) {
    await execute(`
      INSERT OR REPLACE INTO syndicate_edges (id, source, target, relation, weight, cluster_id, created_at)
      VALUES (?, ?, ?, ?, 1.0, ?, ?)
    `, [`edge_${e.source}_${e.target}`, e.source, e.target, e.relation, e.cluster_id, now]);
  }

  // 4. Generate 5,000+ realistic Benchmark Transactions with Ground Truth Labels
  console.log('⚡ Generating 5,000+ realistic benchmark transactions & dispute dossiers...');

  const indianFirstNames = ['Aarav', 'Vivaan', 'Aditya', 'Vihaan', 'Arjun', 'Sai', 'Reyansh', 'Ayaan', 'Krishna', 'Ishaan', 'Ananya', 'Diya', 'Gauri', 'Aditi', 'Pooja', 'Priya', 'Sneha', 'Riya', 'Kavya', 'Deepika', 'Rohit', 'Devansh', 'Karan', 'Vikram', 'Meera'];
  const indianLastNames = ['Sharma', 'Verma', 'Gupta', 'Malhotra', 'Mehta', 'Chopra', 'Nair', 'Iyer', 'Patel', 'Reddy', 'Singh', 'Kumar', 'Tyagi', 'Deshmukh', 'Joshi', 'Mukherjee', 'Bose'];
  const pincodes = ['110001', '560001', '400001', '201301', '700001', '847101', '800001', '248001', '190001', '781001'];
  const methods = ['upi', 'card', 'netbanking', 'wallet', 'cod'];

  const txnsToInsert = [];
  const disputesToInsert = [];
  const rtoOrdersToInsert = [];

  // Generate 5,000 transactions
  for (let i = 1; i <= 5000; i++) {
    const fName = indianFirstNames[i % indianFirstNames.length];
    const lName = indianLastNames[(i * 3) % indianLastNames.length];
    const fullName = `${fName} ${lName}`;
    const email = `${fName.toLowerCase()}.${lName.toLowerCase()}${i % 99}@gmail.com`;
    const phone = `+91 98${(10000000 + (i * 739) % 89999999).toString().substring(0, 8)}`;
    const pincode = pincodes[i % pincodes.length];
    const method = methods[i % methods.length];
    
    // Determine realistic ground truth fraud status (approx 8.5% fraud rate)
    const isGroundTruthFraud = (i % 12 === 0) ? 1 : 0;
    const isHighRiskPincode = ['847101', '190001'].includes(pincode);

    // Calculate score
    let baseScore = isGroundTruthFraud ? (65.0 + (i % 30)) : (10.0 + (i % 25));
    if (isHighRiskPincode) baseScore += 15.0;
    if (method === 'cod') baseScore += 10.0;
    
    const riskScore = Math.min(99.0, Math.max(2.0, parseFloat(baseScore.toFixed(1))));
    
    let decision = 'ALLOW';
    if (riskScore >= 75.0) decision = 'BLOCK';
    else if (riskScore >= 50.0) decision = 'CHALLENGE_2FA';
    else if (riskScore >= 35.0 && method === 'cod') decision = 'PREPAID_ONLY';

    let status = 'captured';
    if (decision === 'BLOCK') status = 'blocked';
    else if (isGroundTruthFraud && (i % 4 === 0)) status = 'disputed';
    else if (i % 20 === 0) status = 'refunded';

    const txnId = `pay_rzp_${(100000 + i).toString()}`;
    const amount = isGroundTruthFraud ? (12000 + (i % 40000)) : (800 + (i % 6500));
    const txnTime = now - (i * 120000); // spread across past days

    const vpa = method === 'upi' ? `${fName.toLowerCase()}${i % 50}@okhdfcbank` : null;
    const cardLast4 = method === 'card' ? (1000 + (i % 8999)).toString() : null;
    const cardBin = method === 'card' ? (411111 + (i % 50)).toString() : null;
    const ip = `103.${(i % 150) + 10}.${(i % 200) + 20}.${(i % 250) + 1}`;
    const deviceFp = `dev_fp_${crypto.createHash('md5').update(`${email}_${i % 80}`).digest('hex').substring(0, 12)}`;

    const riskFactors = JSON.stringify([
      { factor: isGroundTruthFraud ? 'VELOCITY_CLUSTER_SPIKE' : 'STANDARD_TRAFFIC', impact: isGroundTruthFraud ? '+35.0' : '+0.0' },
      { factor: method === 'cod' ? 'COD_RISK_SURCHARGE' : 'PREPAID_DISCOUNT', impact: method === 'cod' ? '+15.0' : '-10.0' },
      { factor: isHighRiskPincode ? 'REGIONAL_RTO_HOTSPOT' : 'METRO_TIER1_DELIVERY', impact: isHighRiskPincode ? '+18.0' : '-5.0' }
    ]);

    txnsToInsert.push([
      txnId, merchantId, amount, 'INR', method, `cust_${i}`, email, phone,
      vpa, cardBin, cardLast4, 'Visa', ip, deviceFp, pincode,
      `Flat ${i % 500}, Royal Enclave, Street ${i % 20}`, riskScore,
      riskScore >= 75 ? 'CRITICAL' : riskScore >= 50 ? 'HIGH' : riskScore >= 30 ? 'MEDIUM' : 'SAFE',
      decision, riskFactors, status, isGroundTruthFraud, method === 'cod' ? 1 : 0,
      `order_rzp_${i}`, `pay_rzp_${i}`, txnTime
    ]);

    // Create realistic dispute record if disputed
    if (status === 'disputed' || (isGroundTruthFraud && i % 3 === 0 && disputesToInsert.length < 50)) {
      const dispId = `disp_rzp_${(2000 + disputesToInsert.length)}`;
      const reasonCode = (i % 2 === 0) ? '10.4' : '13.1';
      const dossier = DefendAIEngine.evaluateAndCompileDossier(
        { id: dispId, reason_code: reasonCode, amount },
        { id: txnId, amount, ip_address: ip, device_fingerprint: deviceFp, shipping_address: `Flat ${i % 500}, Royal Enclave, Street ${i % 20}` },
        { successful_orders_count: (i % 5) + 1 },
        { pod_status: 'DELIVERED_SIGNED', courier: 'Delhivery Express Logistics', awb: `DEL-AWB-${990000 + i}`, delivered: true }
      );

      disputesToInsert.push([
        dispId, txnId, merchantId, amount, 'INR', reasonCode,
        reasonCode === '10.4' ? 'Other Fraud - Card Absent' : 'Merchandise Not Received',
        'Visa', 'chargeback', (i % 2 === 0) ? 'under_review' : 'submitted',
        txnTime + 604800000, dossier.win_probability, 'compiled', JSON.stringify(dossier),
        now - 86400000, txnTime
      ]);
    }

    // Create RTO orders
    if (method === 'cod' && rtoOrdersToInsert.length < 100) {
      const rtoId = `order_rto_${(3000 + rtoOrdersToInsert.length)}`;
      const rtoResult = ReturnGuardEngine.scoreOrder({
        order_amount: amount,
        payment_type: 'COD',
        delivery_pincode: pincode,
        address_line: `Flat ${i % 500}, Royal Enclave, Street ${i % 20}`,
        customer_phone: phone,
        customer_email: email
      });

      rtoOrdersToInsert.push([
        rtoId, merchantId, amount, fullName, phone, email,
        pincode, pincode === '847101' ? 'Darbhanga' : pincode === '110001' ? 'New Delhi' : 'Bengaluru',
        pincode === '847101' ? 'Bihar' : pincode === '110001' ? 'Delhi' : 'Karnataka',
        `Flat ${i % 500}, Royal Enclave, Street ${i % 20}`, 'COD',
        rtoResult.rto_risk_score, rtoResult.rto_risk_category, rtoResult.recommended_action,
        'Delhivery', isHighRiskPincode ? 'rto_initiated' : 'in_transit', txnTime
      ]);
    }
  }

  // Batch insert transactions in an ACID transaction
  await transaction(async ({ execute }) => {
    for (const t of txnsToInsert) {
      await execute(`
        INSERT OR REPLACE INTO transactions (
          id, user_id, amount, currency, payment_method, customer_id, customer_email, customer_phone,
          upi_vpa, card_bin, card_last4, card_network, ip_address, device_fingerprint, shipping_pincode,
          shipping_address, risk_score, risk_level, decision, risk_factors, status, is_ground_truth_fraud,
          is_cod, razorpay_order_id, razorpay_payment_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, t);
    }

    for (const d of disputesToInsert) {
      await execute(`
        INSERT OR REPLACE INTO disputes (
          id, transaction_id, user_id, amount, currency, reason_code, reason_description,
          network, phase, status, due_by, win_probability, evidence_status, dossier_data,
          submitted_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, d);
    }

    for (const r of rtoOrdersToInsert) {
      await execute(`
        INSERT OR REPLACE INTO rto_orders (
          id, user_id, order_amount, customer_name, customer_phone, customer_email,
          delivery_pincode, delivery_city, delivery_state, address_line, payment_type,
          rto_risk_score, rto_risk_category, recommended_action, courier_partner,
          delivery_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `, r);
    }
  });

  console.log(`✅ Database successfully seeded with 5,000 transactions, ${disputesToInsert.length} disputes, ${rtoOrdersToInsert.length} RTO records.`);
};

// Run if called directly
if (require.main === module) {
  seedDatabase().catch((err) => {
    console.error('❌ Seeding failed:', err);
    process.exit(1);
  });
}

module.exports = { seedDatabase };
