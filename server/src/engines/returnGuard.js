/**
 * AegisRisk AI - ReturnGuard: RTO & Return Abuse Scorer
 * Evaluates delivery failure / Return-To-Origin risk, wardrobe return abuse,
 * address quality anomalies, and dynamically triggers COD-to-Prepaid conversion friction.
 */

// High-Risk / High-RTO Indian Pincode Regions & Tier Logistics Database
const PINCODE_RISK_DB = {
  // Known high-RTO hubs (Tier 3 remote / logistics bottleneck areas)
  '847101': { state: 'Bihar', city: 'Darbhanga', risk_index: 0.78, tier: 'Tier 3', historical_rto_rate: '42%' },
  '800001': { state: 'Bihar', city: 'Patna', risk_index: 0.45, tier: 'Tier 2', historical_rto_rate: '22%' },
  '201301': { state: 'Uttar Pradesh', city: 'Noida', risk_index: 0.18, tier: 'Tier 1', historical_rto_rate: '8%' },
  '110001': { state: 'Delhi', city: 'New Delhi', risk_index: 0.12, tier: 'Tier 1', historical_rto_rate: '5%' },
  '560001': { state: 'Karnataka', city: 'Bengaluru', risk_index: 0.10, tier: 'Tier 1', historical_rto_rate: '4%' },
  '400001': { state: 'Maharashtra', city: 'Mumbai', risk_index: 0.11, tier: 'Tier 1', historical_rto_rate: '5%' },
  '700001': { state: 'West Bengal', city: 'Kolkata', risk_index: 0.22, tier: 'Tier 1', historical_rto_rate: '11%' },
  '248001': { state: 'Uttarakhand', city: 'Dehradun', risk_index: 0.29, tier: 'Tier 2', historical_rto_rate: '14%' },
  '190001': { state: 'Jammu & Kashmir', city: 'Srinagar', risk_index: 0.72, tier: 'Tier 3', historical_rto_rate: '38%' },
  '781001': { state: 'Assam', city: 'Guwahati', risk_index: 0.52, tier: 'Tier 2', historical_rto_rate: '26%' }
};

class ReturnGuardEngine {
  /**
   * Scores an order for RTO risk and serial return abuse
   */
  static scoreOrder(orderData, customerProfile = {}) {
    const {
      order_amount = 1500,
      payment_type = 'COD',
      delivery_pincode = '110001',
      address_line = '',
      customer_phone = '',
      customer_email = '',
      category = 'Apparel'
    } = orderData;

    let riskScore = 20.0; // Baseline base risk
    const explanations = [];

    // 1. Pincode & Regional Logistics Analysis
    const pincodeData = PINCODE_RISK_DB[delivery_pincode] || {
      state: 'Unknown',
      city: 'Regional District',
      risk_index: 0.35,
      tier: 'Tier 2',
      historical_rto_rate: '18%'
    };

    const regionalFactor = pincodeData.risk_index * 35.0;
    riskScore += regionalFactor;
    if (pincodeData.risk_index > 0.5) {
      explanations.push({
        feature: 'High-RTO Regional Zone',
        impact: `+${regionalFactor.toFixed(1)} pts`,
        description: `Pincode ${delivery_pincode} (${pincodeData.city}) has historical ${pincodeData.historical_rto_rate} return-to-origin rate.`
      });
    }

    // 2. Payment Method Vulnerability (COD vs Prepaid)
    if (payment_type.toUpperCase() === 'COD') {
      const codSurcharge = order_amount > 3000 ? 25.0 : 15.0;
      riskScore += codSurcharge;
      explanations.push({
        feature: 'Cash on Delivery (COD) Selected',
        impact: `+${codSurcharge.toFixed(1)} pts`,
        description: `Zero buyer commitment on order placement; ${order_amount > 3000 ? 'High order value increases customer rejection likelihood' : 'Standard COD rejection risk'}.`
      });
    } else {
      riskScore -= 18.0;
      explanations.push({
        feature: 'Prepaid Digital Payment (UPI/Card)',
        impact: `-18.0 pts`,
        description: 'Customer pre-committed funds upfront, reducing RTO probability by 82%.'
      });
    }

    // 3. Address Quality & Anomaly Detection
    const addressIssues = [];
    if (!address_line || address_line.length < 15) {
      addressIssues.push('Short address (< 15 characters)');
    }
    if (!/\d+/.test(address_line)) {
      addressIssues.push('Missing house/plot number');
    }
    if (/(test|dummy|xyz|sample|asdf|near)/i.test(address_line)) {
      addressIssues.push('Contains placeholder or vague landmark strings');
    }

    if (addressIssues.length > 0) {
      const addrPenalty = addressIssues.length * 10.0;
      riskScore += addrPenalty;
      explanations.push({
        feature: 'Incomplete / Vague Delivery Address',
        impact: `+${addrPenalty.toFixed(1)} pts`,
        description: addressIssues.join(', ')
      });
    } else {
      riskScore -= 5.0;
      explanations.push({
        feature: 'Detailed House & Landmark Address',
        impact: `-5.0 pts`,
        description: 'Address contains house number, street, and clear delivery identifiers.'
      });
    }

    // 4. Wardrobe / Serial Return Abuse Check
    const pastOrders = customerProfile.total_orders || 0;
    const pastReturns = customerProfile.returned_orders || 0;
    const returnRate = pastOrders > 0 ? (pastReturns / pastOrders) : 0;

    if (pastOrders >= 3 && returnRate > 0.5) {
      riskScore += 30.0;
      explanations.push({
        feature: 'Serial Return / Wardrobing Abuse History',
        impact: '+30.0 pts',
        description: `Customer has returned ${pastReturns} of ${pastOrders} past orders (${(returnRate * 100).toFixed(0)}% return rate).`
      });
    } else if (pastOrders >= 2 && pastReturns === 0) {
      riskScore -= 15.0;
      explanations.push({
        feature: 'Loyal Zero-Return Customer History',
        impact: '-15.0 pts',
        description: `${pastOrders} past fulfilled orders with 0 returns.`
      });
    }

    // Clamp score
    const finalScore = Math.min(99.0, Math.max(5.0, parseFloat(riskScore.toFixed(1))));

    // 5. Category & Recommended Action
    let categoryClassification = 'SAFE';
    let recommendedAction = 'APPROVE_COD';
    let incentiveOffer = null;

    if (finalScore >= 75.0) {
      categoryClassification = 'EXTREME';
      recommendedAction = payment_type === 'COD' ? 'BLOCK_COD' : 'FLAG_FOR_MANUAL_REVIEW';
    } else if (finalScore >= 55.0) {
      categoryClassification = 'HIGH';
      recommendedAction = 'REQUIRE_WHATSAPP_OTP';
      incentiveOffer = {
        type: 'UPI_PREPAID_DISCOUNT',
        amount: 50,
        message: 'Convert to Instant UPI payment and get Flat ₹50 Cashback!'
      };
    } else if (finalScore >= 35.0) {
      categoryClassification = 'MODERATE';
      recommendedAction = 'NUDGE_PREPAID_DISCOUNT';
      incentiveOffer = {
        type: 'FREE_EXPRESS_SHIPPING',
        amount: 0,
        message: 'Pay online via UPI for free express delivery.'
      };
    }

    return {
      rto_risk_score: finalScore,
      rto_risk_category: categoryClassification,
      recommended_action: recommendedAction,
      incentive_offer: incentiveOffer,
      pincode_insights: pincodeData,
      explanations,
      estimated_rto_cost: Math.round(order_amount * 0.22 + 90) // Forward shipping + Reverse shipping + packaging loss
    };
  }
}

module.exports = {
  ReturnGuardEngine,
  PINCODE_RISK_DB
};
