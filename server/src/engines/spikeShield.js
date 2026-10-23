/**
 * AegisRisk AI - SpikeShield: Fraud-Spike & Velocity Sentinel
 * In-memory sliding-window velocity tracker, BIN/card testing anomaly detector,
 * and automated circuit breaker engine.
 */

class SpikeShieldEngine {
  constructor() {
    // Sliding window velocity buckets: Map<key, Array<timestamp>>
    this.velocityStore = new Map();
    // BIN Attack Tracker: Map<ip_address, { attempts: Array<timestamp>, uniqueCards: Set<string> }>
    this.binAttackStore = new Map();
    // Circuit breaker state
    this.circuitBreakerActive = false;
    this.circuitBreakerActivatedAt = 0;
    this.circuitBreakerReason = '';
  }

  /**
   * Cleans up expired timestamps older than 24 hours to prevent memory leaks
   */
  cleanupExpiredBuckets() {
    const now = Date.now();
    const oneDayAgo = now - 86400000;

    for (const [key, timestamps] of this.velocityStore.entries()) {
      const active = timestamps.filter(t => t > oneDayAgo);
      if (active.length === 0) {
        this.velocityStore.delete(key);
      } else {
        this.velocityStore.set(key, active);
      }
    }

    for (const [ip, data] of this.binAttackStore.entries()) {
      const activeAttempts = data.attempts.filter(t => t > oneDayAgo);
      if (activeAttempts.length === 0) {
        this.binAttackStore.delete(ip);
      } else {
        data.attempts = activeAttempts;
      }
    }
  }

  /**
   * Records a transaction event in sliding windows
   */
  recordEvent(key, timestamp = Date.now()) {
    if (!this.velocityStore.has(key)) {
      this.velocityStore.set(key, []);
    }
    this.velocityStore.get(key).push(timestamp);
  }

  /**
   * Retrieves count of events in the given window (in milliseconds)
   */
  getVelocity(key, windowMs) {
    const timestamps = this.velocityStore.get(key) || [];
    const cutoff = Date.now() - windowMs;
    return timestamps.filter(t => t >= cutoff).length;
  }

  /**
   * Evaluates a transaction against velocity spikes, BIN attacks, and custom rules
   */
  evaluateTransaction(txn, customRules = []) {
    const now = Date.now();
    const ip = txn.ip_address || '127.0.0.1';
    const device = txn.device_fingerprint || 'unknown_device';
    const vpa = txn.upi_vpa || '';
    const cardLast4 = txn.card_last4 || '';
    const amount = Number(txn.amount) || 0;

    // Record keys
    this.recordEvent(`ip:${ip}`, now);
    this.recordEvent(`device:${device}`, now);
    if (vpa) this.recordEvent(`vpa:${vpa}`, now);
    if (txn.card_bin) this.recordEvent(`bin:${txn.card_bin}`, now);

    // Track BIN attack patterns
    if (!this.binAttackStore.has(ip)) {
      this.binAttackStore.set(ip, { attempts: [] });
    }
    const ipTracker = this.binAttackStore.get(ip);
    ipTracker.attempts.push({ timestamp: now, cardLast4 });

    // Compute velocity metrics
    const ipVelocity1m = this.getVelocity(`ip:${ip}`, 60000);
    const ipVelocity1h = this.getVelocity(`ip:${ip}`, 3600000);
    const deviceVelocity5m = this.getVelocity(`device:${device}`, 300000);
    const deviceVelocity1h = this.getVelocity(`device:${device}`, 3600000);
    const vpaVelocity1h = vpa ? this.getVelocity(`vpa:${vpa}`, 3600000) : 0;

    let riskScore = 15.0; // baseline safe score
    const factors = [];
    let isBinAttack = false;
    let decision = 'ALLOW';

    // 1. Card Testing / BIN Attack Anomaly Check (10-min window)
    const recentAttempts = ipTracker.attempts.filter(a => a.timestamp >= (now - 600000));
    const ipAttempts10m = recentAttempts.length;
    const uniqueCardsInWindow = new Set(recentAttempts.map(a => a.cardLast4).filter(Boolean)).size;

    if (ipAttempts10m >= 5 && uniqueCardsInWindow >= 3 && amount <= 500) {
      isBinAttack = true;
      riskScore += 65.0;
      factors.push({
        factor: 'BIN_CARD_TESTING_ATTACK',
        impact: '+65.0 pts',
        detail: `Detected automated card testing botnet: ${ipAttempts10m} small charges across ${uniqueCardsInWindow} unique cards in 10 minutes from ${ip}.`
      });
      // Auto-trigger circuit breaker if intense
      if (ipAttempts10m >= 12) {
        this.circuitBreakerActive = true;
        this.circuitBreakerActivatedAt = now;
        this.circuitBreakerReason = `Automated BIN attack spike from IP ${ip}`;
      }
    }

    // 2. High Velocity Spikes
    if (deviceVelocity5m >= 4) {
      const penalty = deviceVelocity5m * 12.0;
      riskScore += penalty;
      factors.push({
        factor: 'DEVICE_VELOCITY_SPIKE',
        impact: `+${penalty.toFixed(1)} pts`,
        detail: `${deviceVelocity5m} transactions in 5 minutes on the same hardware fingerprint.`
      });
    }

    if (ipVelocity1m >= 5) {
      riskScore += 35.0;
      factors.push({
        factor: 'IP_BURST_ATTACK',
        impact: '+35.0 pts',
        detail: `${ipVelocity1m} transaction requests within 60 seconds from IP ${ip}.`
      });
    }

    if (vpaVelocity1h >= 5) {
      riskScore += 40.0;
      factors.push({
        factor: 'VPA_VELOCITY_ABUSE',
        impact: '+40.0 pts',
        detail: `UPI VPA ${vpa} used ${vpaVelocity1h} times across multiple sessions in 1 hour.`
      });
    }

    // 3. High Value & Method Anomaly
    if (amount > 100000) {
      riskScore += 20.0;
      factors.push({
        factor: 'HIGH_TICKET_TRANSACTION',
        impact: '+20.0 pts',
        detail: `High ticket transaction of ₹${amount.toLocaleString('en-IN')}. Requires enhanced verification.`
      });
    }

    // 4. Evaluate Custom Configured Rules
    for (const rule of customRules) {
      if (!rule.is_active) continue;
      const triggered = this.evaluateRuleDsl(rule.condition_dsl, {
        amount,
        ip_velocity_1h: ipVelocity1h,
        device_velocity_1h: deviceVelocity1h,
        risk_score: riskScore,
        payment_method: txn.payment_method || 'upi',
        is_bin_attack: isBinAttack
      });

      if (triggered) {
        factors.push({
          factor: `CUSTOM_RULE_${rule.name.toUpperCase().replace(/\s+/g, '_')}`,
          impact: '+Rule Override',
          detail: `Triggered merchant policy: "${rule.name}" (${rule.action})`
        });
        if (rule.action === 'BLOCK') {
          riskScore = Math.max(riskScore, 90.0);
          decision = 'BLOCK';
        } else if (rule.action === 'CHALLENGE_2FA' && decision !== 'BLOCK') {
          decision = 'CHALLENGE_2FA';
        }
      }
    }

    // 5. Final Score & Circuit Breaker Check
    const finalScore = Math.min(99.9, Math.max(1.0, parseFloat(riskScore.toFixed(1))));

    if (this.circuitBreakerActive && (now - this.circuitBreakerActivatedAt) < 300000) {
      // Circuit breaker is active for 5 mins
      decision = 'BLOCK';
      factors.push({
        factor: 'SYSTEM_CIRCUIT_BREAKER_ENGAGED',
        impact: 'FORCED BLOCK',
        detail: `Circuit breaker active: ${this.circuitBreakerReason}. All automated traffic temporarily isolated.`
      });
    } else if (decision !== 'BLOCK') {
      if (finalScore >= 80.0 || isBinAttack) {
        decision = 'BLOCK';
      } else if (finalScore >= 50.0 || deviceVelocity5m >= 3) {
        decision = 'CHALLENGE_2FA';
      } else if (finalScore >= 35.0) {
        decision = 'ALLOW';
      } else {
        decision = 'ALLOW';
      }
    }

    let riskLevel = 'SAFE';
    if (finalScore >= 80) riskLevel = 'CRITICAL';
    else if (finalScore >= 60) riskLevel = 'HIGH';
    else if (finalScore >= 40) riskLevel = 'MEDIUM';
    else if (finalScore >= 20) riskLevel = 'LOW';

    return {
      risk_score: finalScore,
      risk_level: riskLevel,
      decision,
      is_bin_attack: isBinAttack,
      velocity_metrics: {
        ip_1m: ipVelocity1m,
        ip_1h: ipVelocity1h,
        device_5m: deviceVelocity5m,
        device_1h: deviceVelocity1h,
        vpa_1h: vpaVelocity1h
      },
      circuit_breaker: {
        is_active: this.circuitBreakerActive,
        reason: this.circuitBreakerReason
      },
      risk_factors: factors
    };
  }

  /**
   * Evaluates simple DSL condition: e.g. "amount > 50000 AND device_velocity_1h > 3"
   */
  evaluateRuleDsl(dsl, ctx) {
    if (!dsl || typeof dsl !== 'string') return false;
    try {
      // Safe tokenization and parser without eval
      const clauses = dsl.split(/\s+AND\s+/i);
      for (const clause of clauses) {
        const match = clause.trim().match(/^([a-zA-Z0-9_]+)\s*(>|<|>=|<=|==|!=)\s*(['"]?[a-zA-Z0-9_.-]+['"]?)$/);
        if (!match) continue;
        const [, variable, operator, rawVal] = match;
        const value = rawVal.replace(/['"]/g, '');
        const ctxVal = ctx[variable.toLowerCase()];

        if (ctxVal === undefined) return false;

        const numCtx = Number(ctxVal);
        const numVal = Number(value);

        if (!isNaN(numCtx) && !isNaN(numVal)) {
          if (operator === '>' && !(numCtx > numVal)) return false;
          if (operator === '<' && !(numCtx < numVal)) return false;
          if (operator === '>=' && !(numCtx >= numVal)) return false;
          if (operator === '<=' && !(numCtx <= numVal)) return false;
          if (operator === '==' && !(numCtx === numVal)) return false;
          if (operator === '!=' && !(numCtx !== numVal)) return false;
        } else {
          const strCtx = String(ctxVal).toLowerCase();
          const strVal = String(value).toLowerCase();
          if (operator === '==' && strCtx !== strVal) return false;
          if (operator === '!=' && strCtx === strVal) return false;
        }
      }
      return true;
    } catch {
      return false;
    }
  }
}

const spikeShield = new SpikeShieldEngine();

// Periodic cleanup every 10 minutes
setInterval(() => {
  spikeShield.cleanupExpiredBuckets();
}, 600000);

module.exports = {
  SpikeShieldEngine,
  spikeShield
};
