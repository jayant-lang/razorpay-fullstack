/**
 * AegisRisk AI - API Integration Tests
 */

const { describe, it, before } = require('node:test');
const assert = require('node:assert');
const request = require('supertest');
const { app } = require('../../server/src/index');
const { runMigrations } = require('../../server/src/db/migrations');
const { seedDatabase } = require('../../server/src/db/seed');

describe('API Integration Test Suite', () => {
  let authToken = '';

  const getAuthToken = async () => {
    if (authToken) return authToken;
    const res = await request(app)
      .post('/api/v1/auth/login')
      .send({
        email: 'merchant@fashionkart.in',
        password: 'Merchant@1234!'
      });

    if (res.body?.data?.tokens?.accessToken) {
      authToken = res.body.data.tokens.accessToken;
    }
    return authToken;
  };

  before(async () => {
    await runMigrations();
    await seedDatabase();
    await getAuthToken();
  });

  describe('Health & Metrics Endpoints', () => {
    it('GET /api/v1/health should return 200 and healthy database status', async () => {
      const res = await request(app).get('/api/v1/health');
      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.status, 'HEALTHY');
      assert.strictEqual(res.body.checks.database.status, 'UP');
    });

    it('GET /api/v1/metrics should return Prometheus metrics text', async () => {
      const res = await request(app).get('/api/v1/metrics');
      assert.strictEqual(res.status, 200);
      assert.ok(res.text.includes('aegis_transactions_total'));
    });
  });

  describe('Risk Evaluation Endpoints', () => {
    it('POST /api/v1/risk/evaluate should evaluate transaction and return decision', async () => {
      const token = await getAuthToken();
      const res = await request(app)
        .post('/api/v1/risk/evaluate')
        .set('Authorization', `Bearer ${token}`)
        .send({
          amount: 2499,
          payment_method: 'upi',
          upi_vpa: 'testuser@okhdfcbank',
          shipping_pincode: '110001'
        });

      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(typeof res.body.data.risk_score === 'number');
      assert.ok(['ALLOW', 'CHALLENGE_2FA', 'PREPAID_ONLY', 'BLOCK'].includes(res.body.data.decision));
    });

    it('GET /api/v1/risk/transactions should return paginated transactions', async () => {
      const token = await getAuthToken();
      const res = await request(app)
        .get('/api/v1/risk/transactions?page=1&limit=5')
        .set('Authorization', `Bearer ${token}`);

      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(Array.isArray(res.body.data.transactions));
      assert.ok(res.body.data.transactions.length <= 5);
    });
  });

  describe('DefendAI Dispute Endpoints', () => {
    it('GET /api/v1/disputes should list actionable chargebacks', async () => {
      const token = await getAuthToken();
      const res = await request(app)
        .get('/api/v1/disputes')
        .set('Authorization', `Bearer ${token}`);

      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(Array.isArray(res.body.data.disputes));
    });
  });

  describe('The Bar ML Benchmark Endpoints', () => {
    it('GET /api/v1/benchmarks/evaluate should return precision/recall on 5,000 records', async () => {
      const token = await getAuthToken();
      const res = await request(app)
        .get('/api/v1/benchmarks/evaluate?threshold=60')
        .set('Authorization', `Bearer ${token}`);

      assert.strictEqual(res.status, 200);
      assert.strictEqual(res.body.success, true);
      assert.ok(res.body.data.evaluation.roc_auc > 0.8);
      assert.ok(typeof res.body.data.evaluation.max_net_profit === 'number');
    });
  });
});
