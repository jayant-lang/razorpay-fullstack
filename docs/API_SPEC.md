# AegisRisk AI — OpenAPI / REST API Specification (v1)

## Base URL
`http://localhost:3000/api/v1`

---

## 1. Authentication Endpoints

### `POST /auth/signup`
Creates a new merchant account.
- **Request Body**: `{ email, password, full_name, merchant_name }`
- **Response**: `{ success: true, data: { user, tokens: { accessToken, refreshToken } } }`

### `POST /auth/login`
Authenticates merchant / analyst.
- **Request Body**: `{ email, password, totp_code? }`
- **Response**: `{ success: true, data: { user, tokens } }` (or `{ requires_2fa: true }`)

### `POST /auth/2fa/setup`
Initializes RFC 6238 TOTP setup.
- **Headers**: `Authorization: Bearer <token>`
- **Response**: `{ success: true, data: { secret, qr_code } }`

### `POST /auth/2fa/verify`
Verifies and enables 2FA.
- **Request Body**: `{ token: "123456" }`
- **Response**: `{ success: true, data: { message, backup_codes } }`

---

## 2. Risk Assessment & Transactions

### `POST /risk/evaluate`
Real-time transaction risk scoring API.
- **Headers**: `Authorization: Bearer <token>`, `Idempotency-Key: <uuid>`
- **Request Body**:
```json
{
  "amount": 2499,
  "currency": "INR",
  "payment_method": "upi",
  "upi_vpa": "customer@okhdfcbank",
  "shipping_pincode": "110001",
  "shipping_address": "Flat 402, Royal Palms, New Delhi",
  "device_fingerprint": "dev_fp_99a8b"
}
```
- **Response**:
```json
{
  "success": true,
  "data": {
    "transaction_id": "pay_rzp_1720000000",
    "risk_score": 18.5,
    "risk_level": "SAFE",
    "decision": "ALLOW",
    "risk_factors": [
      { "factor": "PREPAID_DISCOUNT", "impact": "-10.0" }
    ],
    "velocity_metrics": { "ip_1m": 1, "device_5m": 1 },
    "syndicate_detected": false
  }
}
```

---

## 3. DefendAI Chargebacks & Disputes

### `GET /disputes`
Returns list of actionable chargebacks.

### `POST /disputes/:id/compile`
Compiles full evidence dossier, calculates win probability, and generates representment letter.

### `POST /disputes/:id/submit`
Submits finalized representment package to card network / Razorpay.

---

## 4. Webhooks & Simulators

### `POST /webhooks/razorpay`
Ingests Razorpay webhooks (`payment.captured`, `dispute.created`, `dispute.won`).
- **Headers**: `X-Razorpay-Signature: <hmac-sha256-hex>`

### `POST /simulator/attack`
Simulates attacks in the test sandbox:
- `BIN_ATTACK_BURST`
- `RTO_WARDROBING_SCAM`
- `DISPUTE_WEBHOOK_SIMULATION`
