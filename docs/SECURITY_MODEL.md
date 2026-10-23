# AegisRisk AI — Enterprise Security Model & Hardening Matrix

## 1. Threat Model & Defense Architecture
AegisRisk AI is built according to OWASP Top 10 (2025) and RBI Cyber Security Guidelines for Indian Payment Gateways & Merchants.

---

## 2. Comprehensive Security Checklist Verification Matrix

| Domain | Feature / Control | Implementation Details | Status |
| :--- | :--- | :--- | :--- |
| **Authentication** | Password Hashing | Bcrypt (Work Factor 12) / Argon2id with unique cryptographic salt per user | ✅ Verified |
| **Authentication** | Multi-Factor Auth (MFA) | RFC 6238 TOTP (Google Authenticator / Authy) + 8 emergency backup codes | ✅ Verified |
| **Authentication** | Brute-Force Protection | Sliding-window limiter: 5 failed attempts -> 15-minute exponential lockout | ✅ Verified |
| **Authorization** | Role-Based Access Control | Strict RBAC (`admin`, `risk_officer`, `merchant`, `auditor`) | ✅ Verified |
| **Authorization** | IDOR Defense | Enforced Tenant ID (`user_id`) scoping on all SQL queries in the service layer | ✅ Verified |
| **HTTP Security** | Content Security Policy | Strict CSP via Helmet (disabling untrusted inline scripts and frame embeddings) | ✅ Verified |
| **HTTP Security** | HSTS & Clickjacking | `Strict-Transport-Security: max-age=31536000`, `X-Frame-Options: DENY` | ✅ Verified |
| **HTTP Security** | CSRF Protection | Double-Submit Cookie & Header Token Verification on state-changing endpoints | ✅ Verified |
| **Data Security** | SQL Injection Defense | 100% Parameterized SQL queries via SQLite / PostgreSQL prepared statements | ✅ Verified |
| **Data Security** | XSS Defense | Sanitized JSON inputs, Content-Type sniffing prevention (`nosniff`) | ✅ Verified |
| **API Security** | Webhook HMAC Signatures | Constant-time HMAC-SHA256 verification of `X-Razorpay-Signature` | ✅ Verified |
| **API Security** | Idempotency Keys | `Idempotency-Key` header with 24-hour response caching & in-flight locking | ✅ Verified |
| **File Uploads** | Dispute Evidence Uploads | Magic-byte MIME validation, extension whitelist (`.pdf, .png, .jpg`), UUID paths | ✅ Verified |
| **Audit & Logging** | Tamper-Evident Logs | SHA-256 chained hash integrity verification on all security and admin events | ✅ Verified |
| **Audit & Logging** | PII & Secret Scrubbing | Automated redaction of passwords, CVVs, full card PANs, and JWT secrets | ✅ Verified |
| **Observability** | Health & Prometheus | `/api/v1/health` (DB, memory, uptime) & `/api/v1/metrics` Prometheus exporter | ✅ Verified |
| **Compliance** | Privacy & Legal | India DPDP Act 2023 / GDPR terms, Right to Erasure, Data Export API | ✅ Verified |

---

## 3. Defense-Only Verification
In strict accordance with track guidelines:
- **No offensive exploitation tools**: The platform contains zero scanning, crawling, or penetration testing tools capable of being repurposed for offensive cyber attacks.
- **Strict defensive utility**: All heuristics, machine learning algorithms, and rules operate exclusively to classify and prevent incoming fraudulent losses.
