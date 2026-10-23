# AegisRisk AI — Production Deployment & Operations Runbook

## 1. Quick Local Start

```bash
# 1. Install dependencies
npm install

# 2. Seed database with 5,000 benchmark records & default users
npm run seed

# 3. Launch development server with live reload
npm run dev

# 4. Access the web dashboard
open http://localhost:3000
```

---

## 2. Docker & Containerized Production Deployment

```bash
# Build and start container in detached mode
docker-compose up -d --build

# Inspect container health
docker-compose ps
curl http://localhost:3000/api/v1/health
```

---

## 3. Pre-Seeded Default Accounts

| Role | Email | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Merchant** | `merchant@fashionkart.in` | `Merchant@1234!` | Manage disputes, view transactions, run simulations |
| **Risk Officer** | `officer@aegisrisk.ai` | `RiskOfficer@1234!` | Inspect syndicates, tune rules, audit logs |
| **Admin** | `admin@aegisrisk.ai` | `Admin@Pass1234!` | Full system control, 2FA management, emergency killswitch |

---

## 4. Operational Monitoring & Disaster Recovery

### Health Check Endpoint
`GET /api/v1/health`
Returns database latency, memory RSS/heap status, system load averages, and circuit breaker states.

### Prometheus Metrics Exporter
`GET /api/v1/metrics`
Exposes real-time Prometheus counters for transaction volume, fraud rate, disputes, and circuit breaker status.

### Database Backups
SQLite database files located at `./server/data/aegisrisk.sqlite` support online hot backups via SQLite VACUUM INTO:
```bash
sqlite3 ./server/data/aegisrisk.sqlite ".backup './server/data/backups/aegis_$(date +%Y%m%d).sqlite'"
```
