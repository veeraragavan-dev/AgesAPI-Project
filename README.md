# AegisAPI — AI-Powered API Security Testing Platform

AegisAPI is a full-stack defensive API security auditing platform built with **React + Vite + Tailwind CSS**, **FastAPI**, **MongoDB (`aegisapi_db`)**, **HTTPX**, **OpenAPI/Swagger parsing**, optional **OWASP ZAP** passive scanning, backend-only **AI/LLM vulnerability analysis**, and **PDF report generation**.

> **Authorized Use Only:** Use AegisAPI strictly against APIs you own or have explicit written authorization to test. Built-in checks are intentionally safe and non-destructive.

## Features

- **Authentication & Isolation:** Registration/login with `bcrypt` password hashing, JWT authentication, and per-user data isolation.
- **Security Dashboard:** Real-time KPIs, severity distribution donut chart, category bar chart, recent scans, and security alerts (zero hardcoded/fake metrics; clean empty states).
- **API Management:** Add, edit, view, and delete APIs with encrypted authentication secrets (Fernet at rest) and OpenAPI 3 / Swagger 2 YAML/JSON upload.
- **Security Scanner:** Non-destructive audits covering:
  - Security Misconfiguration (TLS, HSTS, CSP, cookies, version disclosure headers)
  - Authentication checks & OpenAPI security scheme audit
  - Broken Access Control & CORS origin reflection / risky HTTP methods
  - Rate Limiting header & OpenAPI `429` contract checks
  - JWT structural & claim hygiene checks (`alg: none`, `exp`, `iss`, `aud`, sensitive keys)
  - BOLA/IDOR static identifier pattern review
  - SQL Injection & XSS defensive hygiene (error disclosure, MIME/CSP checks)
  - Optional **OWASP ZAP** passive scan & alert ingestion
- **AI Security Analysis:** Backend-only integration for **OpenAI-compatible** or **Google Gemini** APIs to explain real findings, perform root cause analysis, and answer questions via chat. Falls back transparently to a structured rule-based analyzer when no LLM key is configured.
- **PDF Reports & Scan History:** Downloadable ReportLab PDF assessment reports with severity summaries, AI executive overview, and detailed remediation steps.
- **Settings:** Profile preferences, password change, and live MongoDB / OWASP ZAP / AI status.

## Architecture

```
aegisapi/
├── backend/                  # FastAPI + Motor (MongoDB) + ReportLab + HTTPX
│   ├── .env.example
│   ├── requirements.txt
│   └── app/
│       ├── main.py
│       ├── config.py
│       ├── database.py       # aegisapi_db (users, apis, scans, vulnerabilities, reports, notifications)
│       ├── security.py       # bcrypt, JWT, Fernet encryption
│       ├── schemas.py
│       ├── routers/          # auth, dashboard, apis, scans, vulnerabilities, ai, reports, notifications, settings
│       └── services/         # scanner, zap_client, ai_service, pdf_service
├── frontend/                 # React 18 + Vite + Tailwind CSS + Recharts + Lucide
│   ├── .env.example
│   └── src/
│       ├── api/client.js
│       ├── context/AuthContext.jsx
│       ├── components/
│       └── pages/            # Auth, Dashboard, APIs, Scanner, Reports, AI Analysis, History, Settings
├── docker-compose.yml
├── setup.bat
└── README.md
```

## Quick Start (Local)

### Prerequisites
- **Node.js 18+**
- **Python 3.10+**
- **MongoDB 6+** (local install, Docker, or MongoDB Atlas)

### 1. Windows One-Step Setup
```bat
setup.bat
```

### 2. Manual Setup (Linux / macOS / Windows)

**Start MongoDB (Docker example):**
```bash
docker run -d --name aegisapi-mongodb -p 27017:27017 mongo:7
```

**Backend:**
```bash
cd backend
cp .env.example .env
# Edit .env: set JWT_SECRET_KEY, ENCRYPTION_KEY, MONGODB_URI, and optional AI_API_KEY / GEMINI_API_KEY
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

**Frontend:**
```bash
cd frontend
cp .env.example .env
npm install
npm run dev
```

Open `http://localhost:5173` in your browser. API docs are available at `http://localhost:8000/docs`.

### Optional: OWASP ZAP Integration
Run ZAP daemon locally and set in `backend/.env`:
```env
ZAP_ENABLED=true
ZAP_BASE_URL=http://localhost:8080
ZAP_API_KEY=your-zap-api-key
```

### Optional: AI Provider Configuration
Configure in `backend/.env` (never place keys in `frontend/.env`):
```env
# Option A: OpenAI-compatible endpoint
AI_PROVIDER=openai_compatible
AI_BASE_URL=https://api.openai.com/v1
AI_API_KEY=your-key
AI_MODEL=gpt-4o-mini

# Option B: Google Gemini
AI_PROVIDER=gemini
GEMINI_API_KEY=your-key
GEMINI_MODEL=gemini-2.0-flash
```

## Security Notes
- Secrets (API auth tokens, keys) are encrypted at rest with Fernet and never returned in plaintext.
- Passwords are hashed with `bcrypt`.
- Loopback/private targets are blocked by default (`ALLOW_LOCAL_TARGETS=false`) to prevent SSRF. Enable only for authorized local sandbox testing.
- Cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`) are always blocked.
- Never commit `.env` files, generated PDFs, database dumps, or API keys.

## License
MIT (use responsibly on authorized systems only).
