# TrustVault – Secure Document Sharing System

TrustVault is an enterprise-grade, PostgreSQL-backed secure document sharing platform built with **FastAPI**, **SQLAlchemy**, **Alembic**, **Jinja2**, and **Argon2id**. It enforces server-side authorization on every document byte, separates `VIEW` from `DOWNLOAD` permissions, supports instantaneous access revocation, and records every security-relevant event in a hash-chained, trigger-protected PostgreSQL audit ledger.

## Key Features

- **Strong Authentication & Persistent Sessions**: Argon2id password hashing (`argon2-cffi`), case-insensitive duplicate email prevention, database-backed sessions (`sessions` table with SHA-256 hashed tokens), HttpOnly/SameSite/Secure cookies, and synchronizer CSRF tokens.
- **Private Isolated Document Storage**: Supports `PDF`, `DOC`, `DOCX`, `TXT`, `PNG`, `JPG`, and `JPEG` with magic-byte content verification, path-traversal filename sanitization, SHA-256 checksums, and randomized UUID storage filenames outside `app/static`.
- **Granular Access Control (`VIEW` vs `DOWNLOAD`)**:
  - `VIEW`: Inline browser preview only; server blocks all download routes (`403 Forbidden`).
  - `DOWNLOAD`: Inline preview plus file download (`Content-Disposition: attachment`).
- **Owner-Only Management & Immediate Revocation**: Every request re-evaluates PostgreSQL permissions in real time; revoking a share immediately invalidates previously visited document IDs and open tabs.
- **Tamper-Evident Audit Logging**: Every login, upload, view, download, share, permission change, revocation, deletion, and denied authorization attempt is SHA-256 hash-chained (`prev_hash` -> `entry_hash`) using transaction-level PostgreSQL advisory locks (`pg_advisory_xact_lock`) and protected from `UPDATE`/`DELETE` via PostgreSQL triggers.

## Architecture

- `app/main.py`: FastAPI application factory, security headers middleware, exception handlers, and Jinja2 template filters.
- `app/config.py`: Pydantic settings normalizing `DATABASE_URL` to `postgresql+psycopg://` and validating production security invariants.
- `app/models/`: SQLAlchemy 2.x ORM models (`User`, `UserSession`, `Document`, `DocumentShare`, `AuditLog`).
- `app/security/`: Argon2id password policy, database session lifecycle, CSRF verification, HTTP security headers, and magic-byte upload validator.
- `app/services/`: Core business logic (`auth_service`, `storage_service`, `document_service`, `share_service`, `audit_service`).
- `app/routers/`: HTML page routes and `/api/*` JSON endpoints sharing the same server-side authorization layer.
- `alembic/`: Database schema migrations including `prevent_audit_log_mutation()` trigger on `audit_logs`.

## Installation & PostgreSQL Setup

1. **Create a Python virtual environment and install dependencies**:
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

2. **Create PostgreSQL databases**:
   ```sql
   CREATE DATABASE trustvault;
   CREATE DATABASE trustvault_test;
   ```

3. **Configure environment variables**:
   Copy `.env.example` to `.env` and set your PostgreSQL credentials and a strong random `SECRET_KEY`:
   ```bash
   cp .env.example .env
   ```

4. **Run Alembic migrations**:
   ```bash
   alembic upgrade head
   ```

## Environment Variables

| Variable | Description | Example |
|---|---|---|
| `ENVIRONMENT` | `development`, `testing`, or `production` | `development` |
| `DATABASE_URL` | PostgreSQL connection URL | `postgresql+psycopg://postgres:pass@localhost:5432/trustvault` |
| `TEST_DATABASE_URL` | Dedicated PostgreSQL database for pytest | `postgresql+psycopg://postgres:pass@localhost:5432/trustvault_test` |
| `SECRET_KEY` | Random secret (>= 32 chars required in production) | generated via `secrets.token_urlsafe(48)` |
| `SESSION_TTL_HOURS` | Session lifetime in hours | `24` |
| `COOKIE_SECURE` | Set `true` behind HTTPS in production | `false` (dev) / `true` (prod) |
| `STORAGE_ROOT` | Private directory outside `app/static` | `./storage/documents` |
| `MAX_UPLOAD_SIZE_BYTES` | Maximum upload size in bytes | `10485760` |
| `TRUST_PROXY_HEADERS` | Enable `X-Forwarded-For` behind Render proxy | `false` (dev) / `true` (prod) |

## Local Development

```bash
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000` in your browser. Health check is available at `GET /health`.

## Testing (PostgreSQL Required)

Ensure `TEST_DATABASE_URL` in `.env` (or environment) points to a dedicated PostgreSQL test database, then run:

```bash
python -m pytest
```

The test suite automatically runs `alembic upgrade head` against `TEST_DATABASE_URL` and tests registration/login/CSRF (A), private document IDOR isolation (B), `VIEW` vs `DOWNLOAD` enforcement (C–D), immediate revocation (E), owner-only control (F), and hash-chain verification + PostgreSQL `UPDATE`/`DELETE` trigger enforcement (G).

## Deployment on Render

1. Push this repository to GitHub.
2. In Render, create a **Blueprint** from `render.yaml` (or create a Web Service + Render PostgreSQL database).
3. Configure a **Persistent Disk** mounted at `/var/data/trustvault` so uploaded documents persist across redeploys (`STORAGE_ROOT=/var/data/trustvault/documents`).
4. Ensure environment variables are set:
   - `ENVIRONMENT=production`
   - `DATABASE_URL` (linked from Render PostgreSQL)
   - `SECRET_KEY` (auto-generated >= 32 chars)
   - `COOKIE_SECURE=true`
   - `TRUST_PROXY_HEADERS=true`
5. Render runs `alembic upgrade head` before starting `uvicorn app.main:app --host 0.0.0.0 --port $PORT --proxy-headers --forwarded-allow-ips='*'` and monitors `GET /health`.
