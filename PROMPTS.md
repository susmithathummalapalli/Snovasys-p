# AI Development & Correction Log (`PROMPTS.md`)

This file records the actual AI-assisted engineering workflow, issues encountered, and fixes applied during the build of TrustVault in `c:\Snovasys-project`.

## Prompts Used

1. **Initial Project Build Prompt**:
   - Requested full inspection of the workspace followed by building a production-ready **TrustVault – Secure Document Sharing System** (FastAPI, PostgreSQL, SQLAlchemy, Alembic, Jinja2, Argon2id, database-backed sessions, CSRF protection, `VIEW`/`DOWNLOAD` permissions, immediate revocation, hash-chained PostgreSQL-trigger-protected audit logs, 12 enterprise UI pages, pytest suite against PostgreSQL, documentation, and Render deployment configuration).

## Mistakes / Issues Caught & Corrected

1. **Workspace Inspection & Python Package Discovery**:
   - **Observation**: The active workspace `c:\Snovasys-project` was empty, while `pip list` showed an unrelated editable installation (`trustvault 0.1.0` at `C:\Snovasys`).
   - **Verification**: Verified via `python -c "import app.main as m; print(m.__file__)"` that Python resolved `C:\Snovasys-project\app\main.py` from the active workspace rather than the external editable path.

2. **FastAPI `app.routes` Inspection Behavior**:
   - **Observation**: Checking `len(app.routes)` directly returned `10` because FastAPI `0.166.0` stores included routers as `_IncludedRouter` entries until schema generation.
   - **Correction**: Verified all 36 registered routes via `app.openapi()["paths"]` to confirm every page and API route was mounted cleanly.

3. **Audit Log Foreign Key Mutation Conflict**:
   - **Design Risk**: Using `ON DELETE SET NULL` foreign keys on `audit_logs.document_id` or `audit_logs.actor_id` would cause PostgreSQL to execute an `UPDATE` on `audit_logs` whenever a document or user is deleted—colliding with the `BEFORE UPDATE OR DELETE` immutability trigger.
   - **Correction**: Kept `actor_id`, `document_id`, and `target_user_id` on `audit_logs` as plain indexed UUID columns (plus `actor_email` snapshot) so document deletions preserve the audit history cleanly without triggering an `UPDATE`.

4. **Duplicate `DOCUMENT_VIEW` Audit Events on Preview**:
   - **Design Risk**: Logging `DOCUMENT_VIEW` in both `GET /documents/{id}` (HTML shell) and `GET /documents/{id}/content` (embedded iframe/img) would emit two audit events for a single document view.
   - **Correction**: `GET /documents/{id}` authorizes access (logging `DENIED` if blocked) and renders the preview shell, while `/documents/{id}/content` and `/documents/{id}/preview` log the single `SUCCESS` `DOCUMENT_VIEW` event.

5. **Test Configuration Loading `.env`**:
   - **Mistake**: The initial `tests/conftest.py` read `os.getenv("TEST_DATABASE_URL")` directly without loading `.env` via `app.config.get_settings()`.
   - **Correction**: Updated `_get_test_database_url()` in `tests/conftest.py` to resolve `TEST_DATABASE_URL` through `get_settings()`, ensuring `.env` PostgreSQL credentials are picked up automatically during `pytest` runs.

6. **Alembic `configparser` Interpolation Error with URL-Encoded Passwords**:
   - **Mistake**: Passing a `TEST_DATABASE_URL` containing `%40` (URL-encoded `@`) into `alembic_cfg.set_main_option("sqlalchemy.url", ...)` caused Python's `configparser` to raise `ValueError: invalid interpolation syntax`.
   - **Correction**: Updated `alembic/env.py` to support passing an existing SQLAlchemy `connection` via `config.attributes["connection"]` and updated `tests/conftest.py` to pass the live connection directly instead of setting `sqlalchemy.url` in `configparser`.
