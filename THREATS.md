# TrustVault Threat Model & Security Verification (`THREATS.md`)

## 1. Security Architecture & Trust Boundaries

TrustVault treats the browser, client-supplied parameters, and URLs as untrusted. All authentication, permission evaluation, file streaming, and audit logging occur exclusively on the server backed by PostgreSQL.

- **Identity & Sessions**: Argon2id password hashing (`time_cost=3`, `memory_cost=65536`), opaque random session tokens stored hashed (`SHA-256`) in `sessions`, HttpOnly + SameSite cookies, and per-session CSRF tokens.
- **Storage Boundary**: Uploaded files are validated by extension, size limit, and magic bytes, renamed to randomized UUIDs, and saved under `STORAGE_ROOT` outside `app/static`.
- **Authorization Boundary**: Every document route (`/documents/{id}`, `/documents/{id}/content`, `/documents/{id}/preview`, `/documents/{id}/download`, `/api/documents/{id}/*`) resolves access directly against PostgreSQL (`documents` + `document_shares`) on every request.

## 2. Threat Matrix & Mitigations

| Threat | Risk | Mitigation in TrustVault |
|---|---|---|
| **IDOR / Direct Document Enumeration** | Attacker guesses or reuses another user's document UUID | `require_document_view` / `require_document_download` verify `owner_id == user.id`, `role == 'admin'`, or active `DocumentShare` row; unauthorized requests return `403` and log `DENIED`. |
| **Stale Access After Revocation** | Revoked user continues viewing/downloading via cached URL or open tab | No long-lived signed URLs are issued; permissions are re-queried from PostgreSQL on every request, and `Cache-Control: no-store, no-cache, must-revalidate, private` prevents browser caching. |
| **Privilege Escalation (`VIEW` -> `DOWNLOAD`)** | `VIEW`-only recipient invokes download endpoint directly | `require_document_download` explicitly requires `OWNER`, `ADMIN`, or `DocumentShare.permission == 'DOWNLOAD'`. `VIEW` users receive `403`. |
| **Unauthorized Sharing / Deletion** | Non-owner shares, edits permissions, revokes, or deletes a document | `require_document_owner_or_admin` enforces owner/admin check before any share, permission update, revocation, or deletion. |
| **CSRF Attacks** | Malicious third-party site submits state-changing forms using victim's cookie | `verify_session_csrf` validates per-session CSRF tokens (`csrf_token` form field or `X-CSRF-Token` header) using `secrets.compare_digest`. Pre-auth double-submit cookie protects `/login` and `/register`. |
| **Malicious File Upload / Path Traversal / XSS** | Attacker uploads `.html`/`.exe`/spoofed `.pdf` or uses `../../` filenames | `sanitize_filename` strips directory paths; `_verify_magic_bytes` inspects file headers; `X-Content-Type-Options: nosniff` and strict CSP (`script-src 'self'`, `object-src 'none'`) prevent active script execution. |
| **Audit Log Tampering** | Attacker or compromised app code modifies or deletes audit entries | `audit_logs` has PostgreSQL trigger `trg_audit_logs_immutable` (`BEFORE UPDATE OR DELETE`) raising SQLSTATE `42501`, plus SHA-256 hash chaining (`prev_hash` -> `entry_hash`) serialized with `pg_advisory_xact_lock`. |

## 3. Mapping to Critical Security Gates (G1–G5)

| Gate | Requirement | Code Enforcement | Automated Verification (`tests/`) |
|---|---|---|---|
| **G1** | No unauthorized access / IDOR | `app/services/document_service.py` (`resolve_document_access`, `require_document_view`) | `test_private_document_owner_vs_unauthorized_user` |
| **G2** | Immediate revocation | `app/services/share_service.py` (`revoke_share`) + real-time DB lookup + `no-store` cache headers | `test_view_vs_download_and_immediate_revocation` |
| **G3** | `VIEW` vs `DOWNLOAD` enforcement | `app/services/document_service.py` (`require_document_download`) | `test_view_vs_download_and_immediate_revocation` |
| **G4** | Owner-only control | `app/services/document_service.py` (`require_document_owner_or_admin`) | `test_non_owner_cannot_share_modify_revoke_or_delete` |
| **G5** | Tamper-evident audit trail | `app/services/audit_service.py` + `alembic/versions/0001_initial_schema.py` trigger | `test_audit_trail_records_all_events_without_duplicates_and_verifies_chain`, `test_postgresql_triggers_prevent_audit_update_and_delete` |
