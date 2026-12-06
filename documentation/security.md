# Security, Privacy, and Governance Controls

Spot the Fake 2.0 implements defense-in-depth controls for financial and enterprise cybersecurity workloads:

## 1. SSRF & Network Isolation
- `validate_public_fetch_url()` in `backend/app/services/security_controls.py` leverages `classify_destination()` (`url_policy.py`) to reject loopback (`127.0.0.1`, `localhost`, legacy numeric/hex IPv4 encodings), RFC1918 private networks, IPv6 ULA (`fc00::/7`), link-local (`169.254.0.0/16`), and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`).
- Submitted URLs are analyzed statically/feature-wise and never blindly fetched by the backend.

## 2. File Upload & Passive Inspection
- **Images (`/api/v2/analyze/image`)**: Strict 5 MB limit and magic-byte verification (`PNG`, `JPEG`, `WEBP`). Non-image payloads (e.g., scripts disguised with base64) are rejected with HTTP `422`.
- **Documents (`/api/v2/analyze/document`)**: Strict 2 MB limit, extension allowlist (`.txt`, `.csv`, `.json`, `.html`, `.htm`, `.pdf`, `.eml`), `%PDF` magic-byte check, and passive text/script-marker inspection without executing macros, JavaScript, or embedded objects.

## 3. Financial PII Minimization & Prompt-Injection Defense
- `redact_financial_pii()` masks 13–19 digit card numbers (`[REDACTED_PAN]`) and `OTP`, `CVV`, `CVC`, `PIN`, `MPIN`, and `password` values before persistence or LLM prompting.
- `sanitize_untrusted_text()` filters common instruction-hijacking directives (`[FILTERED_DIRECTIVE]`) inside emails, HTML, OCR text, and RAG retrieved excerpts.
- Synthetic/anonymized datasets are enforced for transaction prototyping; real banking credentials are never requested or stored.

## 4. Controlled Incident Response & Tamper-Evident Audit Chain
- High-impact containment actions require explicit human approval (`POST /api/v2/response/approve`).
- `_PROHIBITED_AUTONOMOUS_ACTIONS` explicitly blocks `disable_bank_account`, `freeze_customer_funds`, `execute_transaction`, `modify_iam_permissions`, and `execute_shell_command` with HTTP `403`.
- All governance events are written to `audit_logs` with a SHA-256 hash chain (`prev_hash` + `entry_hash`), verifiable via `GET /api/v2/audit-logs`.

## 5. Authentication, RBAC & Secret Management
- Existing `/api/v1/auth/*` JWT + HttpOnly cookie + CSRF double-submit protection and bcrypt password hashing remain intact.
- `ENFORCE_V2_AUTH=true` enables strict mandatory authentication on `/api/v2/*` endpoints in production; `require_role()` restricts brand registration, incident updates, and response approvals to `admin` and `analyst` roles.
- All third-party LLM and Threat Intelligence keys remain server-side in environment variables and are never prefixed with `VITE_`.
