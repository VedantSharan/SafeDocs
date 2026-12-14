# Security model

This document describes what SafeDocs actually enforces, the threats it is designed against, and what it does not protect. SafeDocs is a demonstration project, not production software. Every claim below can be traced to the code and, where noted, to a test in `tests/integration`.

## Assets

1. **Document records:** names, metadata, confidentiality level and storage references. File contents are not stored.
2. **Access rules:** document ownership, `Permissions` grants, and document passwords.
3. **Identities and credentials:** user and document password hashes, and sessions.
4. **The audit trail:** `CoreAuditLogs` and `logs/audit.log`.
5. **Member directory data:** names, e-mail addresses, phone numbers and ages of users in an organization.

## Actors and trust boundaries

| Actor | Trust |
|---|---|
| Anonymous client | Can reach `/login`, `/api/health` and static pages only. |
| Regular user | Authenticated member of exactly one organization. Untrusted input. |
| Admin | Fully trusted inside the application. Sees and manages every organization across all shards. |
| Database operator | Trusted. Anyone with SQL access to a shard can bypass every application check (see [Out-of-band changes](#out-of-band-changes)). |

Trust boundaries:

- **Browser ↔ Flask.** Every request is authenticated and authorized server-side. The UI hiding a button is never the control.
- **Flask ↔ MySQL.** Credentials come from the environment. All values are bound parameters.
- **Organization ↔ organization.** For regular users this is the main isolation boundary. It holds even when two organizations share a shard.

## Mechanisms

### Authentication and sessions (`safedocs/auth.py`)

- **Password storage.** Passwords are hashed with Werkzeug's `generate_password_hash`, which defaults to scrypt with a per-hash salt. Project users are verified against `UserPasswords` on their own shard. Identities with no linked project user, such as the admin, are verified against `CoreUsers`.
- **Login failures.** Wrong usernames and wrong passwords both return `401 Invalid credentials`.
- **Inactive accounts.** Accounts whose `AccountStatus` is not `Active` are refused with `403`, but only *after* the password has been verified, so account status cannot be probed. *Test:* `test_inactive_project_account_cannot_log_in`.
- **Tokens.** A session token is an HS256 JWT with `exp`, a nonce and the user ID. It is valid only while a matching active row exists in `CoreSessions`, so sessions are revocable: logout and member deletion take effect immediately. *Test:* `test_logout_invalidates_the_session`.
- **Token storage.** Only `SHA-256(token)` is stored. If the `CoreSessions` table leaks, the attacker gets no usable tokens. *Test:* `test_only_token_hashes_are_stored`.
- **Where tokens are accepted.** From the `Authorization: Bearer` header or the `session_token` cookie only. Query strings are rejected because URLs leak through logs, history and the `Referer` header. *Tests:* `test_bearer_token_authenticates_but_query_string_does_not` and `test_token_in_query_string_or_body_is_ignored`.
- **Cookie flags.** The cookie is `HttpOnly` and `SameSite=Lax`. `Secure` is enabled with `SESSION_COOKIE_SECURE=true` and must be on whenever the app is served over HTTPS.
- **Secrets.** `JWT_SECRET` and `FLASK_SECRET_KEY` come from the environment. If either is unset, a random per-process value is used rather than a well-known default. No admin account is created unless `DEFAULT_ADMIN_PASSWORD` is set.

### Authorization (`safedocs/routes.py`)

The global role is `CoreUsers.role`, either `Admin` or `Regular`. `Users.RoleID` (Editor, Viewer and so on) is descriptive profile data and is **not** used for authorization.

| Action | Regular user | Admin |
|---|---|---|
| List or open a document | Owner, or any grant (`View`/`Edit`/`Delete`) | Any |
| Update metadata or password | Owner or `Edit`/`Delete` grant | Any |
| Delete a document | Owner or `Delete` grant | Any |
| Grant, revoke or list grants | Owner only | Any |
| Create documents | In own organization, as self | Any organization; the owner must belong to it |
| View members and portfolios | Own organization only | All |
| Members, audit, shard overview and EXPLAIN APIs | No (403) | Yes |

Additional rules:

- **Grants stay inside the organization.** A grant is refused if the grantee belongs to another organization (403) or is not `Active`. *Test:* `test_access_cannot_be_granted_across_organizations`.
- **Some fields can't be edited.** `OwnerUserID`, `OrganizationID` and `FilePath` are fixed at creation. Without this rule, any editor could:
  - make themselves owner and gain grant rights
  - move a row's organization without moving the row, which corrupted the shard directory
  - inject a `javascript:` URL into an attribute the old viewer rendered as an iframe source

  *Test:* `test_editor_cannot_change_owner_org_or_storage_reference`.
- **403 versus 404.** A document that exists but is not accessible returns `403`. A document that does not exist returns `404`. This reveals whether a document ID exists, which is accepted because IDs are not secret and the distinction helps users.
- **Deletes clear grants.** Deleting a document deletes its grants, password and versions. Deleting a member deletes the grants given to them. Both matter because IDs are allocated as `MAX + 1`, so a new document could otherwise reuse an ID and inherit old grants. *Test:* `test_deleting_a_document_removes_its_grants_so_reused_ids_start_clean`.

### Document passwords

- Protected documents have a scrypt-hashed password in `DocPasswords` on the document's shard.
- The viewer page (`/documents/<id>/view`) shows the record only after the correct password is posted. This applies to every role, owners and admins included. *Test:* `test_password_protected_document_requires_the_password`.
- **This is a gate, not encryption.** Nothing is encrypted with the password. The JSON API (`GET /api/documents/<id>`) returns a protected document's metadata to anyone who has access. The password protects the record view, not the stored data. No unlock state is kept, so the password is needed on every visit.

### Input handling and output encoding

- All tenant queries use SQLAlchemy `text()` with bound parameters. The few identifiers built into SQL, such as table names in the ID allocator and the delete loop, come from code constants, never from requests.
- Document fields are validated:
  - the name is 1–255 characters
  - size and page count are positive integers
  - the confidentiality level must come from a fixed list
  - non-dict JSON bodies are ignored
- Paging parameters that are not integers fall back to their defaults.
- Jinja auto-escapes every template. The one place that builds HTML in JavaScript, the grant table in the viewer, escapes names and e-mails first.
- Error responses carry generic messages. Exceptions are logged server-side and never echoed to clients.
- Every response carries `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`. Every response except health also carries `Cache-Control: no-store`.

### Audit logging

- **What is logged.** Login, logout, member create and delete, document create, update and delete, and grant and revoke. Each event goes to `CoreAuditLogs` on the coordinator and as a line in `logs/audit.log`, with the actor, a 16-character token fingerprint, the entity and details.
- **Correlating sessions.** Raw session tokens are never logged. The fingerprint can be correlated across events but cannot be replayed. *Test:* `test_audit_log_never_exposes_session_tokens`.
- **Durability.** Audit rows are committed on the coordinator in the same request as the change they record, grant and revoke included. *Test:* `test_owner_grants_and_revokes_access_with_audit_trail`.
- **Personal data in logs.** Some details are personal, for example the name and e-mail of a newly created member. Treat the audit log as sensitive.

### Out-of-band changes

`GET /api/audit/unauthorized` (admin only) compares each document's `LastModifiedAt` with its latest audited create or update. A document that changed after its last audited write was modified outside the API, for example directly in SQL. *Test:* `test_out_of_band_changes_are_flagged_until_audited`.

The detector is a heuristic:

- It only catches changes that also bump `LastModifiedAt`.
- It cannot detect an operator who edits rows *and* audit logs together.
- It is not tamper-evident logging.

## Attack scenarios

| Scenario | Outcome |
|---|---|
| A regular user requests another organization's document by ID, on the same or another shard | Their queries are scoped to their own grants and organization, so they get `403`. |
| An editor sends `OwnerUserID` or `OrganizationID` in a PUT to take over a document | Refused with `400`. These fields are immutable. |
| An owner grants access to a user in another organization | Refused with `403`. |
| A stolen database backup of the coordinator | Exposes token hashes, which are useless for replay, and password hashes, which are scrypt and need offline cracking. |
| A token leaks through a logged URL | Not possible through SafeDocs itself: tokens in query strings are ignored. |
| Cross-site request forgery against the JSON API | A cross-site `fetch` with credentials does not carry the `SameSite=Lax` cookie on POST, PUT or DELETE. State changes need a non-GET method. **No CSRF tokens are used**, so protection relies on browser SameSite support. |
| Stored XSS through member names or e-mails | Escaped in both Jinja and the JavaScript renderer. |
| Clickjacking | Prevented by `X-Frame-Options: DENY`. |
| Online guessing of user or document passwords | **Not mitigated.** There is no rate limiting or lockout. |
| An admin acts maliciously | Out of scope. Admins are fully trusted, though their actions are audited. |

## Known gaps (not implemented)

- No TLS termination, HSTS or Content-Security-Policy. The app expects a reverse proxy for TLS, and a CSP needs the inline scripts moved out first.
- No rate limiting, account lockout or MFA.
- No CSRF tokens; protection relies on `SameSite=Lax`.
- No encryption at rest, and no file storage at all.
- No field-level privacy controls. Same-organization members can see each other's e-mail, phone number and age on portfolio pages.
- `MAX + 1` ID allocation races under concurrency. The result is a `409`, not corruption.
- No cross-shard transactions. A coordinator failure mid-request can leave the directory out of date, which is repaired lazily.
- The coordinator is a single point of failure for authentication.
- `GET /api/documents/<id>/permissions` lists every active member of the document's organization to the owner, so they can pick grantees.
