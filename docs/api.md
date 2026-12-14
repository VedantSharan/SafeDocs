# API reference

Clients authenticate with the `session_token` cookie that login sets, or with `Authorization: Bearer <token>`. Request bodies are JSON, except where an HTML form posts. Errors look like `{"error": "..."}`.

**Auth** column: **public** means no session is needed; **user** means any authenticated user; **admin** means `CoreUsers.role = Admin`. Page routes redirect to `/login` when there is no valid session. API routes return `401` instead.

## Session

| Method & path | Auth | Description |
|---|---|---|
| `GET /api/health` | public | `{"status": "ok", "service": "safedocs", "db_ready": true}` |
| `POST /login` | public | Body `{"user", "password"}`. Returns `{"session_token", "expiry"}` and sets the cookie. A form post redirects to `/dashboard`. Errors: `401` invalid credentials, `403` inactive account. |
| `GET /isAuth` | user | Current username, role and session expiry |
| `POST /logout` | user | Deactivates the session and clears the cookie |

## Documents

| Method & path | Auth | Description |
|---|---|---|
| `GET /api/documents?limit=30` | user | Documents the caller can access, newest first (limit 1–100). Admin results fan out to every shard. Each item includes `CanView`, `CanEdit`, `CanDelete`, `IsOwner` and `ShardIndex`. |
| `GET /api/documents/<id>` | user | One document. `403` if it exists but is not accessible, `404` if it does not exist. |
| `POST /api/documents` | user | Create a document. Details below. |
| `PUT /api/documents/<id>` | owner or Edit/Delete grant | Update a document. Details below. |
| `DELETE /api/documents/<id>` | owner or Delete grant, admin | Deletes the record with its grants, password and versions. |

**Create** (`POST /api/documents`)

- Body: `DocName` (required), plus optional `DocSize`, `NumberOfPages`, `ConfidentialityLevel` (`Level I`…`Level X`), `IsPasswordProtected` and `DocumentPassword`.
- Admins must also pass `OrganizationID` and an `OwnerUserID` from that organization.
- The record is routed to shard `OrganizationID % 3`. Returns `201` with `{"DocID", "ShardIndex"}`.

**Update** (`PUT /api/documents/<id>`)

- Any of `DocName`, `DocSize`, `NumberOfPages`, `ConfidentialityLevel`, `IsPasswordProtected` and `DocumentPassword`.
- `OwnerUserID`, `OrganizationID` and `FilePath` are immutable. Sending a changed value returns `400`.

## Permissions

| Method & path | Auth | Description |
|---|---|---|
| `GET /api/documents/<id>/permissions` | owner, admin | Existing grants, plus the active members of the organization who could be granted access |
| `POST /api/permissions/grant` | owner, admin | Body `{"doc_id", "user_id", "access_type": "View"\|"Edit"\|"Delete"}`. The grantee must be an active member of the document's organization. |
| `POST /api/permissions/revoke` | owner, admin | Body `{"permission_id"}` |

## Members (admin)

| Method & path | Auth | Description |
|---|---|---|
| `POST /api/members` | admin | Create a member. Details below. |
| `DELETE /api/members/<core_user_id>` | admin | Deactivates the identity, revokes its sessions, and deletes its project row, credentials and incoming grants |

**Create** (`POST /api/members`)

- Body: `username`, `password`, `name`, `email` and `organization_id` are required. `role` (`Admin`/`Regular`), `role_id`, `age`, `contact_number` and `account_status` are optional.
- Writes the user to the organization's shard, and writes the identity and directory entry to the coordinator.

## Audit and operations (admin)

| Method & path | Description |
|---|---|
| `GET /api/admin/shards` | Routing rule, coordinator index, and per-shard organizations and row counts (`Available: false` if a shard is down) |
| `GET /api/audit/logs?limit=50` | Recent audit events (limit 1–500). Carries `session_fingerprint`, never the token. |
| `GET /api/audit/unauthorized` | Documents changed after their last audited write (see [security.md](security.md#out-of-band-changes)) |
| `GET /api/optimization/explain/documents[?org_id=N]` | `EXPLAIN` for the document listing query, run on the shard that owns `org_id` |

## Pages

| Path | Description |
|---|---|
| `/login` | Sign-in form |
| `/dashboard` | Regular users get navigation. Admins get the shard layout panel, the member search and the add-member form. |
| `/documents` | Accessible documents and a create form |
| `/documents/<id>/view` | The record, a password prompt for protected documents, the edit form, and access management for owners and admins |
| `/members` | Members of the caller's organization (all members for admins) |
| `/portfolio/<user_id>` | Member profile. Same organization only, unless admin. |
