# SafeDocs

A multi-tenant document access-control service built with Flask and MySQL. Organizations keep document records, decide who can view, edit or delete each one, put an extra password on sensitive documents, and get an audit trail of every change. Tenant data is **horizontally sharded across three MySQL databases by `OrganizationID`**, and a coordinator shard holds identities, sessions and the routing directory.

SafeDocs manages document **records**: metadata, ownership, grants, document passwords and audit events. It does not store or serve file contents. Each record carries a storage reference that says where a file would live (see [Limitations](#limitations-and-future-work)).

![Admin dashboard showing how organizations are spread across the three shards](docs/screenshots/02-admin-dashboard-shards.png)

## Why this project exists

SafeDocs started as a five-person database course project that grew over several iterations:

1. A normalized relational schema for secure document management.
2. A web application with session authentication, RBAC and audit logging.
3. Query profiling and indexing.
4. Horizontal sharding of the running application.

This repository is the final, sharded version, cleaned up so it can be run and reviewed on its own. The interesting engineering is in the last two steps: retrofitting sharding into an application that was written against a single database, while keeping access control correct across shard boundaries.

## Key features

- **Shard-aware routing.** Inserts go to `OrganizationID % 3`. Point lookups resolve through a directory on the coordinator, with a probe fallback. Admin-wide views fan out to every shard and merge the results in the application. No query joins across shards.
- **Shard-scoped IDs.** Each shard allocates IDs in its own range (`shard × 10⁹ + n`), so IDs are globally unique without a central allocator, and every ID tells you which shard holds the row.
- **Two-level authorization:**
  - a global role (`Admin` / `Regular`)
  - per-document grants (`View` ⊂ `Edit` ⊂ `Delete`) and ownership

  Grants can only be made within an organization, and regular users never see other organizations' data.
- **Server-side sessions.** Signed JWTs back revocable sessions. Only a SHA-256 hash of each token is stored, and logout invalidates the session immediately.
- **Document password gate.** A hashed per-document password is required to open protected records in the viewer.
- **Audit trail.** Every mutation is written to a `CoreAuditLogs` table and an append-only JSONL file. A detector flags documents that were changed outside the API.
- **Shard visibility for reviewers.** An admin "Shard Layout" panel and the `GET /api/admin/shards` endpoint show what each shard holds. Every document shows the shard it lives on.

## Architecture

```mermaid
flowchart LR
    B[Browser / API client] -->|HTTPS in production<br/>session cookie or Bearer token| F[Flask app<br/>safedocs/routes.py]
    F --> A[auth.py<br/>session validation + RBAC]
    F --> R[database.py<br/>shard router]
    R -->|control plane + shard 0 tenants| S0[(Shard 0 / coordinator<br/>CoreUsers, CoreSessions,<br/>CoreAuditLogs, shard maps,<br/>Organizations, Roles<br/>+ tenant tables)]
    R -->|OrganizationID % 3 = 1| S1[(Shard 1<br/>Users, Documents,<br/>Permissions, passwords)]
    R -->|OrganizationID % 3 = 2| S2[(Shard 2<br/>Users, Documents,<br/>Permissions, passwords)]
    F --> L[[logs/audit.log<br/>JSONL]]
```

| Request | Routing |
|---|---|
| Login / session check | Coordinator: `CoreUsers`, `CoreSessions`. The password check runs on the user's shard. |
| Regular user lists documents | Their own shard only. The org is resolved from `CoreUserShardMap` at authentication. |
| Open a document by ID | `CoreDocumentShardMap` → owning shard. If the mapping is missing, every shard is probed and the map is backfilled. |
| Create a document | `OrganizationID % 3`. The coordinator map and audit row are written in the same request. |
| Admin lists everything | Fan-out to all shards, merged and sorted in Python. |
| Org/role names | Loaded from the coordinator and joined in application code, never in SQL. |

The design decisions and trade-offs are covered in [docs/architecture.md](docs/architecture.md).

## Technology

| Layer | Choice |
|---|---|
| Backend | Python 3.12, Flask 3.1, SQLAlchemy 2.0 (ORM for control tables, parameterized SQL for tenant queries) |
| Database | MySQL 8.0, one database per shard (one server for the demo, separate servers also work) |
| Auth | PyJWT (HS256) + server-side session table, Werkzeug scrypt password hashing |
| Frontend | Server-rendered Jinja templates with small vanilla-JS fetch calls (no framework) |
| Tests | pytest: unit tests plus integration tests against real MySQL |
| Tooling | Docker Compose (optional MySQL) |

## Quick start

You need Python 3.12 and MySQL 8. That can be a local server or the bundled Docker Compose service.

```bash
git clone https://github.com/VedantSharan/SafeDocs.git
cd SafeDocs
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env            # then set DB_USER / DB_PASSWORD / DB_HOST / DB_PORT
# or start MySQL in Docker:  docker compose up -d   (port 3307, root password "safedocs-dev")

python scripts/seed_demo.py --reset   # creates safedocs_demo_shard{0,1,2} with synthetic data
python run.py                         # http://127.0.0.1:5000
```

The seed script only creates or drops databases whose names end in `_shard<N>` under the configured prefix.

### Demo accounts

All data is synthetic: invented people, `.example` e-mail domains, no real documents.

| Account | Password | What it shows |
|---|---|---|
| `admin` | `safedocs-admin` | Shard layout, every organization across all shards, member management, audit APIs |
| `alice_morgan` | `safedocs-demo` | Owner in *Aster & Vale Legal* (shard 1). Grants and revokes access |
| `ben_carter` | `safedocs-demo` | Same org. Has Edit on one of Alice's documents and no access to another |
| `carla_diaz` | `safedocs-demo` | *Cobalt Freight* (shard 0). Cannot see anything from Aster & Vale |

Protected documents open with `open-sesame`.

## Example workflow

1. **Admin view.** Sign in as `admin`. The dashboard shows six organizations, two per shard, and the row counts on each shard.
2. **Owner view.** Sign in as `alice_morgan` and open **Documents**. Every row is on shard 1, because Aster & Vale Legal is organization 1 and 1 % 3 = 1.
   ![Documents visible to a regular user](docs/screenshots/03-documents-regular-user.png)
3. **Manage access.** Open *Quarterly Board Minutes*. The viewer shows the record, its shard, and who has access. Grant `View` to another colleague, then revoke it again.
   ![Document viewer with access management](docs/screenshots/04-document-viewer-access-management.png)
4. **Password gate.** Open *Incident Response Runbook*. It is password protected, so a wrong password is rejected.
   ![Password gate](docs/screenshots/05-password-gate.png)
5. **Denied access.** Sign in as `ben_carter` and open document `1000000004`, which nobody shared with him. The result is a 403, not the content.
   ![Access denied](docs/screenshots/06-access-denied.png)
6. **Same flow over the API:**
   ```bash
   TOKEN=$(curl -s -X POST localhost:5000/login -H 'Content-Type: application/json' \
            -d '{"user":"alice_morgan","password":"safedocs-demo"}' | python -c 'import sys,json;print(json.load(sys.stdin)["session_token"])')
   curl -s -X POST localhost:5000/api/documents -H "Authorization: Bearer $TOKEN" \
        -H 'Content-Type: application/json' -d '{"DocName":"Retainer Letter.pdf"}'
   # -> {"DocID": 1000000021, "ShardIndex": 1, "message": "Document created"}   (shard 1 range)
   ```

All endpoints are listed in [docs/api.md](docs/api.md).

## Security model (summary)

What SafeDocs does enforce:

- authentication through a revocable server-side session
- Admin/Regular RBAC and per-document ownership and grants
- an organization boundary on every regular-user query, on grants and on member portfolios
- immutable owner, organization and storage reference after creation
- hashed user and document passwords (scrypt)
- hashed session tokens
- parameterized SQL
- escaped output
- an audit trail on the coordinator

What it does **not** provide:

- encryption at rest or in transit (TLS belongs in front of the app)
- file storage
- rate limiting or brute-force protection
- CSRF tokens (it relies on `SameSite=Lax` cookies)
- cross-shard transactions

Document passwords gate the viewer page. They are **not** encryption.

The threat model, trust boundaries, attack scenarios and known gaps are in [docs/security.md](docs/security.md).

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest
```

- **Unit tests** (`tests/unit`) cover shard routing, shard-scoped ID allocation, token hashing and extraction, and input validation. They need no database.
- **Integration tests** (`tests/integration`) rebuild dedicated `safedocs_test_shard{0,1,2}` databases on the configured MySQL server and run the real app. They cover:
  - login, sessions and RBAC
  - cross-organization and cross-shard denial
  - routed inserts
  - immutable fields and the password gate
  - grant and revoke with persisted audit rows
  - grant cleanup on delete
  - the out-of-band change detector

  They are skipped automatically if MySQL is unreachable.

Current result: **95 passed**.

## Project layout

```
safedocs/          Flask app package: config, shard router, auth, audit, routes, templates
sql/               DDL: tenant tables (every shard), core + common tables (coordinator)
scripts/           seed_demo.py (synthetic data)
tests/             unit/ and integration/ test suites
docs/              architecture, security model, API reference, screenshots
```

## Limitations and future work

- **No file storage.** Records carry a storage reference only. Real storage would need upload validation, an object store, authenticated streaming and encryption at rest.
- **Fixed modulo sharding.** `% 3` makes resharding a full data migration. Consistent hashing or a directory-only scheme would let shards be added.
- **Coordinator dependency.** Identities, sessions and directory maps live on shard 0. If it is down, nobody can log in, even though tenant data on the other shards is intact.
- **No distributed transactions.** A request that writes to a tenant shard and the coordinator commits twice. A failure between the commits can leave a stale directory entry, which the lookup fallback repairs.
- **`MAX + 1` ID allocation.** Concurrent inserts on one shard can race. The primary key turns that into a conflict error rather than a duplicate, but a sequence table or Snowflake-style IDs would avoid it.
- **Large route module.** `routes.py` holds both the pages and the API in one file. Splitting it into blueprints with a small data-access layer is the next refactor.
- **Unused tables.** `Logs` and `Versions` are part of the data model but not yet used by the API.

## Credits

SafeDocs was designed and built by Harshita Singh, Dhruv Goel, Nikhil Goyal, Chinmay Pendse and Vedant Sharan.
