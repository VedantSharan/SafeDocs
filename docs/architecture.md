# Architecture

SafeDocs is a single Flask application that talks to three MySQL databases ("shards"). This document explains how data is placed, how requests are routed, and the trade-offs behind those choices.

## Components

| Module | Responsibility |
|---|---|
| `safedocs/__init__.py` | App factory. Loads `.env`, creates control tables on the coordinator, optionally bootstraps an admin, registers routes. If MySQL is unreachable it starts in *degraded mode*: health reports `db_ready: false` and DB-backed endpoints return 503. |
| `safedocs/config.py` | Every setting comes from the environment: per-shard host, port and database, secrets, session TTL, cookie flags. Also holds the routing rule `shard_index_for_org`. |
| `safedocs/database.py` | Shard router: engines and sessions per shard, the user and document directory, the fallback probes, and the shard-scoped ID allocator. |
| `safedocs/auth.py` | Token issue and validation, and the `login_required(admin_only, page_mode)` decorator. The decorator binds `g.control_session` (coordinator) and `g.db_session` (the caller's home shard). |
| `safedocs/audit.py` | Writes each audit event to `CoreAuditLogs` and appends a JSONL line to `logs/audit.log`. |
| `safedocs/routes.py` | HTML pages and JSON API. Tenant queries are parameterized SQL, and access checks are expressed in SQL `EXISTS` clauses. |
| `sql/*.sql` | DDL for tenant, core and common tables. |
| `scripts/seed_demo.py` | Creates the shard databases and loads deterministic synthetic data. |

## Data placement

| Group | Tables | Where |
|---|---|---|
| Tenant data | `Users`, `Documents`, `Permissions`, `UserPasswords`, `DocPasswords`, `Logs`, `Versions` | On every shard. Each row lives on shard `OrganizationID % 3`. |
| Control plane | `CoreUsers`, `CoreSessions`, `CoreMemberLinks`, `CoreGroupMemberships`, `CoreAuditLogs`, `CoreAuditState` | Coordinator (shard 0) only |
| Directory | `CoreUserShardMap`, `CoreDocumentShardMap` | Coordinator only |
| Common reference data | `Organizations`, `Roles` | Coordinator only |

The coordinator is also a regular tenant shard: shard 0 holds organizations 3 and 6 in the demo. This mirrors the original constraint that the system could use exactly three databases and nothing more.

### Why `OrganizationID` is the shard key

- **Query locality.** Almost every regular-user query is scoped to one organization: own documents, grants, colleague lists. All of those resolve on a single shard.
- **Co-location of related rows.** A document, its grants, its password and its versions all share the document's organization, so they sit on the same shard. Grants are only allowed within an organization, so permission checks never cross shards.
- **Stability.** A document's organization never changes. The update API refuses to modify it, because doing so would leave the row on the wrong shard.
- **Balance.** On the original course dataset (20 organizations, about 2,000 documents), `% 3` put 620, 709 and 674 documents on shards 0, 1 and 2. The demo seed is balanced by construction at 2 organizations per shard.

The cost is that *global* views have to fan out to all shards. Only admins need them: listing every document or member, the audit detector, and the shard overview.

## Request routing

### Authentication

1. `POST /login` finds the identity in `CoreUsers` on the coordinator.
2. If the identity is linked to a project user (`CoreMemberLinks`), the user's shard is resolved through `CoreUserShardMap`, and the password is verified against that shard's `UserPasswords` together with the account status.
3. A JWT is issued. Its SHA-256 is stored in `CoreSessions`, and the token is returned in an `HttpOnly` cookie and in the JSON body.
4. On every request, `login_required` decodes the JWT, looks up its hash, checks expiry and the `is_active` flag, loads the user, and resolves the home shard. It then binds the two sessions to `g`.

### Reads and writes

| Operation | Strategy |
|---|---|
| Insert user or document | `shard = OrganizationID % 3`. The row is written to that shard, then the directory entry and audit row are written on the coordinator. |
| Point lookup by DocID or UserID | Directory lookup on the coordinator. If the entry is missing, every shard is probed and the directory is backfilled (`resolve_doc_shard`, `resolve_user_shard`). |
| Regular user list or search | The home shard only. Access filters live in SQL. |
| Admin list, overview, audit detector | Fan-out with `iter_shard_sessions()`. Results are merged and sorted in Python, then trimmed to the requested limit. |
| Organization and role names | Read once from the coordinator and joined in Python. No cross-shard SQL. |

### Shard-scoped identifiers

New IDs are allocated within the shard's own range:

```
shard 0: 1 .. 999,999,999
shard 1: 1,000,000,001 .. 1,999,999,999
shard 2: 2,000,000,001 .. 2,999,999,999
```

`next_shard_scoped_id` takes `MAX(id) + 1` *within that range*. This keeps `DocID`, `UserID` and `PermissionID` globally unique without a central sequence, and it makes the owning shard obvious from the ID alone.

The `MAX` must be restricted to the shard's range: taking it over the whole column and adding the offset again would push the second insert on shard 1 into shard 2's range. The unit and integration tests cover this.

`MAX + 1` is not safe under concurrent inserts. The primary key turns a race into an `IntegrityError`, which surfaces as HTTP 409, rather than silent duplication. Better options would be a per-shard sequence table or time-based IDs.

## Consistency and failure behaviour

- **Single-shard operations** are ordinary InnoDB transactions.
- **Writes that touch a tenant shard and the coordinator** commit twice, tenant first, then coordinator. There is no two-phase commit:
  - If the coordinator commit fails, the directory entry is missing. The next lookup falls back to probing and backfills it.
  - Deleting a document removes its grants, password and versions in the same tenant transaction.
- **Shard outage:**
  - Organizations on that shard become unavailable.
  - The admin shard overview reports the shard as unavailable instead of failing.
  - Other admin fan-out views currently fail as a whole; returning partial results is future work.
- **Coordinator outage:** logins and session validation stop working for everyone. This is the price of keeping the control plane on a shard instead of a separate highly available store.

## What was deliberately not built

- Re-sharding or online data movement. Modulo placement makes adding a shard a full migration.
- Cross-shard joins or queries routed through a proxy. All of that logic lives in the application.
- An ORM layer for tenant tables. Raw parameterized SQL keeps every access-control predicate visible in the query that enforces it.
