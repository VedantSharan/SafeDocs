"""Create the shard databases and load a small, fully synthetic demo dataset.

Usage:
    python scripts/seed_demo.py --reset                        # safedocs_demo_shard{0,1,2}
    python scripts/seed_demo.py --prefix safedocs_test --reset # used by the test suite

Every name, e-mail address and document in this dataset is invented. E-mail
addresses use the reserved ``.example`` TLD. Connection settings come from the
same environment variables / .env file as the application.
"""

from __future__ import annotations

import argparse
import os
import random
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Demo credentials. They only exist in the synthetic dataset created here.
DEMO_ADMIN_USERNAME = "admin"
DEMO_ADMIN_PASSWORD = "safedocs-admin"
DEMO_USER_PASSWORD = "safedocs-demo"
DEMO_DOCUMENT_PASSWORD = "open-sesame"

SHARD_ID_STRIDE = 1_000_000_000  # must match safedocs.database.next_shard_scoped_id

ROLES = [
    (1, "Admin", "Full system access"),
    (2, "Editor", "Can modify documents"),
    (3, "Viewer", "Read-only access"),
    (4, "Commenter", "View files and suggest edits"),
]

# (OrganizationID, name, type, e-mail domain). OrganizationID % 3 decides the shard.
ORGANIZATIONS = [
    (1, "Aster & Vale Legal", "Legal", "astervale.example"),
    (2, "Birchway Health", "Healthcare", "birchway.example"),
    (3, "Cobalt Freight", "Logistics", "cobaltfreight.example"),
    (4, "Dunmore Analytics", "Tech", "dunmore.example"),
    (5, "Elmstead Institute", "Education", "elmstead.example"),
    (6, "Fenwick Energy", "Energy", "fenwick.example"),
]

# Five invented people per organization, in ORGANIZATIONS order.
PEOPLE = [
    ["Alice Morgan", "Ben Carter", "Chloe Nash", "Dev Raman", "Elena Ruiz"],
    ["Farah Khan", "George Liu", "Hana Sato", "Ivan Petrov", "Julia Brandt"],
    ["Carla Diaz", "Kofi Mensah", "Lena Vogel", "Marco Rossi", "Nora Quinn"],
    ["Omar Haddad", "Priya Iyer", "Quentin Hale", "Rosa Lindqvist", "Sam Okafor"],
    ["Tara Walsh", "Umar Siddiqui", "Vera Novak", "Will Turner", "Xin Zhao"],
    ["Yusuf Demir", "Zoe Adler", "Aaron Pike", "Bianca Costa", "Caleb Ford"],
]

DOCUMENT_TITLES = [
    "Quarterly Board Minutes",
    "Vendor Master Agreement (Draft)",
    "Incident Response Runbook",
    "FY26 Budget Forecast",
    "Employee Handbook",
    "Data Retention Policy",
    "Client Onboarding Checklist",
    "Security Audit Findings",
    "Product Roadmap Q3",
    "Office Lease Amendment",
]

CONFIDENTIALITY = [f"Confidentiality Level {roman}" for roman in ("I", "II", "III", "IV", "V")]


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--prefix", default=None, help="Database name prefix (default: SHARD_DB_PREFIX or safedocs_demo)")
    parser.add_argument("--reset", action="store_true", help="Drop and recreate the shard databases first")
    return parser.parse_args()


def _scoped_id(shard_index: int, local_id: int) -> int:
    return shard_index * SHARD_ID_STRIDE + local_id


def _run_script(connection, path: Path) -> None:
    from sqlalchemy import text

    script = path.read_text(encoding="utf-8")
    script = "\n".join(line for line in script.splitlines() if not line.strip().startswith("--"))
    for statement in (part.strip() for part in script.split(";")):
        if statement:
            connection.execute(text(statement))


def main() -> int:
    args = _parse_args()
    if args.prefix:
        os.environ["SHARD_DB_PREFIX"] = args.prefix

    # Import after the prefix is in the environment: Config reads it at import time.
    from dotenv import load_dotenv

    load_dotenv(PROJECT_ROOT / ".env")
    from sqlalchemy import create_engine, text
    from werkzeug.security import generate_password_hash

    from safedocs.config import Config
    from safedocs.database import SHARD_ID_STRIDE as APP_SHARD_ID_STRIDE

    assert APP_SHARD_ID_STRIDE == SHARD_ID_STRIDE, "seed and application ID schemes differ"

    shard_names = [Config.shard_config(i)[2] for i in range(Config.SHARD_COUNT)]
    for name in shard_names:
        # Guard against dropping anything that is not clearly a SafeDocs shard database.
        if not re.fullmatch(r"[A-Za-z0-9_]+_shard[0-9]", name):
            print(f"Refusing to manage database {name!r}: name must end in _shard<N>.")
            return 2

    # 1. Create (or recreate) one database per shard.
    for shard_index, db_name in enumerate(shard_names):
        host, port, _ = Config.shard_config(shard_index)
        server_url = Config.shard_database_url(shard_index).rsplit("/", 1)[0] + "/"
        server_engine = create_engine(server_url, future=True)
        with server_engine.begin() as connection:
            if args.reset:
                connection.execute(text(f"DROP DATABASE IF EXISTS `{db_name}`"))
            connection.execute(text(f"CREATE DATABASE IF NOT EXISTS `{db_name}` CHARACTER SET utf8mb4"))
        server_engine.dispose()
        print(f"shard {shard_index}: {db_name} on {host}:{port}")

    engines = [create_engine(Config.shard_database_url(i), future=True) for i in range(Config.SHARD_COUNT)]
    coordinator = engines[Config.COORDINATOR_SHARD_INDEX]

    # 2. Schema: tenant tables everywhere, control + common tables on the coordinator.
    for engine in engines:
        with engine.begin() as connection:
            _run_script(connection, PROJECT_ROOT / "sql" / "tenant_tables.sql")
    with coordinator.begin() as connection:
        _run_script(connection, PROJECT_ROOT / "sql" / "core_tables.sql")
        _run_script(connection, PROJECT_ROOT / "sql" / "common_tables.sql")

    with coordinator.connect() as connection:
        if connection.execute(text("SELECT COUNT(*) FROM `CoreUsers`")).scalar_one():
            print("Data already present; run with --reset to rebuild it.")
            return 0

    rng = random.Random(432)  # deterministic dataset
    base_time = datetime(2026, 1, 5, 9, 0, 0)
    # Hashing is deliberately slow (scrypt); hash each shared password once.
    user_hash = generate_password_hash(DEMO_USER_PASSWORD)
    doc_hash = generate_password_hash(DEMO_DOCUMENT_PASSWORD)

    local_seq = {i: {"user": 0, "doc": 0, "perm": 0} for i in range(Config.SHARD_COUNT)}
    users_by_org: dict[int, list[dict]] = {}

    with coordinator.begin() as control:
        control.execute(
            text("INSERT INTO `Roles` (`RoleID`, `RoleName`, `Description`) VALUES (:id, :name, :desc)"),
            [{"id": r[0], "name": r[1], "desc": r[2]} for r in ROLES],
        )
        control.execute(
            text(
                "INSERT INTO `Organizations` (`OrganizationID`, `OrgName`, `OrgType`, `Address`, `CreatedAt`) "
                "VALUES (:id, :name, :type, :address, :created)"
            ),
            [
                {"id": o[0], "name": o[1], "type": o[2], "address": f"{10 + o[0]} Example Street, Demo City", "created": base_time}
                for o in ORGANIZATIONS
            ],
        )
        control.execute(
            text("INSERT INTO `CoreUsers` (`username`, `password_hash`, `role`, `is_active`) VALUES (:u, :h, 'Admin', 1)"),
            {"u": DEMO_ADMIN_USERNAME, "h": generate_password_hash(DEMO_ADMIN_PASSWORD)},
        )

        for (org_id, _org_name, _org_type, domain), names in zip(ORGANIZATIONS, PEOPLE):
            shard_index = Config.shard_index_for_org(org_id)
            shard = engines[shard_index]
            users_by_org[org_id] = []
            with shard.begin() as data:
                for position, full_name in enumerate(names):
                    local_seq[shard_index]["user"] += 1
                    user_id = _scoped_id(shard_index, local_seq[shard_index]["user"])
                    first, last = full_name.lower().split(" ", 1)
                    username = f"{first}_{last.replace(' ', '')}"
                    role_id = 2 if position < 2 else rng.choice([2, 3, 4])
                    data.execute(
                        text(
                            "INSERT INTO `Users` (`UserID`, `Name`, `Email`, `ContactNumber`, `Age`, `RoleID`, "
                            "`OrganizationID`, `AccountStatus`) VALUES (:id, :name, :email, :phone, :age, :role, :org, 'Active')"
                        ),
                        {
                            "id": user_id,
                            "name": full_name,
                            "email": f"{first}.{last.replace(' ', '')}@{domain}",
                            "phone": f"555-01{org_id:02d}-{position:02d}",
                            "age": rng.randint(24, 61),
                            "role": role_id,
                            "org": org_id,
                        },
                    )
                    data.execute(
                        text(
                            "INSERT INTO `UserPasswords` (`UserID`, `LoginUsername`, `PasswordHash`, `IsActive`) "
                            "VALUES (:id, :username, :hash, 1)"
                        ),
                        {"id": user_id, "username": username, "hash": user_hash},
                    )
                    core_user_id = control.execute(
                        text(
                            "INSERT INTO `CoreUsers` (`username`, `password_hash`, `role`, `is_active`) "
                            "VALUES (:u, :h, 'Regular', 1)"
                        ),
                        {"u": username, "h": user_hash},
                    ).lastrowid
                    control.execute(
                        text("INSERT INTO `CoreMemberLinks` (`core_user_id`, `project_user_id`) VALUES (:c, :p)"),
                        {"c": core_user_id, "p": user_id},
                    )
                    control.execute(
                        text(
                            "INSERT INTO `CoreGroupMemberships` (`core_user_id`, `group_name`) VALUES (:c, 'default')"
                        ),
                        {"c": core_user_id},
                    )
                    control.execute(
                        text(
                            "INSERT INTO `CoreUserShardMap` (`project_user_id`, `organization_id`, `shard_index`) "
                            "VALUES (:p, :o, :s)"
                        ),
                        {"p": user_id, "o": org_id, "s": shard_index},
                    )
                    users_by_org[org_id].append({"id": user_id, "username": username})

                # Ten documents per organization, owned by members of that organization.
                members = users_by_org[org_id]
                for doc_number, title in enumerate(DOCUMENT_TITLES):
                    local_seq[shard_index]["doc"] += 1
                    doc_id = _scoped_id(shard_index, local_seq[shard_index]["doc"])
                    # The first member owns the first four documents so the demo has a clear owner.
                    owner = members[0] if doc_number < 4 else members[doc_number % len(members)]
                    protected = doc_number in (2, 7)
                    created = base_time + timedelta(days=org_id * 3 + doc_number, hours=doc_number)
                    modified = created + timedelta(days=rng.randint(0, 40), minutes=rng.randint(0, 600))
                    data.execute(
                        text(
                            "INSERT INTO `Documents` (`DocID`, `DocName`, `DocSize`, `NumberOfPages`, `FilePath`, "
                            "`ConfidentialityLevel`, `IsPasswordProtected`, `OwnerUserID`, `OrganizationID`, "
                            "`CreatedAt`, `LastModifiedAt`) VALUES (:id, :name, :size, :pages, :path, :conf, "
                            ":protected, :owner, :org, :created, :modified)"
                        ),
                        {
                            "id": doc_id,
                            "name": f"{title}.pdf",
                            "size": rng.randint(40, 4800) * 1024,
                            "pages": rng.randint(1, 60),
                            "path": f"/secure/storage/doc_{doc_id}.pdf",
                            "conf": CONFIDENTIALITY[(doc_number + org_id) % len(CONFIDENTIALITY)],
                            "protected": 1 if protected else 0,
                            "owner": owner["id"],
                            "org": org_id,
                            "created": created,
                            "modified": modified,
                        },
                    )
                    if protected:
                        data.execute(
                            text("INSERT INTO `DocPasswords` (`DocID`, `PasswordHash`) VALUES (:id, :hash)"),
                            {"id": doc_id, "hash": doc_hash},
                        )
                    control.execute(
                        text(
                            "INSERT INTO `CoreDocumentShardMap` (`doc_id`, `organization_id`, `shard_index`) "
                            "VALUES (:d, :o, :s)"
                        ),
                        {"d": doc_id, "o": org_id, "s": shard_index},
                    )

                    # Explicit grants to colleagues in the same organization (never cross-org).
                    if doc_number == 3:
                        grants = []  # left private on purpose: the demo shows a 403 for it
                    elif doc_number == 0:
                        grants = [(members[1], "Edit"), (members[2], "View")]
                    else:
                        others = [m for m in members if m["id"] != owner["id"]]
                        grants = [(m, rng.choice(["View", "View", "Edit", "Delete"])) for m in rng.sample(others, 2)]
                    for grantee, access_type in grants:
                        local_seq[shard_index]["perm"] += 1
                        data.execute(
                            text(
                                "INSERT INTO `Permissions` (`PermissionID`, `DocID`, `UserID`, `AccessType`, `GrantedAt`) "
                                "VALUES (:id, :doc, :user, :access, :granted)"
                            ),
                            {
                                "id": _scoped_id(shard_index, local_seq[shard_index]["perm"]),
                                "doc": doc_id,
                                "user": grantee["id"],
                                "access": access_type,
                                "granted": created + timedelta(hours=1),
                            },
                        )

        control.execute(
            text(
                "INSERT INTO `CoreAuditState` (`state_key`, `state_value`) VALUES ('tracking_started_at', :value) "
                "ON DUPLICATE KEY UPDATE `state_value` = VALUES(`state_value`)"
            ),
            {"value": datetime.now(timezone.utc).isoformat()},
        )

    for engine in engines:
        engine.dispose()

    print("\nSeeded synthetic data:")
    for shard_index in range(Config.SHARD_COUNT):
        orgs = [o[1] for o in ORGANIZATIONS if Config.shard_index_for_org(o[0]) == shard_index]
        counts = local_seq[shard_index]
        print(f"  shard {shard_index}: orgs={orgs} users={counts['user']} documents={counts['doc']} grants={counts['perm']}")
    print("\nDemo logins (synthetic data only):")
    print(f"  {DEMO_ADMIN_USERNAME} / {DEMO_ADMIN_PASSWORD}   (Admin)")
    print(f"  alice_morgan, ben_carter, carla_diaz, ... / {DEMO_USER_PASSWORD}   (Regular)")
    print(f"  Password-protected documents open with: {DEMO_DOCUMENT_PASSWORD}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
