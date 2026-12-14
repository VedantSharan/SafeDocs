from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Generator

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, scoped_session, sessionmaker
from werkzeug.security import generate_password_hash

from safedocs.config import Config
from safedocs.models import Base, CoreAuditState, CoreUser
from sqlalchemy import create_engine

_SHARD_ENGINES: dict[int, Engine] = {}
_SHARD_SESSION_FACTORIES: dict[int, scoped_session] = {}

REQUIRED_PROJECT_TABLES = [
    "Users",
    "Organizations",
    "Roles",
    "Documents",
    "Permissions",
    "Logs",
    "Versions",
]

SHARDED_PROJECT_TABLES = [
    "Users",
    "Documents",
    "Permissions",
    "Logs",
    "Versions",
    "UserPasswords",
    "DocPasswords",
]

COMMON_PROJECT_TABLES = [
    "Organizations",
    "Roles",
]


def shard_index_for_org(organization_id: int) -> int:
    return Config.shard_index_for_org(int(organization_id))


def get_shard_engine(shard_index: int) -> Engine:
    if shard_index < 0 or shard_index >= Config.SHARD_COUNT:
        raise ValueError(f"Invalid shard index: {shard_index}")
    engine = _SHARD_ENGINES.get(shard_index)
    if engine is None:
        engine = create_engine(Config.shard_database_url(shard_index), pool_pre_ping=True, future=True)
        _SHARD_ENGINES[shard_index] = engine
    return engine


def get_coordinator_engine() -> Engine:
    return get_shard_engine(Config.COORDINATOR_SHARD_INDEX)


def get_engine() -> Engine:
    # Backward-compatible alias: coordinator shard engine.
    return get_coordinator_engine()


def get_shard_session(shard_index: int) -> Session:
    factory = _SHARD_SESSION_FACTORIES.get(shard_index)
    if factory is None:
        factory = scoped_session(
            sessionmaker(bind=get_shard_engine(shard_index), autoflush=False, autocommit=False, future=True)
        )
        _SHARD_SESSION_FACTORIES[shard_index] = factory
    return factory()


def get_coordinator_session() -> Session:
    return get_shard_session(Config.COORDINATOR_SHARD_INDEX)


def get_session() -> Session:
    # Backward-compatible alias: coordinator shard session.
    return get_coordinator_session()


@contextmanager
def session_scope() -> Generator[Session, None, None]:
    session = get_coordinator_session()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_core_schema() -> None:
    engine = get_coordinator_engine()
    Base.metadata.create_all(bind=engine)

    with session_scope() as session:
        tracking_key = "tracking_started_at"
        state = session.get(CoreAuditState, tracking_key)
        if state is None:
            state = CoreAuditState(
                state_key=tracking_key,
                state_value=datetime.now(timezone.utc).isoformat(),
            )
            session.add(state)


def seed_default_admin() -> None:
    # Only bootstrap an admin when a password was explicitly configured, so the
    # app never ships with a well-known admin credential.
    if not Config.DEFAULT_ADMIN_PASSWORD:
        return
    with session_scope() as session:
        admin = (
            session.query(CoreUser)
            .filter(CoreUser.username == Config.DEFAULT_ADMIN_USERNAME)
            .one_or_none()
        )
        if admin is None:
            session.add(
                CoreUser(
                    username=Config.DEFAULT_ADMIN_USERNAME,
                    password_hash=generate_password_hash(Config.DEFAULT_ADMIN_PASSWORD),
                    role="Admin",
                    is_active=True,
                )
            )


def get_missing_project_tables() -> list[str]:
    missing: list[str] = []
    # Common tables are expected on coordinator shard only.
    try:
        coordinator_inspector = inspect(get_coordinator_engine())
        coordinator_existing = {name.lower() for name in coordinator_inspector.get_table_names()}
        for name in COMMON_PROJECT_TABLES:
            if name.lower() not in coordinator_existing:
                missing.append(f"shard_{Config.COORDINATOR_SHARD_INDEX}:{name}")
    except SQLAlchemyError:
        for name in COMMON_PROJECT_TABLES:
            missing.append(f"shard_{Config.COORDINATOR_SHARD_INDEX}:{name}")

    for shard_index in range(Config.SHARD_COUNT):
        try:
            inspector = inspect(get_shard_engine(shard_index))
            existing = {name.lower() for name in inspector.get_table_names()}

            for name in SHARDED_PROJECT_TABLES:
                if name.lower() not in existing:
                    missing.append(f"shard_{shard_index}:{name}")
        except SQLAlchemyError:
            for name in SHARDED_PROJECT_TABLES:
                missing.append(f"shard_{shard_index}:{name}")
    return missing


def next_numeric_id(session: Session, table_name: str, id_column: str) -> int:
    query = text(f"SELECT COALESCE(MAX(`{id_column}`), 0) + 1 AS next_id FROM `{table_name}`")
    result = session.execute(query).scalar_one()
    return int(result)


SHARD_ID_STRIDE = 1_000_000_000


def next_shard_scoped_id(session: Session, table_name: str, id_column: str, shard_index: int) -> int:
    """Allocate the next ID inside this shard's range [shard * 1e9 + 1, (shard + 1) * 1e9).

    Embedding the shard index in the ID keeps IDs globally unique without a
    central allocator, and makes the owning shard visible in the ID itself.
    Only IDs already inside the range are considered when taking the MAX;
    taking the MAX over the whole column would re-add the offset to an
    already-offset ID and push new IDs into other shards' ranges. MAX + 1 is not safe under concurrent inserts: the primary key turns
    a race into an IntegrityError rather than a duplicate.
    """
    lower = int(shard_index) * SHARD_ID_STRIDE
    upper = lower + SHARD_ID_STRIDE
    query = text(
        f"SELECT COALESCE(MAX(`{id_column}`), :lower) + 1 FROM `{table_name}` "
        f"WHERE `{id_column}` > :lower AND `{id_column}` < :upper"
    )
    next_id = int(session.execute(query, {"lower": lower, "upper": upper}).scalar_one())
    if next_id >= upper:
        raise RuntimeError(f"ID range exhausted for {table_name} on shard {shard_index}")
    return next_id


def get_user_shard_mapping(coordinator_session: Session, project_user_id: int) -> tuple[int, int] | None:
    row = coordinator_session.execute(
        text(
            """
            SELECT `organization_id`, `shard_index`
            FROM `CoreUserShardMap`
            WHERE `project_user_id` = :project_user_id
            """
        ),
        {"project_user_id": int(project_user_id)},
    ).mappings().first()
    if row is None:
        return None
    return int(row["organization_id"]), int(row["shard_index"])


def upsert_user_shard_mapping(
    coordinator_session: Session,
    project_user_id: int,
    organization_id: int,
    shard_index: int,
) -> None:
    coordinator_session.execute(
        text(
            """
            INSERT INTO `CoreUserShardMap` (`project_user_id`, `organization_id`, `shard_index`)
            VALUES (:project_user_id, :organization_id, :shard_index)
            ON DUPLICATE KEY UPDATE
                `organization_id` = VALUES(`organization_id`),
                `shard_index` = VALUES(`shard_index`)
            """
        ),
        {
            "project_user_id": int(project_user_id),
            "organization_id": int(organization_id),
            "shard_index": int(shard_index),
        },
    )


def delete_user_shard_mapping(coordinator_session: Session, project_user_id: int) -> None:
    coordinator_session.execute(
        text("DELETE FROM `CoreUserShardMap` WHERE `project_user_id` = :project_user_id"),
        {"project_user_id": int(project_user_id)},
    )


def resolve_user_shard(coordinator_session: Session, project_user_id: int) -> tuple[int, int] | None:
    mapping = get_user_shard_mapping(coordinator_session, project_user_id)
    if mapping is not None:
        return mapping

    for shard_index in range(Config.SHARD_COUNT):
        shard_session = get_shard_session(shard_index)
        try:
            row = shard_session.execute(
                text("SELECT `OrganizationID` FROM `Users` WHERE `UserID` = :user_id"),
                {"user_id": int(project_user_id)},
            ).mappings().first()
            if row is not None:
                organization_id = int(row["OrganizationID"])
                upsert_user_shard_mapping(
                    coordinator_session,
                    project_user_id=project_user_id,
                    organization_id=organization_id,
                    shard_index=shard_index,
                )
                return organization_id, shard_index
        finally:
            shard_session.close()
    return None


def get_doc_shard_mapping(coordinator_session: Session, doc_id: int) -> tuple[int, int] | None:
    row = coordinator_session.execute(
        text(
            """
            SELECT `organization_id`, `shard_index`
            FROM `CoreDocumentShardMap`
            WHERE `doc_id` = :doc_id
            """
        ),
        {"doc_id": int(doc_id)},
    ).mappings().first()
    if row is None:
        return None
    return int(row["organization_id"]), int(row["shard_index"])


def upsert_doc_shard_mapping(
    coordinator_session: Session,
    doc_id: int,
    organization_id: int,
    shard_index: int,
) -> None:
    coordinator_session.execute(
        text(
            """
            INSERT INTO `CoreDocumentShardMap` (`doc_id`, `organization_id`, `shard_index`)
            VALUES (:doc_id, :organization_id, :shard_index)
            ON DUPLICATE KEY UPDATE
                `organization_id` = VALUES(`organization_id`),
                `shard_index` = VALUES(`shard_index`)
            """
        ),
        {
            "doc_id": int(doc_id),
            "organization_id": int(organization_id),
            "shard_index": int(shard_index),
        },
    )


def delete_doc_shard_mapping(coordinator_session: Session, doc_id: int) -> None:
    coordinator_session.execute(
        text("DELETE FROM `CoreDocumentShardMap` WHERE `doc_id` = :doc_id"),
        {"doc_id": int(doc_id)},
    )


def resolve_doc_shard(coordinator_session: Session, doc_id: int) -> tuple[int, int] | None:
    mapping = get_doc_shard_mapping(coordinator_session, doc_id)
    if mapping is not None:
        return mapping

    for shard_index in range(Config.SHARD_COUNT):
        shard_session = get_shard_session(shard_index)
        try:
            row = shard_session.execute(
                text("SELECT `OrganizationID` FROM `Documents` WHERE `DocID` = :doc_id"),
                {"doc_id": int(doc_id)},
            ).mappings().first()
            if row is not None:
                organization_id = int(row["OrganizationID"])
                upsert_doc_shard_mapping(
                    coordinator_session,
                    doc_id=doc_id,
                    organization_id=organization_id,
                    shard_index=shard_index,
                )
                return organization_id, shard_index
        finally:
            shard_session.close()
    return None


def find_permission_shard(permission_id: int) -> int | None:
    for shard_index in range(Config.SHARD_COUNT):
        shard_session = get_shard_session(shard_index)
        try:
            row = shard_session.execute(
                text("SELECT 1 FROM `Permissions` WHERE `PermissionID` = :permission_id"),
                {"permission_id": int(permission_id)},
            ).first()
            if row is not None:
                return shard_index
        finally:
            shard_session.close()
    return None


def iter_shard_sessions() -> list[tuple[int, Session]]:
    return [(idx, get_shard_session(idx)) for idx in range(Config.SHARD_COUNT)]


def run_sql_script(script_path: str) -> None:
    with open(script_path, "r", encoding="utf-8") as handle:
        script = handle.read()

    statements = [part.strip() for part in script.split(";") if part.strip()]
    with get_engine().begin() as connection:
        for statement in statements:
            connection.execute(text(statement))
