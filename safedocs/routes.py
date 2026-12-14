from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, current_app, g, jsonify, make_response, redirect, render_template, request, url_for
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from werkzeug.security import check_password_hash, generate_password_hash

from safedocs.audit import log_audit_event
from safedocs.auth import extract_session_token, issue_session, login_required, validate_session
from safedocs.config import Config
from safedocs.database import (
    delete_doc_shard_mapping,
    delete_user_shard_mapping,
    find_permission_shard,
    get_coordinator_session,
    get_doc_shard_mapping,
    get_missing_project_tables,
    get_shard_session,
    iter_shard_sessions,
    next_shard_scoped_id,
    resolve_doc_shard,
    resolve_user_shard,
    shard_index_for_org,
    upsert_doc_shard_mapping,
    upsert_user_shard_mapping,
)
from safedocs.models import CoreAuditState, CoreGroupMembership, CoreMemberLink, CoreSession, CoreUser

bp = Blueprint("safedocs", __name__)


def _payload() -> dict[str, Any]:
    if request.is_json:
        data = request.get_json(silent=True)
        return data if isinstance(data, dict) else {}
    return request.form.to_dict(flat=True)


def _to_iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "y", "on"}:
            return True
        if normalized in {"0", "false", "no", "n", "off", ""}:
            return False
    return bool(value)


def _extract_document_password(data: dict[str, Any]) -> str | None:
    for key in ("DocumentPassword", "document_password", "doc_password", "password"):
        value = data.get(key)
        if value is not None:
            return str(value)
    return None


CONFIDENTIALITY_LEVELS = [
    f"Confidentiality Level {numeral}"
    for numeral in ("I", "II", "III", "IV", "V", "VI", "VII", "VIII", "IX", "X")
]

# Fields that define where a document lives and who controls it. They are set
# at creation time and cannot be changed through the update API: changing the
# owner would let an editor take over a document, and changing the organization
# would leave the row on the wrong shard.
IMMUTABLE_DOCUMENT_FIELDS = ("OwnerUserID", "OrganizationID", "FilePath")


def _normalize_confidentiality(value: Any) -> str | None:
    level = str(value or "").strip()
    if not level.startswith("Confidentiality "):
        level = f"Confidentiality {level}"
    return level if level in CONFIDENTIALITY_LEVELS else None


def _positive_int(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a positive integer")
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{field} must be a positive integer") from None
    if number < 1:
        raise ValueError(f"{field} must be a positive integer")
    return number


def _validated_document_fields(data: dict[str, Any], current: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate the editable document fields, falling back to current values. Raises ValueError."""
    defaults = current or {
        "DocName": "",
        "DocSize": 1024,
        "NumberOfPages": 1,
        "ConfidentialityLevel": "Confidentiality Level I",
    }
    name = str(data.get("DocName", defaults["DocName"]) or "").strip()
    if not name or len(name) > 255:
        raise ValueError("DocName must be between 1 and 255 characters")
    confidentiality = _normalize_confidentiality(data.get("ConfidentialityLevel", defaults["ConfidentialityLevel"]))
    if confidentiality is None:
        raise ValueError("ConfidentialityLevel must be one of Level I to Level X")
    return {
        "DocName": name,
        "DocSize": _positive_int(data.get("DocSize", defaults["DocSize"]), "DocSize"),
        "NumberOfPages": _positive_int(data.get("NumberOfPages", defaults["NumberOfPages"]), "NumberOfPages"),
        "ConfidentialityLevel": confidentiality,
    }


def _server_error(message: str):
    """Log the active exception server-side and return a generic 500 response."""
    current_app.logger.exception(message)
    return jsonify({"error": message}), 500


def _conflict_error():
    current_app.logger.warning("Integrity error", exc_info=True)
    return jsonify({"error": "The request conflicts with existing data"}), 409


def _rollback(*sessions) -> None:
    for session in sessions:
        if session is not None:
            session.rollback()


def _archived_username(username: str, core_user_id: int) -> str:
    # Keep a traceable tombstone while freeing the original username for reuse.
    suffix = f"__deleted__{core_user_id}__{int(datetime.utcnow().timestamp())}"
    max_len = 80
    base_len = max_len - len(suffix)
    if base_len <= 0:
        return suffix[-max_len:]
    return f"{username[:base_len]}{suffix}"


def _project_tables_ready():
    if not current_app.config.get("DB_READY", True):
        return (
            False,
            jsonify({"error": "Database is unavailable. Start MySQL and retry."}),
            503,
        )

    missing = get_missing_project_tables()
    if missing:
        return False, jsonify({
            "error": "Required project tables are missing",
            "missing_tables": missing,
        }), 500
    return True, None, None


def _format_username_as_display_name(username: str) -> str:
    cleaned = username.replace("_", " ").replace(".", " ").replace("-", " ").strip()
    if not cleaned:
        return "User"
    return " ".join(part.capitalize() for part in cleaned.split())


def _resolve_display_name(db_session, auth_context) -> str:
    raw_username = str(auth_context.core_user.username or "").strip()
    formatted_username = _format_username_as_display_name(raw_username)

    if auth_context.project_user_id is not None:
        row = db_session.execute(
            text("SELECT `Name` FROM `Users` WHERE `UserID` = :user_id"),
            {"user_id": auth_context.project_user_id},
        ).mappings().first()
        if row is not None:
            name = str(row.get("Name") or "").strip()
            if name:
                if raw_username and name == raw_username:
                    return formatted_username
                if any(ch in name for ch in ("_", "-", ".")):
                    return _format_username_as_display_name(name)
                return name

    return formatted_username


def _document_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "DocID": row["DocID"],
        "DocName": row["DocName"],
        "DocSize": row["DocSize"],
        "NumberOfPages": row["NumberOfPages"],
        "FilePath": row["FilePath"],
        "ConfidentialityLevel": row["ConfidentialityLevel"],
        "IsPasswordProtected": bool(row["IsPasswordProtected"]),
        "OwnerName": row.get("OwnerName"),
        "OwnerUserID": row["OwnerUserID"],
        "OrganizationName": row.get("OrganizationName"),
        "OrganizationID": row["OrganizationID"],
        "ShardIndex": shard_index_for_org(int(row["OrganizationID"])),
        "CreatedAt": _to_iso(row["CreatedAt"]),
        "LastModifiedAt": _to_iso(row["LastModifiedAt"]),
    }


def _control_session():
    return getattr(g, "control_session", None)


def _organization_lookup() -> dict[int, str]:
    control = _control_session()
    if control is None:
        return {}
    rows = control.execute(
        text("SELECT `OrganizationID`, `OrgName` FROM `Organizations`")
    ).mappings().all()
    return {int(row["OrganizationID"]): str(row["OrgName"]) for row in rows}


def _role_lookup() -> dict[int, str]:
    control = _control_session()
    if control is None:
        return {}
    rows = control.execute(
        text("SELECT `RoleID`, `RoleName` FROM `Roles`")
    ).mappings().all()
    return {int(row["RoleID"]): str(row["RoleName"]) for row in rows}


def _doc_shard_index(doc_id: int) -> int | None:
    control = _control_session()
    if control is None:
        return None
    mapping = get_doc_shard_mapping(control, doc_id)
    if mapping is None:
        mapping = resolve_doc_shard(control, doc_id)
    if mapping is None:
        return None
    return int(mapping[1])


def _doc_session(doc_id: int):
    shard_index = _doc_shard_index(doc_id)
    if shard_index is None:
        return None
    return get_shard_session(shard_index)


def _document_exists(db_session, doc_id: int) -> bool:
    if db_session is None:
        return False
    exists = db_session.execute(
        text("SELECT 1 FROM `Documents` WHERE `DocID` = :doc_id"),
        {"doc_id": doc_id},
    ).first() is not None
    if exists:
        return True

    mapped_session = _doc_session(doc_id)
    if mapped_session is None:
        return False
    try:
        return mapped_session.execute(
            text("SELECT 1 FROM `Documents` WHERE `DocID` = :doc_id"),
            {"doc_id": doc_id},
        ).first() is not None
    finally:
        mapped_session.close()


def _count_accessible_documents(db_session, auth_context) -> int:
    if auth_context.core_user.role == "Admin":
        total = 0
        for shard_index, shard_session in iter_shard_sessions():
            try:
                total += int(shard_session.execute(text("SELECT COUNT(*) FROM `Documents`")).scalar_one())
            finally:
                shard_session.close()
        return total

    if auth_context.project_user_id is None:
        return 0

    return int(
        db_session.execute(
            text(
                """
                SELECT COUNT(*)
                FROM `Documents` d
                WHERE d.`OwnerUserID` = :project_user_id
                   OR EXISTS (
                        SELECT 1
                        FROM `Permissions` p
                        WHERE p.`DocID` = d.`DocID`
                          AND p.`UserID` = :project_user_id
                          AND p.`AccessType` IN ('View', 'Edit', 'Delete')
                   )
                """
            ),
            {"project_user_id": auth_context.project_user_id},
        ).scalar_one()
    )


def _list_accessible_documents(db_session, auth_context, limit: int) -> list[dict[str, Any]]:
    if auth_context.core_user.role == "Admin":
        docs: list[dict[str, Any]] = []
        for shard_index, shard_session in iter_shard_sessions():
            try:
                rows = shard_session.execute(
                    text(
                        """
                        SELECT
                            d.*,
                            u.`Name` AS `OwnerName`
                        FROM `Documents` d
                        LEFT JOIN `Users` u ON u.`UserID` = d.`OwnerUserID`
                        ORDER BY d.`LastModifiedAt` DESC
                        LIMIT :limit
                        """
                    ),
                    {"limit": limit},
                ).mappings().all()

                for row in rows:
                    doc = _document_from_row(dict(row))
                    doc["CanView"] = True
                    doc["CanEdit"] = True
                    doc["CanDelete"] = True
                    doc["IsOwner"] = True
                    docs.append(doc)
            finally:
                shard_session.close()

        org_lookup = _organization_lookup()
        for doc in docs:
            doc["OrganizationName"] = org_lookup.get(int(doc["OrganizationID"]))
        docs.sort(key=lambda item: item.get("LastModifiedAt") or "", reverse=True)
        return docs[:limit]

    if auth_context.project_user_id is None:
        return []

    rows = db_session.execute(
        text(
            """
            SELECT
                d.*,
                u.`Name` AS `OwnerName`,
                CASE WHEN d.`OwnerUserID` = :project_user_id THEN 1 ELSE 0 END AS `IsOwner`,
                EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` IN ('View', 'Edit', 'Delete')
                ) AS `HasViewPermission`,
                EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` IN ('Edit', 'Delete')
                ) AS `HasEditPermission`,
                EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` = 'Delete'
                ) AS `HasDeletePermission`
            FROM `Documents` d
            LEFT JOIN `Users` u ON u.`UserID` = d.`OwnerUserID`
            WHERE d.`OwnerUserID` = :project_user_id
               OR EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` IN ('View', 'Edit', 'Delete')
               )
            ORDER BY d.`LastModifiedAt` DESC
            LIMIT :limit
            """
        ),
        {"project_user_id": auth_context.project_user_id, "limit": limit},
    ).mappings().all()

    docs = []
    org_lookup = _organization_lookup()
    for row in rows:
        row_dict = dict(row)
        is_owner = bool(row_dict.get("IsOwner"))
        can_view = is_owner or bool(row_dict.get("HasViewPermission"))
        can_edit = is_owner or bool(row_dict.get("HasEditPermission"))
        can_delete = is_owner or bool(row_dict.get("HasDeletePermission"))

        doc = _document_from_row(row_dict)
        doc["OrganizationName"] = org_lookup.get(int(doc["OrganizationID"]))
        doc["CanView"] = can_view
        doc["CanEdit"] = can_edit
        doc["CanDelete"] = can_delete
        doc["IsOwner"] = is_owner
        docs.append(doc)

    return docs


def _get_document_with_access(db_session, auth_context, doc_id: int) -> dict[str, Any] | None:
    if auth_context.core_user.role == "Admin":
        admin_doc_session = _doc_session(doc_id)
        if admin_doc_session is None:
            return None
        try:
            row = admin_doc_session.execute(
            text(
                """
                SELECT
                    d.*,
                    u.`Name` AS `OwnerName`
                FROM `Documents` d
                LEFT JOIN `Users` u ON u.`UserID` = d.`OwnerUserID`
                WHERE d.`DocID` = :doc_id
                """
            ),
            {"doc_id": doc_id},
        ).mappings().first()
        finally:
            admin_doc_session.close()
        if row is None:
            return None

        doc = _document_from_row(dict(row))
        doc["OrganizationName"] = _organization_lookup().get(int(doc["OrganizationID"]))
        doc["CanView"] = True
        doc["CanEdit"] = True
        doc["CanDelete"] = True
        doc["IsOwner"] = True
        return doc

    if auth_context.project_user_id is None:
        return None

    row = db_session.execute(
        text(
            """
            SELECT
                d.*,
                u.`Name` AS `OwnerName`,
                CASE WHEN d.`OwnerUserID` = :project_user_id THEN 1 ELSE 0 END AS `IsOwner`,
                EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` IN ('View', 'Edit', 'Delete')
                ) AS `HasViewPermission`,
                EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` IN ('Edit', 'Delete')
                ) AS `HasEditPermission`,
                EXISTS (
                    SELECT 1 FROM `Permissions` p
                    WHERE p.`DocID` = d.`DocID`
                      AND p.`UserID` = :project_user_id
                      AND p.`AccessType` = 'Delete'
                ) AS `HasDeletePermission`
            FROM `Documents` d
                LEFT JOIN `Users` u ON u.`UserID` = d.`OwnerUserID`
            WHERE d.`DocID` = :doc_id
              AND (
                    d.`OwnerUserID` = :project_user_id
                 OR EXISTS (
                        SELECT 1 FROM `Permissions` p
                        WHERE p.`DocID` = d.`DocID`
                          AND p.`UserID` = :project_user_id
                          AND p.`AccessType` IN ('View', 'Edit', 'Delete')
                 )
              )
            """
        ),
        {"doc_id": doc_id, "project_user_id": auth_context.project_user_id},
    ).mappings().first()

    if row is None:
        return None

    row_dict = dict(row)
    is_owner = bool(row_dict.get("IsOwner"))
    can_view = is_owner or bool(row_dict.get("HasViewPermission"))
    can_edit = is_owner or bool(row_dict.get("HasEditPermission"))
    can_delete = is_owner or bool(row_dict.get("HasDeletePermission"))

    doc = _document_from_row(row_dict)
    doc["OrganizationName"] = _organization_lookup().get(int(doc["OrganizationID"]))
    doc["CanView"] = can_view
    doc["CanEdit"] = can_edit
    doc["CanDelete"] = can_delete
    doc["IsOwner"] = is_owner
    return doc


def _shard_overview() -> list[dict[str, Any]]:
    """Per-shard row counts and organization placement (fan-out over all shards)."""
    org_lookup = _organization_lookup()
    overview: list[dict[str, Any]] = []
    for shard_index, shard_session in iter_shard_sessions():
        host, port, db_name = Config.shard_config(shard_index)
        entry: dict[str, Any] = {
            "ShardIndex": shard_index,
            "IsCoordinator": shard_index == Config.COORDINATOR_SHARD_INDEX,
            "Endpoint": f"{host}:{port}/{db_name}",
            "Organizations": [
                {"OrganizationID": org_id, "OrgName": name}
                for org_id, name in sorted(org_lookup.items())
                if shard_index_for_org(org_id) == shard_index
            ],
        }
        try:
            for table in ("Users", "Documents", "Permissions"):
                entry[f"{table}Count"] = int(
                    shard_session.execute(text(f"SELECT COUNT(*) FROM `{table}`")).scalar_one()
                )
            entry["Available"] = True
        except SQLAlchemyError:
            # Report a down shard instead of failing the whole overview.
            current_app.logger.warning("Shard %s unavailable", shard_index, exc_info=True)
            entry["Available"] = False
        finally:
            shard_session.close()
        overview.append(entry)
    return overview


def _verify_document_password(db_session, doc_id: int, candidate_password: str) -> bool:
    password_row = db_session.execute(
        text("SELECT `PasswordHash` FROM `DocPasswords` WHERE `DocID` = :doc_id"),
        {"doc_id": doc_id},
    ).mappings().first()
    if password_row is None:
        return False
    return check_password_hash(str(password_row["PasswordHash"]), candidate_password)


@bp.route("/", methods=["GET"])
def home():
    return redirect(url_for("safedocs.login_page"))
    # return jsonify({"message": })


@bp.route("/api/health", methods=["GET"])
def health():
    return jsonify(
        {
            "status": "ok",
            "service": "safedocs",
            "db_ready": bool(current_app.config.get("DB_READY", False)),
        }
    )


@bp.route("/login", methods=["GET"])
def login_page():
    return render_template("login.html")


def _login_failure(message: str, status_code: int, username: str = ""):
    """JSON clients get a JSON error; browser form posts get the login page back."""
    if request.is_json:
        return jsonify({"error": message}), status_code
    return render_template("login.html", error=message, username=username), status_code


@bp.route("/login", methods=["POST"])
def login_api():
    if not current_app.config.get("DB_READY", True):
        return _login_failure("Database is unavailable. Start MySQL and retry.", 503)

    data = _payload()
    username = str(data.get("user") or data.get("username") or "").strip()
    password = str(data.get("password") or "")

    if not username or not password:
        return _login_failure("Missing parameters", 401, username)

    db_session = get_coordinator_session()
    try:
        user = (
            db_session.query(CoreUser)
            .filter(CoreUser.username == username, CoreUser.is_active.is_(True))
            .one_or_none()
        )
        if user is None:
            return _login_failure("Invalid credentials", 401, username)

        member_link = (
            db_session.query(CoreMemberLink)
            .filter(CoreMemberLink.core_user_id == user.id)
            .one_or_none()
        )

        password_valid = False
        password_row = None
        if member_link is not None:
            password_row = None
            resolved = resolve_user_shard(db_session, member_link.project_user_id)
            if resolved is not None:
                _, shard_index = resolved
                user_session = get_shard_session(shard_index)
                try:
                    password_row = user_session.execute(
                        text(
                            """
                            SELECT up.`PasswordHash`, u.`AccountStatus`
                            FROM `UserPasswords` up
                            LEFT JOIN `Users` u ON u.`UserID` = up.`UserID`
                            WHERE up.`UserID` = :user_id
                              AND up.`LoginUsername` = :login_username
                              AND up.`IsActive` = 1
                            """
                        ),
                        {"user_id": member_link.project_user_id, "login_username": username},
                    ).mappings().first()
                finally:
                    user_session.close()

            if password_row is not None:
                password_valid = check_password_hash(str(password_row["PasswordHash"]), password)
            else:
                # Backward compatibility for members created before UserPasswords existed.
                password_valid = check_password_hash(user.password_hash, password)
        else:
            # Core users without project mapping (for example default admin).
            password_valid = check_password_hash(user.password_hash, password)

        if not password_valid:
            return _login_failure("Invalid credentials", 401, username)

        # Checked only after the password, so account status cannot be probed.
        if password_row is not None and password_row.get("AccountStatus") not in (None, "Active"):
            return _login_failure("Account is not active", 403, username)

        token, expires_at = issue_session(db_session, user)
        
        log_audit_event(
            db_session=db_session,
            action="login",
            entity="CoreUsers",
            entity_id=str(user.id),
            status="SUCCESS",
            actor_core_user_id=user.id,
            session_token=token,
            details={
                "username": username,
                "role": user.role,
            },
        )
        
        db_session.commit()

        payload = {
            "message": "Login successful",
            "session_token": token,
            "expiry": expires_at.isoformat(),
        }

        if request.is_json:
            # For JSON requests, return token but also set cookie so page-mode routes work
            response = make_response(jsonify(payload), 200)
            response.set_cookie(
                "session_token",
                token,
                httponly=True,
                samesite="Lax",
                secure=Config.SESSION_COOKIE_SECURE,
            )
            return response

        response = make_response(redirect(url_for("safedocs.dashboard")))
        response.set_cookie(
            "session_token",
            token,
            httponly=True,
            samesite="Lax",
            secure=Config.SESSION_COOKIE_SECURE,
        )
        return response
    finally:
        db_session.close()


@bp.route("/isAuth", methods=["GET"])
def is_auth():
    if not current_app.config.get("DB_READY", True):
        return jsonify({"error": "Database is unavailable. Start MySQL and retry."}), 503

    token = extract_session_token()

    db_session = get_coordinator_session()
    try:
        context, error = validate_session(db_session, token)
        if error is not None:
            return jsonify({"error": error.message}), error.status_code

        return (
            jsonify(
                {
                    "message": "User is authenticated",
                    "username": context.core_user.username,
                    "role": context.core_user.role,
                    "expiry": _to_iso(context.core_session.expires_at),
                }
            ),
            200,
        )
    finally:
        db_session.close()


@bp.route("/logout", methods=["POST"])
@login_required()
def logout():
    db_session = _control_session()
    if db_session is None:
        return jsonify({"error": "Coordinator session unavailable"}), 500
    auth_context = g.auth_context

    auth_context.core_session.is_active = False
    
    log_audit_event(
        db_session=db_session,
        action="logout",
        entity="CoreSessions",
        entity_id=str(auth_context.core_session.id),
        status="SUCCESS",
        actor_core_user_id=auth_context.core_user.id,
        session_token=g.session_token,
        details={
            "username": auth_context.core_user.username,
            "role": auth_context.core_user.role,
        },
    )
    
    db_session.commit()

    response = jsonify({"message": "Logged out"})
    response.delete_cookie("session_token")
    return response


@bp.route("/dashboard", methods=["GET"])
@login_required(page_mode=True)
def dashboard():
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    db_session = g.db_session
    auth_context = g.auth_context
    page = max(request.args.get("page", 1, type=int), 1)
    search = request.args.get("search", "", type=str).strip()
    per_page = 10
    offset = (page - 1) * per_page
    role_options = []
    organization_options = []

    if auth_context.core_user.role == "Admin":
        all_members: list[dict[str, Any]] = []
        for shard_index, shard_session in iter_shard_sessions():
            try:
                rows = shard_session.execute(
                    text("SELECT `UserID`, `Name`, `Email`, `OrganizationID`, `AccountStatus` FROM `Users`")
                ).mappings().all()
                all_members.extend(dict(row) for row in rows)
            finally:
                shard_session.close()

        if search:
            needle = search.lower()
            all_members = [
                row
                for row in all_members
                if needle in str(row.get("Name", "")).lower()
                or needle in str(row.get("Email", "")).lower()
                or needle in str(row.get("UserID", "")).lower()
            ]

        all_members.sort(key=lambda item: int(item.get("UserID", 0)))
        total_count = len(all_members)
        member_rows = all_members[offset:offset + per_page]
        total_pages = (total_count + per_page - 1) // per_page

        role_options = db_session.execute(
            text(
                """
                SELECT `RoleID`, `RoleName`
                FROM `Roles`
                ORDER BY `RoleID`
                """
            )
        ).mappings().all()

        organization_options = db_session.execute(
            text(
                """
                SELECT `OrganizationID`, `OrgName`
                FROM `Organizations`
                ORDER BY `OrganizationID`
                """
            )
        ).mappings().all()
    else:
        member_rows = []
        total_pages = 1

    document_count = _count_accessible_documents(db_session, auth_context)
    display_name = _resolve_display_name(db_session, auth_context)
    shard_overview = _shard_overview() if auth_context.core_user.role == "Admin" else []

    return render_template(
        "dashboard.html",
        shard_overview=shard_overview,
        shard_count=Config.SHARD_COUNT,
        user=display_name,
        display_name=display_name,
        username=auth_context.core_user.username,
        role=auth_context.core_user.role,
        members=member_rows,
        role_options=role_options,
        organization_options=organization_options,
        document_count=document_count,
        page=page,
        total_pages=total_pages,
        search=search,
    )


@bp.route("/portfolio/<int:member_id>", methods=["GET"])
@login_required(page_mode=True)
def portfolio(member_id: int):
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    db_session = g.db_session
    auth_context = g.auth_context

    lookup_session = db_session
    temp_session = None
    if auth_context.core_user.role == "Admin":
        control_session = _control_session()
        if control_session is not None:
            resolved = resolve_user_shard(control_session, member_id)
            if resolved is not None:
                _, shard_index = resolved
                temp_session = get_shard_session(shard_index)
                lookup_session = temp_session

    member_row = lookup_session.execute(
        text(
            """
            SELECT u.`UserID`, u.`Name`, u.`Email`, u.`Age`, u.`RoleID`,
                   u.`OrganizationID`, u.`AccountStatus`
            FROM `Users` u
            WHERE u.`UserID` = :member_id
            """
        ),
        {"member_id": member_id},
    ).mappings().first()

    if temp_session is not None:
        temp_session.close()

    if member_row is None:
        return jsonify({"error": "Member not found"}), 404

    if auth_context.core_user.role != "Admin":
        if auth_context.project_organization_id is None:
            return jsonify({"error": "Insufficient portfolio access"}), 403
        if int(member_row["OrganizationID"]) != int(auth_context.project_organization_id):
            return jsonify({"error": "Insufficient portfolio access"}), 403

    role_lookup = _role_lookup()
    org_lookup = _organization_lookup()
    member_row = dict(member_row)
    member_row["RoleName"] = role_lookup.get(int(member_row["RoleID"]))
    member_row["OrgName"] = org_lookup.get(int(member_row["OrganizationID"]))

    # Find the CoreUser linked to this project user (if admin needs to deactivate)
    core_user_id = None
    if auth_context.core_user.role == "Admin":
        member_link = db_session.query(CoreMemberLink).filter(
            CoreMemberLink.project_user_id == member_id
        ).one_or_none()
        if member_link:
            core_user_id = member_link.core_user_id

    return render_template(
        "portfolio.html",
        member=member_row,
        is_admin=auth_context.core_user.role == "Admin",
        core_user_id=core_user_id,
    )


@bp.route("/members", methods=["GET"])
@login_required(page_mode=True)
def members_page():
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    db_session = g.db_session
    auth_context = g.auth_context

    if auth_context.core_user.role == "Admin":
        member_rows = []
        for shard_index, shard_session in iter_shard_sessions():
            try:
                rows = shard_session.execute(
                    text(
                        """
                        SELECT u.`UserID`, u.`Name`, u.`Email`, u.`OrganizationID`,
                               u.`AccountStatus`
                        FROM `Users` u
                        ORDER BY u.`UserID`
                        LIMIT 300
                        """
                    )
                ).mappings().all()
                member_rows.extend(rows)
            finally:
                shard_session.close()
        member_rows = sorted(member_rows, key=lambda row: int(row["UserID"]))[:300]
    else:
        if auth_context.project_organization_id is None:
            return jsonify({"error": "Current user is not mapped to project member data"}), 403

        member_rows = db_session.execute(
            text(
                """
                SELECT u.`UserID`, u.`Name`, u.`Email`, u.`OrganizationID`,
                       u.`AccountStatus`
                FROM `Users` u
                WHERE u.`OrganizationID` = :org_id
                ORDER BY u.`UserID`
                LIMIT 300
                """
            ),
            {"org_id": auth_context.project_organization_id},
        ).mappings().all()

    org_lookup = _organization_lookup()
    member_rows = [
        {
            **dict(row),
            "OrganizationName": org_lookup.get(int(row["OrganizationID"])) if row.get("OrganizationID") is not None else None,
        }
        for row in member_rows
    ]

    display_name = _resolve_display_name(db_session, auth_context)

    return render_template(
        "members.html",
        username=auth_context.core_user.username,
        display_name=display_name,
        role=auth_context.core_user.role,
        members=member_rows,
    )


@bp.route("/documents", methods=["GET"])
@login_required(page_mode=True)
def documents_page():
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    db_session = g.db_session
    auth_context = g.auth_context
    limit = min(max(request.args.get("limit", 100, type=int), 1), 300)
    docs = _list_accessible_documents(db_session, auth_context, limit)
    display_name = _resolve_display_name(db_session, auth_context)

    return render_template(
        "documents.html",
        username=auth_context.core_user.username,
        display_name=display_name,
        role=auth_context.core_user.role,
        user_id=auth_context.project_user_id,
        organization_id=auth_context.project_organization_id,
        documents=docs,
    )


@bp.route("/documents/<int:doc_id>/view", methods=["GET", "POST"])
@login_required(page_mode=True)
def document_viewer_page(doc_id: int):
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    db_session = g.db_session
    auth_context = g.auth_context
    display_name = _resolve_display_name(db_session, auth_context)

    doc = _get_document_with_access(db_session, auth_context, doc_id)
    if doc is None:
        if _document_exists(db_session, doc_id):
            return render_template(
                "document_viewer.html",
                username=auth_context.core_user.username,
                display_name=display_name,
                role=auth_context.core_user.role,
                document=None,
                error_message="You do not have access to this document.",
                status_code=403,
            ), 403

        return render_template(
            "document_viewer.html",
            username=auth_context.core_user.username,
            display_name=display_name,
            role=auth_context.core_user.role,
            document=None,
            error_message="Document not found.",
            status_code=404,
        ), 404

    requires_password = bool(doc["IsPasswordProtected"])
    password_error = None
    password_verified = not requires_password

    if requires_password:
        if request.method == "POST":
            candidate_password = str(request.form.get("document_password") or "")
            if not candidate_password:
                password_error = "Please provide the document password."
            elif _verify_document_password(db_session, doc_id, candidate_password):
                password_verified = True
            else:
                password_error = "Invalid document password."
        else:
            password_verified = False

    return render_template(
        "document_viewer.html",
        username=auth_context.core_user.username,
        display_name=display_name,
        role=auth_context.core_user.role,
        document=doc,
        requires_password=(requires_password and not password_verified),
        password_error=password_error,
        can_edit=bool(doc.get("CanEdit", False)),
        can_delete=bool(doc.get("CanDelete", False)),
        status_code=200,
    )


@bp.route("/api/members", methods=["POST"])
@login_required(admin_only=True)
def create_member():
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    control_session = _control_session()
    if control_session is None:
        return jsonify({"error": "Coordinator session unavailable"}), 500
    auth_context = g.auth_context
    data = _payload()

    username = str(data.get("user") or data.get("username") or "").strip()
    password = str(data.get("password") or "")
    role = str(data.get("role") or "Regular").strip().title()
    groups = data.get("groups") or ["default"]

    # User table attributes
    name = str(data.get("name") or "").strip()
    email = str(data.get("email") or "").strip()
    contact_number = str(data.get("contact_number") or "").strip()
    age = data.get("age")
    role_id = data.get("role_id")
    organization_id = data.get("organization_id")
    account_status = str(data.get("account_status") or "Active").strip()

    if isinstance(groups, str):
        groups = [groups]

    if role not in {"Admin", "Regular"}:
        return jsonify({"error": "role must be Admin or Regular"}), 400

    if not username or not password or not name or not email:
        return jsonify({"error": "username, password, name, and email are required"}), 400

    # Validate numeric fields
    try:
        if age is not None:
            age = int(age)
        if role_id is not None:
            role_id = int(role_id)
        if organization_id is not None:
            organization_id = int(organization_id)
    except (TypeError, ValueError):
        return jsonify({"error": "age, role_id, and organization_id must be integers"}), 400

    if organization_id is None:
        return jsonify({"error": "organization_id is required"}), 400

    target_shard_index = shard_index_for_org(organization_id)
    target_session = get_shard_session(target_shard_index)

    try:
        existing_core_user = (
            control_session.query(CoreUser)
            .filter(CoreUser.username == username)
            .one_or_none()
        )
        if existing_core_user is not None:
            if existing_core_user.is_active:
                return jsonify({"error": "username already exists"}), 409

            # Handle legacy rows from prior soft-deletes where username was not archived.
            existing_core_user.username = _archived_username(
                existing_core_user.username,
                existing_core_user.id,
            )
            control_session.flush()

        existing_user_password = target_session.execute(
            text(
                """
                SELECT `UserID`, `IsActive`
                FROM `UserPasswords`
                WHERE `LoginUsername` = :login_username
                """
            ),
            {"login_username": username},
        ).mappings().first()

        if existing_user_password is not None:
            if bool(existing_user_password["IsActive"]):
                return jsonify({"error": "username already exists"}), 409

            # Legacy cleanup for stale inactive credential rows.
            target_session.execute(
                text("DELETE FROM `UserPasswords` WHERE `LoginUsername` = :login_username"),
                {"login_username": username},
            )

        # 1. Create new project user (Users table)
        next_user_id = next_shard_scoped_id(target_session, "Users", "UserID", target_shard_index)
        
        target_session.execute(
            text("""
                INSERT INTO `Users` (
                    `UserID`, `Name`, `Email`, `ContactNumber`, `Age`,
                    `RoleID`, `OrganizationID`, `AccountStatus`
                )
                VALUES (
                    :user_id, :name, :email, :contact_number, :age,
                    :role_id, :org_id, :status
                )
            """)
            ,
            {
                "user_id": next_user_id,
                "name": name,
                "email": email,
                "contact_number": contact_number,
                "age": age,
                "role_id": role_id,
                "org_id": organization_id,
                "status": account_status,
            },
        )

        password_hash = generate_password_hash(password)

        # 2. Create CoreUser (authentication context)
        user = CoreUser(
            username=username,
            password_hash=password_hash,
            role=role,
            is_active=True,
        )
        control_session.add(user)
        control_session.flush()

        # 3. Link CoreUser to project user
        control_session.add(
            CoreMemberLink(
                core_user_id=user.id,
                project_user_id=next_user_id,
            )
        )

        upsert_user_shard_mapping(
            control_session,
            project_user_id=next_user_id,
            organization_id=organization_id,
            shard_index=target_shard_index,
        )

        # 4. Store login credentials for project user accounts.
        target_session.execute(
            text(
                """
                INSERT INTO `UserPasswords` (
                    `UserID`, `LoginUsername`, `PasswordHash`, `IsActive`, `CreatedAt`, `LastModifiedAt`
                )
                VALUES (
                    :user_id, :login_username, :password_hash, 1, :created_at, :last_modified_at
                )
                """
            ),
            {
                "user_id": next_user_id,
                "login_username": username,
                "password_hash": password_hash,
                "created_at": datetime.utcnow(),
                "last_modified_at": datetime.utcnow(),
            },
        )

        # 5. Add group memberships
        for group_name in groups:
            control_session.add(
                CoreGroupMembership(core_user_id=user.id, group_name=str(group_name).strip())
            )

        log_audit_event(
            db_session=control_session,
            action="create_member",
            entity="Users",
            entity_id=str(next_user_id),
            status="SUCCESS",
            actor_core_user_id=auth_context.core_user.id,
            session_token=g.session_token,
            details={
                "created_username": username,
                "core_user_id": user.id,
                "project_user_id": next_user_id,
                "name": name,
                "email": email,
            },
        )

        target_session.commit()
        control_session.commit()
        return jsonify({
            "message": "Member created",
            "core_user_id": user.id,
            "project_user_id": next_user_id,
        }), 201
    except IntegrityError:
        target_session.rollback()
        control_session.rollback()
        return _conflict_error()
    except Exception:
        target_session.rollback()
        control_session.rollback()
        return _server_error("Failed to create member")
    finally:
        target_session.close()


@bp.route("/api/members/<int:core_user_id>", methods=["DELETE"])
@login_required(admin_only=True)
def delete_member(core_user_id: int):
    control_session = _control_session()
    if control_session is None:
        return jsonify({"error": "Coordinator session unavailable"}), 500
    auth_context = g.auth_context

    target = (
        control_session.query(CoreUser)
        .filter(CoreUser.id == core_user_id, CoreUser.is_active.is_(True))
        .one_or_none()
    )
    if target is None:
        return jsonify({"error": "Member not found"}), 404

    if target.id == auth_context.core_user.id:
        return jsonify({"error": "Admin cannot delete currently logged-in account"}), 400

    # Get the project user ID from the link
    member_link = (
        control_session.query(CoreMemberLink)
        .filter(CoreMemberLink.core_user_id == target.id)
        .one_or_none()
    )
    project_user_id = member_link.project_user_id if member_link else None

    # 1. Deactivate all sessions
    control_session.query(CoreSession).filter(CoreSession.core_user_id == target.id).update(
        {CoreSession.is_active: False}
    )

    # 2. Delete group memberships
    control_session.query(CoreGroupMembership).filter(
        CoreGroupMembership.core_user_id == target.id
    ).delete()

    # 3. Delete member link
    control_session.query(CoreMemberLink).filter(CoreMemberLink.core_user_id == target.id).delete()

    # 4. Deactivate core user and archive username for future reuse.
    original_username = target.username
    target.username = _archived_username(original_username, target.id)
    target.is_active = False

    # 5. Delete project credentials and user row from project tables (if linked)
    shard_session = None
    if project_user_id is not None:
        resolved = resolve_user_shard(control_session, project_user_id)
        if resolved is not None:
            _, shard_index = resolved
            shard_session = get_shard_session(shard_index)
            shard_session.execute(
                text("DELETE FROM `UserPasswords` WHERE `UserID` = :user_id"),
                {"user_id": project_user_id},
            )
            shard_session.execute(
                text("DELETE FROM `Permissions` WHERE `UserID` = :user_id"),
                {"user_id": project_user_id},
            )
            shard_session.execute(
                text("DELETE FROM `Users` WHERE `UserID` = :user_id"),
                {"user_id": project_user_id},
            )
            shard_session.commit()
        delete_user_shard_mapping(control_session, project_user_id)

    log_audit_event(
        db_session=control_session,
        action="delete_member",
        entity="Users",
        entity_id=str(project_user_id) if project_user_id else str(target.id),
        status="SUCCESS",
        actor_core_user_id=auth_context.core_user.id,
        session_token=g.session_token,
        details={
            "deleted_username": original_username,
            "archived_username": target.username,
            "project_user_id": project_user_id,
        },
    )

    control_session.commit()
    if shard_session is not None:
        shard_session.close()
    return jsonify({"message": "Member deleted successfully"})


@bp.route("/api/documents", methods=["GET"])
@login_required()
def list_documents():
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        auth_context = g.auth_context
        limit = min(max(request.args.get("limit", 30, type=int), 1), 100)

        docs = _list_accessible_documents(db_session, auth_context, limit)
        return jsonify({"documents": docs})

    except Exception:
        return _server_error("Failed to retrieve documents")


@bp.route("/api/documents/<int:doc_id>", methods=["GET"])
@login_required()
def get_document(doc_id: int):
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        auth_context = g.auth_context

        doc = _get_document_with_access(db_session, auth_context, doc_id)
        if doc is None:
            if _document_exists(db_session, doc_id):
                return jsonify({"error": "Access denied for this document"}), 403
            return jsonify({"error": "Document not found"}), 404

        return jsonify({"document": doc})

    except Exception:
        return _server_error("Failed to retrieve document")


@bp.route("/api/documents", methods=["POST"])
@login_required()
def create_document():
    target_session = None
    temp_target_session = None
    control_session = None
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        control_session = _control_session()
        if control_session is None:
            return jsonify({"error": "Coordinator session unavailable"}), 500
        auth_context = g.auth_context
        data = _payload()

        # Regular users can only create in their own organization and as themselves as owner.
        # Admins can create for any organization/owner.
        if auth_context.core_user.role != "Admin":
            if auth_context.project_user_id is None or auth_context.project_organization_id is None:
                return jsonify({"error": "Current user is not mapped to project member data"}), 403

            provided_org_id = int(data.get("OrganizationID", auth_context.project_organization_id))
            provided_owner_id = int(data.get("OwnerUserID", auth_context.project_user_id))

            if provided_org_id != auth_context.project_organization_id:
                return jsonify({"error": "Regular users can only create documents in their own organization"}), 403

            if provided_owner_id != auth_context.project_user_id:
                return jsonify({"error": "Regular users can only create documents as themselves"}), 403

            data["OrganizationID"] = auth_context.project_organization_id
            data["OwnerUserID"] = auth_context.project_user_id

        required = ["DocName", "OwnerUserID", "OrganizationID"]
        missing = [name for name in required if name not in data]
        if missing:
            return jsonify({"error": "Missing required fields", "missing": missing}), 400

        fields = _validated_document_fields(data)
        org_id = int(data["OrganizationID"])
        owner_user_id = int(data["OwnerUserID"])

        is_password_protected = _as_bool(data.get("IsPasswordProtected", False), False)
        document_password = _extract_document_password(data)
        if is_password_protected and (document_password is None or not document_password.strip()):
            return jsonify({"error": "DocumentPassword is required when IsPasswordProtected is true"}), 400

        # Route the insert to the shard that owns the organization.
        target_shard_index = shard_index_for_org(org_id)
        target_session = db_session
        if auth_context.core_user.role == "Admin" and target_shard_index != Config.COORDINATOR_SHARD_INDEX:
            temp_target_session = get_shard_session(target_shard_index)
            target_session = temp_target_session

        # The owner must be a member of the document's organization (same shard by construction).
        owner_row = target_session.execute(
            text("SELECT `OrganizationID` FROM `Users` WHERE `UserID` = :user_id"),
            {"user_id": owner_user_id},
        ).mappings().first()
        if owner_row is None or int(owner_row["OrganizationID"]) != org_id:
            return jsonify({"error": "OwnerUserID must be a member of the document's organization"}), 400

        now = datetime.utcnow()
        new_doc_id = next_shard_scoped_id(target_session, "Documents", "DocID", target_shard_index)
        # Storage reference only: SafeDocs manages document records, not file contents.
        generated_file_path = f"/secure/storage/doc_{new_doc_id}.pdf"

        params = {
            "doc_id": new_doc_id,
            "doc_name": fields["DocName"],
            "doc_size": fields["DocSize"],
            "num_pages": fields["NumberOfPages"],
            "file_path": generated_file_path,
            "conf_level": fields["ConfidentialityLevel"],
            "protected": 1 if is_password_protected else 0,
            "owner_user_id": owner_user_id,
            "organization_id": org_id,
            "created_at": now,
            "last_modified_at": now,
        }

        target_session.execute(
            text(
                """
                INSERT INTO `Documents` (
                    `DocID`, `DocName`, `DocSize`, `NumberOfPages`, `FilePath`,
                    `ConfidentialityLevel`, `IsPasswordProtected`, `OwnerUserID`,
                    `OrganizationID`, `CreatedAt`, `LastModifiedAt`
                )
                VALUES (
                    :doc_id, :doc_name, :doc_size, :num_pages, :file_path,
                    :conf_level, :protected, :owner_user_id,
                    :organization_id, :created_at, :last_modified_at
                )
                """
            ),
            params,
        )

        if is_password_protected and document_password is not None:
            target_session.execute(
                text(
                    """
                    INSERT INTO `DocPasswords` (`DocID`, `PasswordHash`, `CreatedAt`, `LastModifiedAt`)
                    VALUES (:doc_id, :password_hash, :created_at, :last_modified_at)
                    """
                ),
                {
                    "doc_id": new_doc_id,
                    "password_hash": generate_password_hash(document_password),
                    "created_at": now,
                    "last_modified_at": now,
                },
            )

        upsert_doc_shard_mapping(
            control_session,
            doc_id=new_doc_id,
            organization_id=org_id,
            shard_index=target_shard_index,
        )

        log_audit_event(
            db_session=control_session,
            action="create_document",
            entity="Documents",
            entity_id=str(new_doc_id),
            status="SUCCESS",
            actor_core_user_id=auth_context.core_user.id,
            session_token=g.session_token,
            details={
                "doc_name": params["doc_name"],
                "organization_id": org_id,
                "owner_user_id": owner_user_id,
                "shard_index": target_shard_index,
                "password_protected": is_password_protected,
            },
        )

        target_session.commit()
        control_session.commit()
        return jsonify({"message": "Document created", "DocID": new_doc_id, "ShardIndex": target_shard_index}), 201

    except IntegrityError:
        _rollback(target_session, control_session)
        return _conflict_error()
    except (ValueError, TypeError) as exc:
        _rollback(target_session, control_session)
        return jsonify({"error": f"Invalid input: {exc}"}), 400
    except Exception:
        _rollback(target_session, control_session)
        return _server_error("Failed to create document")
    finally:
        if temp_target_session is not None:
            temp_target_session.close()


@bp.route("/api/documents/<int:doc_id>", methods=["PUT"])
@login_required()
def update_document(doc_id: int):
    work_session = None
    temp_work_session = None
    control_session = None
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        control_session = _control_session()
        if control_session is None:
            return jsonify({"error": "Coordinator session unavailable"}), 500
        auth_context = g.auth_context
        data = _payload()

        work_session = db_session
        if auth_context.core_user.role == "Admin":
            temp_work_session = _doc_session(doc_id)
            if temp_work_session is None:
                return jsonify({"error": "Document not found"}), 404
            work_session = temp_work_session

        current = _get_document_with_access(work_session, auth_context, doc_id)
        if current is None:
            if _document_exists(db_session, doc_id):
                return jsonify({"error": "Access denied for this document"}), 403
            return jsonify({"error": "Document not found"}), 404

        if not bool(current.get("CanEdit", False)):
            return jsonify({"error": "You do not have edit access to this document"}), 403

        # Clients may echo these fields back unchanged, but may not modify them.
        changed_immutable = [
            name for name in IMMUTABLE_DOCUMENT_FIELDS
            if name in data and str(data[name]) != str(current[name])
        ]
        if changed_immutable:
            return jsonify({"error": "These fields cannot be changed", "fields": changed_immutable}), 400

        fields = _validated_document_fields(data, current)

        is_password_protected = _as_bool(
            data.get("IsPasswordProtected", current["IsPasswordProtected"]),
            bool(current["IsPasswordProtected"]),
        )
        document_password = _extract_document_password(data)
        has_password_update = document_password is not None
        if has_password_update and not str(document_password).strip():
            return jsonify({"error": "DocumentPassword cannot be empty"}), 400

        if is_password_protected and not has_password_update:
            existing_password = work_session.execute(
                text("SELECT 1 FROM `DocPasswords` WHERE `DocID` = :doc_id"),
                {"doc_id": doc_id},
            ).first()
            if existing_password is None:
                return jsonify({"error": "DocumentPassword is required when password protection is enabled"}), 400

        work_session.execute(
            text(
                """
                UPDATE `Documents`
                SET `DocName` = :DocName,
                    `DocSize` = :DocSize,
                    `NumberOfPages` = :NumberOfPages,
                    `ConfidentialityLevel` = :ConfidentialityLevel,
                    `IsPasswordProtected` = :IsPasswordProtected,
                    `LastModifiedAt` = :LastModifiedAt
                WHERE `DocID` = :doc_id
                """
            ),
            {
                **fields,
                "IsPasswordProtected": 1 if is_password_protected else 0,
                "LastModifiedAt": datetime.utcnow(),
                "doc_id": doc_id,
            },
        )

        if is_password_protected:
            if has_password_update and document_password is not None:
                work_session.execute(
                    text(
                        """
                        INSERT INTO `DocPasswords` (`DocID`, `PasswordHash`, `CreatedAt`, `LastModifiedAt`)
                        VALUES (:doc_id, :password_hash, :created_at, :last_modified_at)
                        ON DUPLICATE KEY UPDATE
                            `PasswordHash` = VALUES(`PasswordHash`),
                            `LastModifiedAt` = VALUES(`LastModifiedAt`)
                        """
                    ),
                    {
                        "doc_id": doc_id,
                        "password_hash": generate_password_hash(document_password),
                        "created_at": datetime.utcnow(),
                        "last_modified_at": datetime.utcnow(),
                    },
                )
        else:
            work_session.execute(
                text("DELETE FROM `DocPasswords` WHERE `DocID` = :doc_id"),
                {"doc_id": doc_id},
            )

        log_audit_event(
            db_session=control_session,
            action="update_document",
            entity="Documents",
            entity_id=str(doc_id),
            status="SUCCESS",
            actor_core_user_id=auth_context.core_user.id,
            session_token=g.session_token,
            details={
                "updated_fields": sorted(k for k in data.keys() if k not in IMMUTABLE_DOCUMENT_FIELDS),
                "password_changed": has_password_update,
            },
        )

        work_session.commit()
        control_session.commit()
        return jsonify({"message": "Document updated", "DocID": doc_id})

    except IntegrityError:
        _rollback(work_session, control_session)
        return _conflict_error()
    except (ValueError, TypeError) as exc:
        _rollback(work_session, control_session)
        return jsonify({"error": f"Invalid input: {exc}"}), 400
    except Exception:
        _rollback(work_session, control_session)
        return _server_error("Failed to update document")
    finally:
        if temp_work_session is not None:
            temp_work_session.close()


@bp.route("/api/documents/<int:doc_id>", methods=["DELETE"])
@login_required()
def delete_document(doc_id: int):
    work_session = None
    temp_work_session = None
    control_session = None
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        control_session = _control_session()
        if control_session is None:
            return jsonify({"error": "Coordinator session unavailable"}), 500
        auth_context = g.auth_context
        work_session = db_session

        if auth_context.core_user.role == "Admin":
            temp_work_session = _doc_session(doc_id)
            if temp_work_session is None:
                return jsonify({"error": "Document not found"}), 404
            work_session = temp_work_session

        # Admin can delete any document; others need ownership or a Delete grant.
        if auth_context.core_user.role != "Admin":
            current = _get_document_with_access(work_session, auth_context, doc_id)
            if current is None:
                if _document_exists(db_session, doc_id):
                    return jsonify({"error": "Access denied for this document"}), 403
                return jsonify({"error": "Document not found"}), 404

            if not current.get("CanDelete", False) and not current.get("IsOwner", False):
                return jsonify({"error": "You do not have permission to delete this document"}), 403

        doc_row = work_session.execute(
            text("SELECT `DocName`, `OrganizationID` FROM `Documents` WHERE `DocID` = :doc_id"),
            {"doc_id": doc_id},
        ).mappings().first()
        if doc_row is None:
            return jsonify({"error": "Document not found"}), 404

        # Remove everything attached to the document on its shard. Grants must go
        # too: IDs are allocated as MAX+1, so a later document could otherwise
        # reuse this ID and silently inherit its permissions.
        for table in ("DocPasswords", "Permissions", "Versions", "Documents"):
            work_session.execute(
                text(f"DELETE FROM `{table}` WHERE `DocID` = :doc_id"),
                {"doc_id": doc_id},
            )

        delete_doc_shard_mapping(control_session, doc_id)

        log_audit_event(
            db_session=control_session,
            action="delete_document",
            entity="Documents",
            entity_id=str(doc_id),
            status="SUCCESS",
            actor_core_user_id=auth_context.core_user.id,
            session_token=g.session_token,
            details={
                "doc_name": doc_row["DocName"],
                "organization_id": doc_row["OrganizationID"],
            },
        )

        work_session.commit()
        control_session.commit()
        return jsonify({"message": "Document deleted", "DocID": doc_id})

    except IntegrityError:
        _rollback(work_session, control_session)
        return _conflict_error()
    except Exception:
        _rollback(work_session, control_session)
        return _server_error("Failed to delete document")
    finally:
        if temp_work_session is not None:
            temp_work_session.close()


@bp.route("/api/permissions/grant", methods=["POST"])
@login_required()
def grant_permission():
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        auth_context = g.auth_context
        data = _payload()

        doc_id = data.get("doc_id")
        user_id = data.get("user_id")
        access_type = str(data.get("access_type", "View")).title()

        if access_type not in {"View", "Edit", "Delete"}:
            return jsonify({"error": "access_type must be View, Edit, or Delete"}), 400

        if doc_id is None or user_id is None:
            return jsonify({"error": "doc_id and user_id are required"}), 400

        doc_id = int(doc_id)
        user_id = int(user_id)

        work_session = db_session
        temp_work_session = None
        if auth_context.core_user.role == "Admin":
            temp_work_session = _doc_session(doc_id)
            if temp_work_session is None:
                return jsonify({"error": "Document not found"}), 404
            work_session = temp_work_session

        document_row = work_session.execute(
            text(
                """
                SELECT `DocID`, `DocName`, `OwnerUserID`, `OrganizationID`
                FROM `Documents`
                WHERE `DocID` = :doc_id
                """
            ),
            {"doc_id": doc_id},
        ).mappings().first()

        if document_row is None:
            return jsonify({"error": "Document not found"}), 404

        is_admin = auth_context.core_user.role == "Admin"
        is_owner = (
            auth_context.project_user_id is not None
            and int(auth_context.project_user_id) == int(document_row["OwnerUserID"])
        )
        if not (is_admin or is_owner):
            return jsonify({"error": "Only the document owner or an admin can grant access"}), 403

        if int(document_row["OwnerUserID"]) == user_id:
            return jsonify({"error": "The owner already has full access"}), 400

        target_user = work_session.execute(
            text(
                """
                SELECT `UserID`, `OrganizationID`, `AccountStatus`
                FROM `Users`
                WHERE `UserID` = :user_id
                """
            ),
            {"user_id": user_id},
        ).mappings().first()
        if target_user is None:
            return jsonify({"error": "Target user not found"}), 404

        if int(target_user["OrganizationID"]) != int(document_row["OrganizationID"]):
            return jsonify({"error": "Access can only be granted to users in the same organization"}), 403

        if str(target_user["AccountStatus"]) != "Active":
            return jsonify({"error": "Access can only be granted to active users"}), 400

        existing = work_session.execute(
            text(
                """
                SELECT `PermissionID`
                FROM `Permissions`
                WHERE `DocID` = :doc_id AND `UserID` = :user_id AND `AccessType` = :access_type
                """
            ),
            {"doc_id": doc_id, "user_id": user_id, "access_type": access_type},
        ).first()

        if existing is not None:
            return jsonify({"message": "Permission already exists", "PermissionID": existing[0]}), 200

        permission_id = next_shard_scoped_id(
            work_session,
            "Permissions",
            "PermissionID",
            shard_index_for_org(int(document_row["OrganizationID"])),
        )
        work_session.execute(
            text(
                """
                INSERT INTO `Permissions` (`PermissionID`, `DocID`, `UserID`, `AccessType`, `GrantedAt`)
                VALUES (:permission_id, :doc_id, :user_id, :access_type, :granted_at)
                """
            ),
            {
                "permission_id": permission_id,
                "doc_id": doc_id,
                "user_id": user_id,
                "access_type": access_type,
                "granted_at": datetime.utcnow(),
            },
        )

        log_audit_event(
            db_session=_control_session() or db_session,
            action="grant_permission",
            entity="Permissions",
            entity_id=str(permission_id),
            status="SUCCESS",
            actor_core_user_id=auth_context.core_user.id,
            session_token=g.session_token,
            details={
                "doc_id": doc_id,
                "doc_owner_user_id": int(document_row["OwnerUserID"]),
                "user_id": user_id,
                "access_type": access_type,
            },
        )

        work_session.commit()
        # The audit row was written to the coordinator session; commit it too,
        # otherwise it is rolled back when the request ends.
        control_session = _control_session()
        if control_session is not None:
            control_session.commit()
        if temp_work_session is not None:
            temp_work_session.close()
        return jsonify({"message": "Permission granted", "PermissionID": permission_id}), 201

    except (TypeError, ValueError) as e:
        return jsonify({"error": f"Invalid input: {str(e)}"}), 400
    except IntegrityError:
        if "work_session" in locals() and work_session is not None:
            work_session.rollback()
        return _conflict_error()
    except Exception:
        if "work_session" in locals() and work_session is not None:
            work_session.rollback()
        return _server_error("Failed to grant permission")


@bp.route("/api/documents/<int:doc_id>/permissions", methods=["GET"])
@login_required()
def list_document_permissions(doc_id: int):
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        auth_context = g.auth_context

        work_session = db_session
        temp_work_session = None
        if auth_context.core_user.role == "Admin":
            temp_work_session = _doc_session(doc_id)
            if temp_work_session is None:
                return jsonify({"error": "Document not found"}), 404
            work_session = temp_work_session

        document_row = work_session.execute(
            text(
                """
                SELECT `DocID`, `DocName`, `OwnerUserID`, `OrganizationID`
                FROM `Documents`
                WHERE `DocID` = :doc_id
                """
            ),
            {"doc_id": doc_id},
        ).mappings().first()
        if document_row is None:
            return jsonify({"error": "Document not found"}), 404

        is_admin = auth_context.core_user.role == "Admin"
        is_owner = (
            auth_context.project_user_id is not None
            and int(auth_context.project_user_id) == int(document_row["OwnerUserID"])
        )
        if not (is_admin or is_owner):
            return jsonify({"error": "Only the document owner or an admin can view access settings"}), 403

        permission_rows = work_session.execute(
            text(
                """
                SELECT p.`PermissionID`, p.`DocID`, p.`UserID`, p.`AccessType`, p.`GrantedAt`,
                       u.`Name` AS `UserName`, u.`Email` AS `UserEmail`
                FROM `Permissions` p
                LEFT JOIN `Users` u ON u.`UserID` = p.`UserID`
                WHERE p.`DocID` = :doc_id
                ORDER BY p.`GrantedAt` DESC, p.`PermissionID` DESC
                """
            ),
            {"doc_id": doc_id},
        ).mappings().all()

        member_rows = work_session.execute(
            text(
                """
                SELECT `UserID`, `Name`, `Email`, `AccountStatus`
                FROM `Users`
                WHERE `OrganizationID` = :organization_id
                  AND `UserID` <> :owner_user_id
                  AND `AccountStatus` = 'Active'
                ORDER BY `UserID`
                LIMIT 500
                """
            ),
            {
                "organization_id": int(document_row["OrganizationID"]),
                "owner_user_id": int(document_row["OwnerUserID"]),
            },
        ).mappings().all()

        response_payload = jsonify(
            {
                "document": {
                    "DocID": int(document_row["DocID"]),
                    "DocName": str(document_row["DocName"]),
                    "OwnerUserID": int(document_row["OwnerUserID"]),
                    "OrganizationID": int(document_row["OrganizationID"]),
                },
                "permissions": [
                    {
                        "PermissionID": int(row["PermissionID"]),
                        "DocID": int(row["DocID"]),
                        "UserID": int(row["UserID"]),
                        "UserName": row["UserName"],
                        "UserEmail": row["UserEmail"],
                        "AccessType": row["AccessType"],
                        "GrantedAt": _to_iso(row["GrantedAt"]),
                    }
                    for row in permission_rows
                ],
                "manageable_users": [
                    {
                        "UserID": int(row["UserID"]),
                        "Name": row["Name"],
                        "Email": row["Email"],
                        "AccountStatus": row["AccountStatus"],
                    }
                    for row in member_rows
                ],
            }
        )
        if temp_work_session is not None:
            temp_work_session.close()
        return response_payload

    except Exception:
        return _server_error("Failed to load document permissions")


@bp.route("/api/permissions/revoke", methods=["POST"])
@login_required()
def revoke_permission():
    try:
        ready, response, status_code = _project_tables_ready()
        if not ready:
            return response, status_code

        db_session = g.db_session
        auth_context = g.auth_context
        data = _payload()

        permission_id = data.get("permission_id")
        if permission_id is None:
            return jsonify({"error": "permission_id is required"}), 400

        permission_id = int(permission_id)

        work_session = db_session
        temp_work_session = None
        if auth_context.core_user.role == "Admin":
            shard_index = find_permission_shard(permission_id)
            if shard_index is None:
                return jsonify({"error": "Permission not found"}), 404
            temp_work_session = get_shard_session(shard_index)
            work_session = temp_work_session

        permission_row = work_session.execute(
            text(
                """
                SELECT p.`PermissionID`, p.`DocID`, p.`UserID`, p.`AccessType`,
                       d.`OwnerUserID`, d.`OrganizationID`
                FROM `Permissions` p
                JOIN `Documents` d ON d.`DocID` = p.`DocID`
                WHERE p.`PermissionID` = :permission_id
                """
            ),
            {"permission_id": permission_id},
        ).mappings().first()

        if permission_row is None:
            return jsonify({"error": "Permission not found"}), 404

        is_admin = auth_context.core_user.role == "Admin"
        is_owner = (
            auth_context.project_user_id is not None
            and int(auth_context.project_user_id) == int(permission_row["OwnerUserID"])
        )
        if not (is_admin or is_owner):
            return jsonify({"error": "Only the document owner or an admin can revoke access"}), 403

        work_session.execute(
            text("DELETE FROM `Permissions` WHERE `PermissionID` = :permission_id"),
            {"permission_id": permission_id},
        )

        log_audit_event(
            db_session=_control_session() or db_session,
            action="revoke_permission",
            entity="Permissions",
            entity_id=str(permission_id),
            status="SUCCESS",
            actor_core_user_id=auth_context.core_user.id,
            session_token=g.session_token,
            details={
                "doc_id": int(permission_row["DocID"]),
                "user_id": int(permission_row["UserID"]),
                "access_type": permission_row["AccessType"],
            },
        )

        work_session.commit()
        control_session = _control_session()
        if control_session is not None:
            control_session.commit()
        if temp_work_session is not None:
            temp_work_session.close()
        return jsonify({"message": "Permission revoked", "PermissionID": permission_id})

    except (TypeError, ValueError) as e:
        return jsonify({"error": f"Invalid input: {str(e)}"}), 400
    except Exception:
        if "work_session" in locals() and work_session is not None:
            work_session.rollback()
        return _server_error("Failed to revoke permission")


@bp.route("/api/admin/shards", methods=["GET"])
@login_required(admin_only=True)
def shard_overview():
    if not current_app.config.get("DB_READY", True):
        return jsonify({"error": "Database is unavailable. Start MySQL and retry."}), 503
    return jsonify(
        {
            "shard_key": "OrganizationID",
            "routing_rule": f"shard_index = OrganizationID % {Config.SHARD_COUNT}",
            "coordinator_shard": Config.COORDINATOR_SHARD_INDEX,
            "shards": _shard_overview(),
        }
    )


@bp.route("/api/audit/logs", methods=["GET"])
@login_required(admin_only=True)
def list_audit_logs():
    db_session = _control_session()
    if db_session is None:
        return jsonify({"error": "Coordinator session unavailable"}), 500
    limit = min(max(request.args.get("limit", 50, type=int), 1), 500)

    rows = db_session.execute(
        text(
            """
            SELECT `id`, `actor_core_user_id`, `session_fingerprint`, `action`, `entity`,
                   `entity_id`, `status`, `details_json`, `created_at`
            FROM `CoreAuditLogs`
            ORDER BY `created_at` DESC
            LIMIT :limit
            """
        ),
        {"limit": limit},
    ).mappings().all()

    return jsonify(
        {
            "audit_logs": [
                {
                    "id": row["id"],
                    "actor_core_user_id": row["actor_core_user_id"],
                    "session_fingerprint": row["session_fingerprint"],
                    "action": row["action"],
                    "entity": row["entity"],
                    "entity_id": row["entity_id"],
                    "status": row["status"],
                    "details_json": row["details_json"],
                    "created_at": _to_iso(row["created_at"]),
                }
                for row in rows
            ]
        }
    )


@bp.route("/api/audit/unauthorized", methods=["GET"])
@login_required(admin_only=True)
def detect_unauthorized_changes():
    """Flag documents modified after their last audited change.

    Every legitimate write goes through the API and leaves an audit row on the
    coordinator. A document whose LastModifiedAt is newer than its latest
    audited create/update was changed some other way (e.g. directly in SQL).
    Documents live on the shards and audit rows on the coordinator, so this is
    a fan-out: read audit times once, scan each shard, compare in the app.
    Only changes that also bump LastModifiedAt can be detected.
    """
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    control = _control_session()
    if control is None:
        return jsonify({"error": "Coordinator session unavailable"}), 500

    state_row = control.get(CoreAuditState, "tracking_started_at")
    tracking_started_at = datetime.utcnow()
    if state_row is not None:
        try:
            tracking_started_at = datetime.fromisoformat(state_row.state_value.replace("Z", "+00:00"))
            if tracking_started_at.tzinfo is not None:
                tracking_started_at = tracking_started_at.astimezone(timezone.utc).replace(tzinfo=None)
        except ValueError:
            tracking_started_at = datetime.utcnow()

    audit_rows = control.execute(
        text(
            """
            SELECT `entity_id`, MAX(`created_at`) AS last_audit_at
            FROM `CoreAuditLogs`
            WHERE `entity` = 'Documents'
              AND `action` IN ('create_document', 'update_document')
              AND `status` = 'SUCCESS'
            GROUP BY `entity_id`
            """
        )
    ).mappings().all()
    last_audit: dict[int, datetime] = {}
    for row in audit_rows:
        try:
            last_audit[int(row["entity_id"])] = row["last_audit_at"]
        except (TypeError, ValueError):
            continue

    suspicious: list[dict[str, Any]] = []
    for shard_index, shard_session in iter_shard_sessions():
        try:
            rows = shard_session.execute(
                text(
                    """
                    SELECT `DocID`, `OrganizationID`, `LastModifiedAt`
                    FROM `Documents`
                    WHERE `LastModifiedAt` >= :tracking_started_at
                    """
                ),
                {"tracking_started_at": tracking_started_at},
            ).mappings().all()
        finally:
            shard_session.close()

        for row in rows:
            audited_at = last_audit.get(int(row["DocID"]))
            if audited_at is None or audited_at < row["LastModifiedAt"]:
                suspicious.append(
                    {
                        "DocID": row["DocID"],
                        "OrganizationID": row["OrganizationID"],
                        "ShardIndex": shard_index,
                        "LastModifiedAt": _to_iso(row["LastModifiedAt"]),
                        "LastAuthorizedAudit": _to_iso(audited_at),
                    }
                )

    suspicious.sort(key=lambda item: item["LastModifiedAt"] or "", reverse=True)
    return jsonify(
        {
            "tracking_started_at": tracking_started_at.isoformat(),
            "suspicious_documents": suspicious[:200],
        }
    )


@bp.route("/api/optimization/explain/documents", methods=["GET"])
@login_required(admin_only=True)
def explain_documents_query():
    ready, response, status_code = _project_tables_ready()
    if not ready:
        return response, status_code

    db_session = g.db_session
    org_id = request.args.get("org_id", type=int)
    if org_id is not None:
        # EXPLAIN the query on the shard that actually holds this organization.
        db_session = get_shard_session(shard_index_for_org(org_id))

    if org_id is None:
        explain_rows = db_session.execute(
            text(
                """
                EXPLAIN SELECT *
                FROM `Documents`
                ORDER BY `LastModifiedAt` DESC
                LIMIT 50
                """
            )
        ).mappings().all()
    else:
        explain_rows = db_session.execute(
            text(
                """
                EXPLAIN SELECT *
                FROM `Documents`
                WHERE `OrganizationID` = :org_id
                ORDER BY `LastModifiedAt` DESC
                LIMIT 50
                """
            ),
            {"org_id": org_id},
        ).mappings().all()
        db_session.close()

    return jsonify({"explain": [dict(row) for row in explain_rows]})
