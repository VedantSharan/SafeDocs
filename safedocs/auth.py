import hashlib
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import current_app, g, jsonify, redirect, request, url_for
from sqlalchemy.orm import Session

from safedocs.config import Config
from safedocs.database import get_coordinator_session, get_shard_session, resolve_user_shard
from safedocs.models import CoreMemberLink, CoreSession, CoreUser


@dataclass
class AuthContext:
    core_user: CoreUser
    core_session: CoreSession
    project_user_id: int | None
    project_organization_id: int | None
    project_shard_index: int | None


@dataclass
class AuthError:
    message: str
    status_code: int


def hash_session_token(token: str) -> str:
    """SHA-256 of a session token. Only this digest is stored server-side."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_fingerprint(token: str | None) -> str | None:
    """Short, non-reversible identifier used to correlate audit entries with a session."""
    if not token:
        return None
    return hash_session_token(token)[:16]


def extract_session_token() -> str | None:
    """Read the session token from the Authorization header or the session cookie.

    Tokens are deliberately NOT accepted from the query string or request body:
    URLs end up in server logs, browser history and Referer headers.
    """
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header.split(" ", 1)[1].strip()
        return token or None

    cookie_token = request.cookies.get("session_token")
    if cookie_token:
        return cookie_token

    return None


def issue_session(db_session: Session, user: CoreUser) -> tuple[str, datetime]:
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=Config.SESSION_TTL_MINUTES)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "nonce": secrets.token_urlsafe(16),
        "exp": expires_at,
    }
    token = jwt.encode(payload, Config.JWT_SECRET, algorithm=Config.JWT_ALGORITHM)

    db_session.add(
        CoreSession(
            core_user_id=user.id,
            token_hash=hash_session_token(token),
            expires_at=expires_at.replace(tzinfo=None),
            is_active=True,
        )
    )

    return token, expires_at


def _invalid_token_error() -> AuthError:
    return AuthError("Invalid session token", 401)


def validate_session(db_session: Session, token: str | None) -> tuple[AuthContext | None, AuthError | None]:
    if not token:
        return None, AuthError("No session found", 401)

    token_hash = hash_session_token(token)

    try:
        jwt.decode(token, Config.JWT_SECRET, algorithms=[Config.JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        session_row = (
            db_session.query(CoreSession)
            .filter(CoreSession.token_hash == token_hash)
            .one_or_none()
        )
        if session_row is not None:
            session_row.is_active = False
            db_session.commit()
        return None, AuthError("Session expired", 401)
    except jwt.InvalidTokenError:
        return None, _invalid_token_error()

    session_row = (
        db_session.query(CoreSession)
        .filter(CoreSession.token_hash == token_hash, CoreSession.is_active.is_(True))
        .one_or_none()
    )
    if session_row is None:
        return None, _invalid_token_error()

    if session_row.expires_at < datetime.utcnow():
        session_row.is_active = False
        db_session.commit()
        return None, AuthError("Session expired", 401)

    user = (
        db_session.query(CoreUser)
        .filter(CoreUser.id == session_row.core_user_id, CoreUser.is_active.is_(True))
        .one_or_none()
    )
    if user is None:
        return None, _invalid_token_error()

    member_link = (
        db_session.query(CoreMemberLink)
        .filter(CoreMemberLink.core_user_id == user.id)
        .one_or_none()
    )

    project_user_id = member_link.project_user_id if member_link is not None else None
    project_organization_id = None
    project_shard_index = None

    if project_user_id is not None:
        resolved = resolve_user_shard(db_session, project_user_id)
        if resolved is not None:
            project_organization_id, project_shard_index = resolved

    return (
        AuthContext(
            core_user=user,
            core_session=session_row,
            project_user_id=project_user_id,
            project_organization_id=project_organization_id,
            project_shard_index=project_shard_index,
        ),
        None,
    )


def _auth_error_response(error: AuthError, page_mode: bool):
    if page_mode:
        return redirect(url_for("safedocs.login_page"))
    return jsonify({"error": error.message}), error.status_code


def login_required(admin_only: bool = False, page_mode: bool = False):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if not current_app.config.get("DB_READY", True):
                if page_mode:
                    return redirect(url_for("safedocs.login_page"))
                return jsonify({"error": "Database is unavailable. Start MySQL and retry."}), 503

            control_session = get_coordinator_session()
            token = extract_session_token()
            context, error = validate_session(control_session, token)
            if error is not None:
                control_session.close()
                return _auth_error_response(error, page_mode)

            if admin_only and context is not None and context.core_user.role != "Admin":
                control_session.close()
                if page_mode:
                    return redirect(url_for("safedocs.dashboard"))
                return jsonify({"error": "Admin role required"}), 403

            data_shard_index = context.project_shard_index if context is not None else None
            if data_shard_index is None:
                data_shard_index = Config.COORDINATOR_SHARD_INDEX

            g.db_session = get_shard_session(data_shard_index)
            g.control_session = control_session
            g.auth_context = context
            g.session_token = token
            return func(*args, **kwargs)

        return wrapper

    return decorator
