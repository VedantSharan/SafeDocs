"""Session-token handling (no database needed)."""

import hashlib

from flask import Flask

from safedocs.auth import extract_session_token, hash_session_token, session_fingerprint

_app = Flask(__name__)


def test_tokens_are_stored_as_sha256_digests():
    assert hash_session_token("abc") == hashlib.sha256(b"abc").hexdigest()
    assert len(hash_session_token("abc")) == 64


def test_fingerprint_is_a_short_prefix_and_handles_missing_tokens():
    assert session_fingerprint("abc") == hash_session_token("abc")[:16]
    assert session_fingerprint(None) is None
    assert session_fingerprint("") is None


def test_token_read_from_bearer_header():
    with _app.test_request_context(headers={"Authorization": "Bearer tok-123"}):
        assert extract_session_token() == "tok-123"


def test_token_read_from_cookie():
    with _app.test_request_context(headers={"Cookie": "session_token=tok-456"}):
        assert extract_session_token() == "tok-456"


def test_token_in_query_string_or_body_is_ignored():
    with _app.test_request_context("/?session_token=leaky", json={"session_token": "leaky"}):
        assert extract_session_token() is None


def test_empty_bearer_header_is_treated_as_missing():
    with _app.test_request_context(headers={"Authorization": "Bearer   "}):
        assert extract_session_token() is None
