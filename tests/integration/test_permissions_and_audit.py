"""Granting/revoking access and the audit trail."""

import json

import pytest

from tests.integration.dataset import BEN_ID, CHLOE_ID, DOC_PRIVATE, DOC_SHARED, OMAR_ID

pytestmark = pytest.mark.integration


def _audit_count(shard_sql, action, doc_id, user_id):
    rows = shard_sql(
        0,
        "SELECT COUNT(*) AS n FROM CoreAuditLogs WHERE action = :a "
        "AND JSON_EXTRACT(details_json, '$.doc_id') = :d AND JSON_EXTRACT(details_json, '$.user_id') = :u",
        a=action,
        d=doc_id,
        u=user_id,
    )
    return rows[0]["n"]


def test_owner_grants_and_revokes_access_with_audit_trail(login, shard_sql):
    alice, chloe = login("alice_morgan"), login("chloe_nash")
    assert chloe.get(f"/api/documents/{DOC_PRIVATE}").status_code == 403
    grants_before = _audit_count(shard_sql, "grant_permission", DOC_PRIVATE, CHLOE_ID)
    revokes_before = _audit_count(shard_sql, "revoke_permission", DOC_PRIVATE, CHLOE_ID)

    grant = alice.post("/api/permissions/grant", json={"doc_id": DOC_PRIVATE, "user_id": CHLOE_ID, "access_type": "View"})
    assert grant.status_code == 201
    permission_id = grant.get_json()["PermissionID"]
    assert chloe.get(f"/api/documents/{DOC_PRIVATE}").status_code == 200

    revoke = alice.post("/api/permissions/revoke", json={"permission_id": permission_id})
    assert revoke.status_code == 200
    assert chloe.get(f"/api/documents/{DOC_PRIVATE}").status_code == 403

    # Both events are durable on the coordinator.
    assert _audit_count(shard_sql, "grant_permission", DOC_PRIVATE, CHLOE_ID) == grants_before + 1
    assert _audit_count(shard_sql, "revoke_permission", DOC_PRIVATE, CHLOE_ID) == revokes_before + 1


def test_permission_ids_are_scoped_to_the_documents_shard(login):
    grant = login("alice_morgan").post(
        "/api/permissions/grant", json={"doc_id": DOC_PRIVATE, "user_id": BEN_ID, "access_type": "Edit"}
    )
    assert 1_000_000_000 < grant.get_json()["PermissionID"] < 2_000_000_000


def test_access_cannot_be_granted_across_organizations(login):
    response = login("alice_morgan").post(
        "/api/permissions/grant", json={"doc_id": DOC_SHARED, "user_id": OMAR_ID, "access_type": "View"}
    )
    assert response.status_code == 403


def test_only_owner_or_admin_can_grant(login):
    response = login("ben_carter").post(  # ben can edit DOC_SHARED but does not own it
        "/api/permissions/grant", json={"doc_id": DOC_SHARED, "user_id": CHLOE_ID, "access_type": "Edit"}
    )
    assert response.status_code == 403


def test_invalid_access_type_is_rejected(login):
    response = login("alice_morgan").post(
        "/api/permissions/grant", json={"doc_id": DOC_SHARED, "user_id": CHLOE_ID, "access_type": "Owner"}
    )
    assert response.status_code == 400


def test_audit_log_never_exposes_session_tokens(admin, login, app):
    token = login("alice_morgan").token
    logs = admin.get("/api/audit/logs?limit=200").get_json()["audit_logs"]
    assert logs and all("session_token" not in row for row in logs)
    assert all(token not in json.dumps(row) for row in logs)
    with open(app.config["AUDIT_LOG_PATH"], encoding="utf-8") as handle:
        assert token not in handle.read()


def test_out_of_band_changes_are_flagged_until_audited(admin, login, shard_sql):
    target = 1000000002  # an org 1 document on shard 1
    flagged = lambda: {d["DocID"] for d in admin.get("/api/audit/unauthorized").get_json()["suspicious_documents"]}
    assert target not in flagged()

    # Simulate someone editing the shard directly, bypassing the API.
    shard_sql(1, "UPDATE Documents SET DocName = 'tampered.pdf', LastModifiedAt = UTC_TIMESTAMP() WHERE DocID = :d", d=target)
    assert target in flagged()

    # A legitimate, audited update through the API clears the flag.
    assert admin.put(f"/api/documents/{target}", json={"DocName": "Vendor Master Agreement.pdf"}).status_code == 200
    assert target not in flagged()


def test_shard_overview_reports_all_shards(admin):
    body = admin.get("/api/admin/shards").get_json()
    assert body["routing_rule"] == "shard_index = OrganizationID % 3"
    assert [s["ShardIndex"] for s in body["shards"]] == [0, 1, 2]
    assert all(s["Available"] and s["UsersCount"] == 10 for s in body["shards"])
    org_names = {o["OrgName"] for s in body["shards"] for o in s["Organizations"]}
    assert "Aster & Vale Legal" in org_names
