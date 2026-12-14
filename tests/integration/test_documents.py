"""Document lifecycle: routed inserts, validation, immutable fields, password gate, cleanup."""

import pytest

from safedocs.database import SHARD_ID_STRIDE
from tests.integration.dataset import BEN_ID, DOC_PASSWORD, DOC_PROTECTED, DOC_SHARED

pytestmark = pytest.mark.integration


def _create(client, **fields):
    response = client.post("/api/documents", json={"DocName": "Test Memo.pdf", **fields})
    assert response.status_code == 201, response.get_json()
    return response.get_json()


def test_insert_is_routed_to_the_organizations_shard(login, shard_sql):
    created = _create(login("alice_morgan"))  # org 1 -> shard 1
    doc_id = created["DocID"]
    assert created["ShardIndex"] == 1
    assert SHARD_ID_STRIDE < doc_id < 2 * SHARD_ID_STRIDE
    assert len(shard_sql(1, "SELECT DocID FROM Documents WHERE DocID = :d", d=doc_id)) == 1
    for other in (0, 2):
        assert shard_sql(other, "SELECT DocID FROM Documents WHERE DocID = :d", d=doc_id) == []
    mapping = shard_sql(0, "SELECT shard_index FROM CoreDocumentShardMap WHERE doc_id = :d", d=doc_id)
    assert mapping[0]["shard_index"] == 1


def test_consecutive_inserts_keep_ids_inside_the_shard_range(login):
    client = login("alice_morgan")
    first, second = _create(client)["DocID"], _create(client)["DocID"]
    assert second == first + 1
    assert second < 2 * SHARD_ID_STRIDE


def test_admin_can_create_for_any_org_and_it_lands_on_that_shard(admin):
    created = _create(admin, OrganizationID=2, OwnerUserID=2 * SHARD_ID_STRIDE + 1)
    assert created["ShardIndex"] == 2
    assert 2 * SHARD_ID_STRIDE < created["DocID"] < 3 * SHARD_ID_STRIDE


def test_admin_cannot_assign_an_owner_from_another_org(admin):
    response = admin.post(
        "/api/documents", json={"DocName": "x.pdf", "OrganizationID": 2, "OwnerUserID": BEN_ID}
    )
    assert response.status_code == 400


def test_regular_user_cannot_create_in_another_organization(login):
    response = login("alice_morgan").post("/api/documents", json={"DocName": "x.pdf", "OrganizationID": 3})
    assert response.status_code == 403


@pytest.mark.parametrize(
    "payload",
    [
        {"DocName": ""},
        {"DocName": "ok.pdf", "DocSize": 0},
        {"DocName": "ok.pdf", "NumberOfPages": "many"},
        {"DocName": "ok.pdf", "ConfidentialityLevel": "Top Secret"},
        {"DocName": "ok.pdf", "IsPasswordProtected": True},
    ],
)
def test_invalid_documents_are_rejected(login, payload):
    assert login("alice_morgan").post("/api/documents", json=payload).status_code == 400


@pytest.mark.parametrize(
    "field_change",
    [{"OwnerUserID": BEN_ID}, {"OrganizationID": 3}, {"FilePath": "javascript:alert(1)"}],
)
def test_editor_cannot_change_owner_org_or_storage_reference(login, field_change):
    response = login("ben_carter").put(f"/api/documents/{DOC_SHARED}", json=field_change)
    assert response.status_code == 400
    assert response.get_json()["fields"] == list(field_change)


def test_editor_can_update_metadata_and_viewer_cannot(login):
    ben = login("ben_carter")
    response = ben.put(
        f"/api/documents/{DOC_SHARED}",
        json={"DocName": "Quarterly Board Minutes (rev).pdf", "ConfidentialityLevel": "Level II"},
    )
    assert response.status_code == 200
    doc = ben.get(f"/api/documents/{DOC_SHARED}").get_json()["document"]
    assert doc["DocName"] == "Quarterly Board Minutes (rev).pdf"
    assert doc["ConfidentialityLevel"] == "Confidentiality Level II"
    assert login("chloe_nash").put(f"/api/documents/{DOC_SHARED}", json={"DocName": "x.pdf"}).status_code == 403


def test_password_protected_document_requires_the_password(login):
    alice = login("alice_morgan")
    gate = alice.get(f"/documents/{DOC_PROTECTED}/view").get_data(as_text=True)
    assert "Protected Document" in gate and "Storage Reference" not in gate

    wrong = alice.post(f"/documents/{DOC_PROTECTED}/view", data={"document_password": "guess"})
    assert "Invalid document password" in wrong.get_data(as_text=True)

    right = alice.post(f"/documents/{DOC_PROTECTED}/view", data={"document_password": DOC_PASSWORD})
    body = right.get_data(as_text=True)
    assert "Storage Reference" in body and "Shard 1" in body


def test_deleting_a_document_removes_its_grants_so_reused_ids_start_clean(login, shard_sql):
    alice = login("alice_morgan")
    doc_id = _create(alice)["DocID"]
    grant = alice.post("/api/permissions/grant", json={"doc_id": doc_id, "user_id": BEN_ID, "access_type": "View"})
    assert grant.status_code == 201
    assert alice.delete(f"/api/documents/{doc_id}").status_code == 200
    assert shard_sql(1, "SELECT COUNT(*) AS n FROM Permissions WHERE DocID = :d", d=doc_id)[0]["n"] == 0

    # MAX + 1 allocation hands out the same ID again; Ben must not inherit access to it.
    reused = _create(alice)["DocID"]
    assert reused == doc_id
    assert login("ben_carter").get(f"/api/documents/{reused}").status_code == 403


def test_viewer_without_delete_right_cannot_delete(login):
    assert login("chloe_nash").delete(f"/api/documents/{DOC_SHARED}").status_code == 403
