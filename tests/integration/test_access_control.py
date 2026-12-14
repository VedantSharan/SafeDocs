"""Role-based and document-level access control across organizations and shards."""

import pytest

from tests.integration.dataset import ALICE_ID, DOC_PRIVATE, DOC_SHARED, YUSUF_ID

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("path", ["/api/admin/shards", "/api/audit/logs", "/api/audit/unauthorized"])
def test_admin_endpoints_reject_regular_users(login, path):
    assert login("alice_morgan").get(path).status_code == 403


def test_unauthenticated_api_calls_get_401_and_pages_redirect(app):
    client = app.test_client()
    assert client.get("/api/documents").status_code == 401
    page = client.get("/documents")
    assert page.status_code == 302 and page.headers["Location"].endswith("/login")


def test_owner_and_grantees_see_only_their_documents(login):
    alice_docs = {d["DocID"] for d in login("alice_morgan").get("/api/documents").get_json()["documents"]}
    ben_docs = {d["DocID"] for d in login("ben_carter").get("/api/documents").get_json()["documents"]}
    assert {DOC_SHARED, DOC_PRIVATE} <= alice_docs
    assert DOC_SHARED in ben_docs
    assert DOC_PRIVATE not in ben_docs


def test_document_without_access_is_403_and_missing_document_is_404(login):
    ben = login("ben_carter")
    assert ben.get(f"/api/documents/{DOC_PRIVATE}").status_code == 403
    assert ben.get("/api/documents/1000999999").status_code == 404


def test_user_in_another_org_on_another_shard_is_denied(login):
    carla = login("carla_diaz")  # org 3, shard 0
    assert carla.get(f"/api/documents/{DOC_SHARED}").status_code == 403


def test_access_flags_reflect_grant_level(login):
    ben_view = login("ben_carter").get(f"/api/documents/{DOC_SHARED}").get_json()["document"]
    chloe_view = login("chloe_nash").get(f"/api/documents/{DOC_SHARED}").get_json()["document"]
    assert (ben_view["CanView"], ben_view["CanEdit"], ben_view["CanDelete"]) == (True, True, False)
    assert (chloe_view["CanView"], chloe_view["CanEdit"], chloe_view["CanDelete"]) == (True, False, False)


def test_member_portfolios_are_limited_to_the_users_organization(login):
    carla = login("carla_diaz")  # org 3 shares shard 0 with org 6
    assert carla.get(f"/portfolio/{YUSUF_ID}").status_code == 403
    assert carla.get("/portfolio/2").status_code == 200  # a colleague in org 3


def test_members_page_lists_only_own_organization(login):
    page = login("alice_morgan").get("/members").get_data(as_text=True)
    assert "Ben Carter" in page
    assert "Omar Haddad" not in page  # org 4, same shard, different organization


def test_admin_sees_documents_from_every_shard(admin):
    docs = admin.get("/api/documents?limit=100").get_json()["documents"]
    assert {d["ShardIndex"] for d in docs} == {0, 1, 2}
    assert any(d["OwnerUserID"] == ALICE_ID for d in docs)
