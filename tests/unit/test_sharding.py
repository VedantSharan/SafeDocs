"""Shard routing and shard-scoped ID allocation (no database needed)."""

import pytest

from safedocs.config import Config
from safedocs.database import SHARD_ID_STRIDE, next_shard_scoped_id


@pytest.mark.parametrize(
    ("organization_id", "expected_shard"),
    [(1, 1), (2, 2), (3, 0), (4, 1), (5, 2), (6, 0), (300, 0)],
)
def test_org_routes_to_org_modulo_shard_count(organization_id, expected_shard):
    assert Config.SHARD_COUNT == 3
    assert Config.shard_index_for_org(organization_id) == expected_shard


def test_each_shard_has_its_own_database():
    names = [Config.shard_config(index)[2] for index in range(Config.SHARD_COUNT)]
    assert names == ["safedocs_test_shard0", "safedocs_test_shard1", "safedocs_test_shard2"]


def test_unknown_shard_index_is_rejected():
    with pytest.raises(ValueError):
        Config.shard_config(3)


def test_database_url_escapes_credentials(monkeypatch):
    monkeypatch.setattr(Config, "DB_PASSWORD", "p@ss/word:1")
    url = Config.shard_database_url(0)
    assert "p%40ss%2Fword%3A1@" in url


class _FakeSession:
    """Answers the MAX() query from a fixed list of existing IDs."""

    def __init__(self, existing_ids):
        self.existing_ids = existing_ids

    def execute(self, _query, params):
        in_range = [i for i in self.existing_ids if params["lower"] < i < params["upper"]]
        value = (max(in_range) if in_range else params["lower"]) + 1

        class _Result:
            def scalar_one(self_inner):
                return value

        return _Result()


@pytest.mark.parametrize(
    ("shard_index", "existing", "expected"),
    [
        (0, [], 1),
        (1, [], SHARD_ID_STRIDE + 1),
        (1, [SHARD_ID_STRIDE + 20], SHARD_ID_STRIDE + 21),
        # IDs belonging to other shards (or legacy unscoped IDs) are ignored.
        (1, [5, SHARD_ID_STRIDE + 3, 2 * SHARD_ID_STRIDE + 99], SHARD_ID_STRIDE + 4),
        (2, [SHARD_ID_STRIDE + 7], 2 * SHARD_ID_STRIDE + 1),
    ],
)
def test_shard_scoped_ids_stay_inside_the_shard_range(shard_index, existing, expected):
    assert next_shard_scoped_id(_FakeSession(existing), "Documents", "DocID", shard_index) == expected


def test_repeated_allocation_never_leaves_the_shard_range():
    existing = []
    for _ in range(5):
        new_id = next_shard_scoped_id(_FakeSession(existing), "Documents", "DocID", 1)
        assert SHARD_ID_STRIDE < new_id < 2 * SHARD_ID_STRIDE
        existing.append(new_id)
    assert existing == [SHARD_ID_STRIDE + n for n in range(1, 6)]


def test_exhausted_shard_range_raises():
    full = [2 * SHARD_ID_STRIDE - 1]
    with pytest.raises(RuntimeError):
        next_shard_scoped_id(_FakeSession(full), "Documents", "DocID", 1)
