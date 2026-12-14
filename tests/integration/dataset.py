"""Known facts about the deterministic dataset created by scripts/seed_demo.py:

  Shard 1: org 1 "Aster & Vale Legal"  -> alice_morgan (1000000001, owns docs),
                                          ben_carter (1000000002), chloe_nash (1000000003)
           org 4 "Dunmore Analytics"   -> omar_haddad (1000000006)
  Shard 0: org 3 "Cobalt Freight"      -> carla_diaz (1)
           org 6 "Fenwick Energy"      -> yusuf_demir (6)
  Shard 2: orgs 2 and 5

  Org 1 documents are 1000000001..1000000010:
    1000000001  owner alice; ben has Edit, chloe has View
    1000000003  owner alice; password protected ("open-sesame")
    1000000004  owner alice; no grants at all
"""

ADMIN = ("admin", "safedocs-admin")
USER_PASSWORD = "safedocs-demo"
DOC_PASSWORD = "open-sesame"

ALICE_ID, BEN_ID, CHLOE_ID, OMAR_ID = 1000000001, 1000000002, 1000000003, 1000000006
CARLA_ID, YUSUF_ID = 1, 6
DOC_SHARED, DOC_PROTECTED, DOC_PRIVATE = 1000000001, 1000000003, 1000000004

