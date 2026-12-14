"""Shared test configuration.

The environment is prepared *before* the application package is imported,
because safedocs.config reads it at import time. Integration tests always run
against dedicated ``safedocs_test_shard{0,1,2}`` databases, never the demo ones.
"""

import os
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

TEST_PREFIX = "safedocs_test"
os.environ["SHARD_DB_PREFIX"] = TEST_PREFIX
for _index in range(3):
    os.environ[f"SHARD_{_index}_DB_NAME"] = f"{TEST_PREFIX}_shard{_index}"
os.environ["FLASK_SECRET_KEY"] = "test-flask-secret"
os.environ["JWT_SECRET"] = "test-jwt-secret"
os.environ["DEFAULT_ADMIN_PASSWORD"] = ""
os.environ["AUDIT_LOG_PATH"] = str(Path(tempfile.mkdtemp(prefix="safedocs-audit-")) / "audit.log")
