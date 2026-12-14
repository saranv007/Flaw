from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from flaw.config import get_settings
from flaw.core.rbac import ensure_default_rbac
from flaw.database import Base, configure_database, get_sessionmaker
from flaw.main import create_app


@pytest.fixture()
def client(tmp_path: Path):
    db_path = tmp_path / "test_flaw.db"
    evidence_dir = tmp_path / "evidence"
    state_dir = tmp_path / "state"
    os.environ["FLAW_ENV"] = "test"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"
    os.environ["FLAW_EVIDENCE_DIR"] = str(evidence_dir)
    os.environ["FLAW_STATE_DIR"] = str(state_dir)
    os.environ["FLAW_SECRET_KEY"] = "test-secret-key-for-flaw-unit-tests-only-32bytes"
    os.environ["FLAW_MASTER_KEY"] = "test-master-key-for-flaw-unit-tests-only-32bytes"
    os.environ["FLAW_DEFAULT_RATE_LIMIT_RPM"] = "1000"

    get_settings.cache_clear()
    engine = configure_database(os.environ["DATABASE_URL"])
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    SessionLocal = get_sessionmaker()
    with SessionLocal() as db:
        ensure_default_rbac(db)
        db.commit()

    app = create_app()
    with TestClient(app) as c:
        yield c
    engine.dispose()
