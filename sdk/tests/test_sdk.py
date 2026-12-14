from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.custom_header_audit_adapter import SecurityTxtAuditAdapter


def test_community_sdk_adapter():
    adapter = SecurityTxtAuditAdapter()
    health = adapter.check_health()
    assert health.status == "available"

    res = adapter.execute(
        "parse_security_txt",
        {"content": "Contact: mailto:security@example.org\nExpires: 2027-01-01T00:00:00Z\n"},
    )
    assert res.success is True
    assert res.normalized_observations[0]["missing_required"] == []
