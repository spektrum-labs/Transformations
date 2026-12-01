"""MDR isAlertingConfigured measures nothing the API exposes, so it is never evaluated."""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("m_alertcfg", Path(__file__).parent / "isalertingconfigured.py")
MOD = importlib.util.module_from_spec(spec)
spec.loader.exec_module(MOD)


def test_always_none_with_data_collection_error():
    healthy = {"items": [{"hostname": "h", "type": "computer", "lastSeenAt": "2026-01-01T00:00:00Z",
                          "health": {"services": {"status": "good"}},
                          "assignedProducts": [{"code": "mtr", "status": "installed"}]}]}
    for payload in (healthy, {"items": []}, "not json", None):
        out = MOD.transform(payload)
        assert out["transformedResponse"] == {"isAlertingConfigured": None}
        assert out["additionalInfo"]["dataCollection"]["status"] == "error"
        assert "L2 attestations" in out["additionalInfo"]["dataCollection"]["errors"][0]
