"""
Transformation: isAlertingConfigured
Vendor: Sophos Central - MDR  |  Category: MDR

Not evaluated, by design. Alert configuration (escalation contacts, the MDR authorized
response mode, notification routing) is not exposed by the Sophos Central API, so there is
nothing to measure. This criterion used to repeat isAlertingEnabled (every active endpoint
under MDR with healthy services), which says nothing about how alerts are configured. It now
returns None with a data-collection reason; the configuration is proven by the MDR L2
attestations (escalation contact, authorized mode). isAlertingEnabled still reports whether
detections reach the MDR service.
"""
from datetime import datetime

REASON = ("Not evaluated: alert configuration (escalation contacts, authorized response mode) is not "
          "exposed by the Sophos Central API; it is proven by the MDR L2 attestations")


def create_response(result, reason):
    return {
        "transformedResponse": result,
        "additionalInfo": {
            "dataCollection": {"status": "error", "errors": [reason]},
            "validation": {"status": "unknown", "errors": [], "warnings": []},
            "transformation": {"status": "success", "errors": [], "inputSummary": {}},
            "evaluation": {"passReasons": [], "failReasons": [reason], "recommendations": [
                "Attest the escalation contacts and authorized response mode through the MDR L2 requirements"],
                "additionalFindings": []},
            "metadata": {"evaluatedAt": datetime.utcnow().isoformat() + "Z", "schemaVersion": "1.0", "transformationId": "isAlertingConfigured", "vendor": "Sophos Central - MDR", "category": "MDR"}
        }
    }


def transform(input):
    return create_response({"isAlertingConfigured": None}, REASON)
