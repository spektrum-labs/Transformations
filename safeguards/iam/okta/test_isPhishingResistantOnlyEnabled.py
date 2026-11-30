"""isPhishingResistantOnlyEnabled reads GET /api/v1/org/factors (listOrgFactors), or the Identity Engine
authenticators (getAuthenticatorPosture) when the input carries them.

REAL mirrors a customer tenant read of 2026-09-30 12:53 ET (factorType/provider/status only, nothing else
kept): a YubiKey OTP token, Okta Verify push, a security question, TOTP and SMS are ACTIVE; every
phishing-resistant type is INACTIVE. It must read False.
"""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

PATH = Path(__file__).with_name("isPhishingResistantOnlyEnabled.py")
KEY = "isPhishingResistantOnlyEnabled"


ROOT = PATH.resolve().parents[3]


def load():
    spec = importlib.util.spec_from_file_location("isPhishingResistantOnlyEnabled", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SandboxModule:
    """The same file compiled as Token-Service runs it (RestrictedPython replica in tools/)."""

    def __init__(self):
        spec = importlib.util.spec_from_file_location("restricted_sandbox_okta_pro", ROOT / "tools" / "restricted_sandbox.py")
        sandbox = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sandbox)
        self.transform = sandbox.load(PATH.read_text(), "<transformation>")["transform"]


def f(kind, provider, status):
    return {"factorType": kind, "provider": provider, "status": status}


REAL = [
    f("token", "RSA", "NOT_SETUP"), f("token:hardware", "YUBICO", "ACTIVE"), f("token", "SYMANTEC", "NOT_SETUP"),
    f("smart_card", "SMART_CARD", "INACTIVE"), f("token:hotp", "CUSTOM", "NOT_SETUP"), f("call", "OKTA", "INACTIVE"),
    f("token:software:totp", "OKTA", "ACTIVE"), f("sms", "OKTA", "ACTIVE"), f("signed_nonce", "OKTA", "INACTIVE"),
    f("email", "OKTA", "INACTIVE"), f("question", "OKTA", "ACTIVE"), f("push", "OKTA", "ACTIVE"),
    f("u2f", "FIDO", "INACTIVE"), f("webauthn", "FIDO", "INACTIVE"), f("web", "DUO", "NOT_SETUP"),
    f("token:software:totp", "GOOGLE", "INACTIVE"), f("token", "CUSTOM", "NOT_SETUP"),
]


def only(*kinds):
    body = [dict(x, status="INACTIVE") if x["status"] == "ACTIVE" else dict(x) for x in REAL]
    for x in body:
        if x["factorType"] in kinds:
            x["status"] = "ACTIVE"
    return body


class PhishResistantOnlyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load()

    def out(self, payload):
        return self.t.transform(payload)["transformedResponse"]

    def assert_unevaluated(self, payload):
        res = self.t.transform(payload)
        self.assertIsNone(res["transformedResponse"][KEY])
        self.assertEqual(res["additionalInfo"]["dataCollection"]["status"], "error")

    def test_legacy_list_is_method_mismatch_never_pass_or_fail(self):
        # The legacy list is frozen on an Identity Engine org (sms ACTIVE there, Phone authenticator INACTIVE).
        bodies = [REAL, only("webauthn"), only("webauthn", "u2f"), only("smart_card"), only("webauthn", "push"),
                  only("token:hardware"), only(), only("signed_nonce", "push")]
        bodies += [wrap(x) for wrap in (lambda x: {"apiResponse": x}, lambda x: {"response": {"apiResponse": x}},
                                       json.dumps, lambda x: json.dumps(x).encode("utf-8"),
                                       lambda x: {"data": x, "validation": {"status": "unknown"}}) for x in (REAL, only("webauthn"))]
        for body in bodies:
            with self.subTest(body=str(body)[:40]):
                res = self.t.transform(body)
                self.assertIsNone(res["transformedResponse"][KEY])
                self.assertEqual(res["additionalInfo"]["dataCollection"]["status"], "error")
                self.assertIn("Method mismatch", res["additionalInfo"]["dataCollection"]["errors"][0])
                self.assertIn("getAuthenticatorPosture", res["additionalInfo"]["dataCollection"]["errors"][0])

    def test_truncated_paged_or_failed_legacy_lists_are_not_evaluated(self):
        page = only("webauthn")
        for body in ([f("webauthn", "FIDO", "ACTIVE")], [x for x in page if x["factorType"] != "push"],
                     {"apiResponse": page, "nextPage": "https://x.okta.com/api/v1/org/factors?after=abc"},
                     {"apiResponse": page, "hasMore": True},
                     {"data": page, "validation": {"status": "failed", "errors": ["x"]}},
                     {"data": page, "validation": {"status": "FAILED", "errors": ["x"]}}):
            with self.subTest(body=str(body)[:50]):
                self.assert_unevaluated(body)

    def test_does_not_mutate_input(self):
        body = copy.deepcopy(REAL)
        self.t.transform(body)
        self.assertEqual(body, REAL)

    def test_no_evidence_bodies_are_not_evaluated(self):
        for body in (None, {}, [], "", "null", "not json", b"", {"errorCode": "E0000011", "errorSummary": "Invalid token"},
                     {"status": 401, "error": "Unauthorized"}, {"items": [{"id": 1}]}, [{"id": "x"}],
                     [f("push", "OKTA", "ACTIVE"), {"unrelated": True}], [f("webauthn", "FIDO", "active")],
                     {"apiResponse": {}}, {"apiResponse": []}, 42):
            with self.subTest(body=body):
                self.assert_unevaluated(body)


def auth(key, typ, name, status, allowed=None):
    a = {"id": "aut" + key, "key": key, "type": typ, "name": name, "status": status}
    if allowed:
        a["settings"] = {"allowedFor": allowed}
    return a


def m(typ, status):
    return {"type": typ, "status": status}


def posture(verify=("push:INACTIVE", "totp:ACTIVE", "signed_nonce:ACTIVE"), email="recovery", phone="INACTIVE"):
    """Synthetic getAuthenticatorPosture body: Identity Engine org whose Classic factor list still shows SMS ACTIVE."""
    return {
        "authenticators": [
            auth("okta_email", "email", "Email", "ACTIVE", email),
            auth("okta_password", "password", "Password", "ACTIVE"),
            auth("okta_verify", "app", "Okta Verify", "ACTIVE"),
            auth("phone_number", "phone", "Phone", phone),
            auth("webauthn", "security_key", "Passkey", "ACTIVE"),
            auth("security_question", "security_question", "Security Question", "INACTIVE", "recovery"),
        ],
        "authenticatorMethods": [
            [m("email", "ACTIVE")], [m("password", "ACTIVE")],
            [m(x.split(":")[0], x.split(":")[1]) for x in verify],
            [m("sms", phone), m("voice", "INACTIVE")], [m("webauthn", "ACTIVE")], [m("security_question", "INACTIVE")],
        ],
    }


class AuthenticatorPostureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = load()

    def run_(self, body):
        res = self.t.transform(body)
        return res, res["transformedResponse"], res["additionalInfo"]["evaluation"]["failReasons"]

    def test_verify_totp_fails_with_totp_reason_not_sms(self):
        res, out, fails = self.run_(posture())
        self.assertIs(out[KEY], False)
        self.assertEqual(out["activePhishableFactors"], ["Okta Verify one-time code"])
        self.assertTrue(fails[0].startswith("Okta Verify one-time code is enabled"))
        self.assertNotIn("sms", json.dumps(out).lower())
        self.assertEqual(res["additionalInfo"]["dataCollection"]["status"], "success")

    def test_wrapped_bodies_read_the_same(self):
        for wrapped in ({"apiResponse": posture()}, {"data": posture(), "validation": {"status": "unknown"}},
                        json.dumps(posture())):
            with self.subTest(body=str(wrapped)[:40]):
                self.assertEqual(self.t.transform(wrapped)["transformedResponse"]["activePhishableFactors"],
                                 ["Okta Verify one-time code"])

    def test_without_keys_only_unshared_types_classify(self):
        # Display names are admin-set; with the key unreadable, Okta Verify (type app) and the passkey (type
        # security_key, shared with OTP tokens) are unclassified, so nothing passes on names.
        quiet = ("push:INACTIVE", "totp:INACTIVE", "signed_nonce:INACTIVE")
        for body in (posture(), posture(verify=quiet)):
            for a in body["authenticators"]:
                a["key"] = "<redacted>"
            with self.subTest(verify=str(body["authenticatorMethods"][2])[:40]):
                res, out, fails = self.run_(body)
                self.assertIsNone(out[KEY])
                self.assertIn("could not be classified", fails[0])
        phone = posture(verify=quiet, phone="ACTIVE")
        for a in phone["authenticators"]:
            a.pop("key")
        self.assertEqual(self.run_(phone)[1]["activePhishableFactors"], ["Phone (SMS or voice)"])

    def test_phishing_resistant_sounding_name_never_passes(self):
        # A custom authenticator (custom_app: push via the Okta Devices SDK) named like a passkey or smart card is
        # not WebAuthn; it used to pass on its name alone.
        quiet = ("push:INACTIVE", "totp:INACTIVE", "signed_nonce:INACTIVE")
        for key, typ, name in (("custom_app", "app", "Biometric Push"), ("custom_app", "app", "FIDO Passkey"),
                               ("yubikey_token", "security_key", "WebAuthn key"),
                               ("external_idp", "federated", "Smart Card (PIV)"), ("", "app", "Okta Verify")):
            body = posture(verify=quiet)
            body["authenticators"] = [x for x in body["authenticators"] if x["key"] != "webauthn"]
            body["authenticatorMethods"] = body["authenticatorMethods"][:4] + body["authenticatorMethods"][5:]
            body["authenticators"].append(auth(key, typ, name, "ACTIVE"))
            body["authenticatorMethods"].append([m("push", "ACTIVE")])
            with self.subTest(name=name):
                res, out, fails = self.run_(body)
                self.assertIsNot(out[KEY], True)
                self.assertNotIn(name, out.get("activePhishResistantFactors") or [])

    def test_passkey_plus_fastpass_only_is_not_evaluated(self):
        res, out, fails = self.run_(posture(verify=("push:INACTIVE", "totp:INACTIVE", "signed_nonce:ACTIVE")))
        self.assertIsNone(out[KEY])
        self.assertIn("FastPass", fails[0])

    def test_passkey_only_passes(self):
        res, out, fails = self.run_(posture(verify=("push:INACTIVE", "totp:INACTIVE", "signed_nonce:INACTIVE")))
        self.assertIs(out[KEY], True)
        self.assertEqual(out["activePhishResistantFactors"], ["Passkey"])

    def test_email_recovery_only_is_not_counted_but_sign_in_fails(self):
        quiet = ("push:INACTIVE", "totp:INACTIVE", "signed_nonce:INACTIVE")
        self.assertIs(self.run_(posture(verify=quiet, email="recovery"))[1][KEY], True)
        for allowed in ("any", "authentication"):
            with self.subTest(allowed=allowed):
                res, out, fails = self.run_(posture(verify=quiet, email=allowed))
                self.assertIs(out[KEY], False)
                self.assertTrue(fails[0].startswith("Email sign-in is enabled"))

    def test_phone_push_and_otp_are_phishable(self):
        quiet = ("push:INACTIVE", "totp:INACTIVE", "signed_nonce:INACTIVE")
        self.assertEqual(self.run_(posture(verify=quiet, phone="ACTIVE"))[1]["activePhishableFactors"],
                         ["Phone (SMS or voice)"])
        self.assertEqual(self.run_(posture(verify=("push:ACTIVE",)))[1]["activePhishableFactors"], ["Okta Verify push"])
        for key, name in (("google_otp", "Google Authenticator"), ("yubikey_token", "YubiKey"), ("duo", "Duo Security")):
            with self.subTest(name=name):
                body = posture(verify=quiet)
                body["authenticators"].append(auth(key, "app", name, "ACTIVE"))
                body["authenticatorMethods"].append([])
                self.assertEqual(self.run_(body)[1]["activePhishableFactors"], [name])

    def test_errors_and_empty_are_not_evaluated(self):
        unreadable = posture()
        unreadable["authenticatorMethods"][2] = {"apiResponse": {"errorCode": "E0000006", "errorSummary": "forbidden"}}
        short = posture()
        short["authenticatorMethods"] = short["authenticatorMethods"][:2]
        odd = posture(verify=("totp:INACTIVE",))
        odd["authenticators"].append(auth("custom_thing", "other", "Something new", "ACTIVE"))
        odd["authenticatorMethods"].append([])
        for body in ({"authenticators": []}, {"authenticators": None}, {"authenticators": {"errorCode": "E0000006"}},
                     {"apiResponse": {"authenticators": [], "authenticatorMethods": []}}, unreadable, short, odd,
                     {"authenticators": [auth("okta_verify", "app", "Okta Verify", "ACTIVE")]}):
            with self.subTest(body=str(body)[:60]):
                res = self.t.transform(body)
                self.assertIsNone(res["transformedResponse"][KEY])
                self.assertEqual(res["additionalInfo"]["dataCollection"]["status"], "error")

    def test_row_without_readable_status_is_unknown_not_off(self):
        # Only an explicit INACTIVE switches a row off; a phishable row with no readable status must not pass.
        for status in ("missing", None, 5, "", "ENABLED", ["ACTIVE"]):
            row = {"key": "phone_number"}
            if status != "missing":
                row["status"] = status
            body = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, row]}
            with self.subTest(status=status):
                res, out, fails = self.run_(body)
                self.assertIsNone(out[KEY])
                self.assertEqual(res["additionalInfo"]["dataCollection"]["status"], "error")
        explicit = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, {"key": "phone_number", "status": "INACTIVE"}]}
        self.assertIs(self.run_(explicit)[1][KEY], True)

    def test_unknown_status_row_never_hides_an_active_phishable_row(self):
        body = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, {"key": "phone_number", "status": "ACTIVE"},
                                   {"key": "google_otp"}, {"key": "custom_app", "status": 5}]}
        self.assertIs(self.run_(body)[1][KEY], False)
        # an unknown-status passkey is no evidence for a pass either
        self.assertIsNone(self.run_({"authenticators": [{"key": "webauthn"}]})[1][KEY])
        # password and recovery-only rows are never counted, whatever their status
        quiet = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, {"key": "okta_password"},
                                    auth("okta_email", "email", "Email", None, "recovery")]}
        self.assertIs(self.run_(quiet)[1][KEY], True)

    def test_okta_verify_partial_or_statusless_method_list_is_not_evaluated(self):
        verify = {"key": "okta_verify", "status": "ACTIVE"}
        for methods in ([[], [{"type": "push"}]], [[], [{"type": "push", "status": None}]],
                        [[], [{"type": "push", "status": 5}]], [[], ["push"]], [[], [[]]],
                        [[], [{"type": "signed_nonce"}]],
                        [[], [{"status": "INACTIVE"}]], [[], [{"type": 5, "status": "INACTIVE"}]],
                        [[], [{"type": "push", "status": "INACTIVE"}, {"type": "totp"}]]):
            body = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, verify], "authenticatorMethods": methods}
            with self.subTest(methods=str(methods)):
                res, out, fails = self.run_(body)
                self.assertIsNone(out[KEY])
                self.assertEqual(res["additionalInfo"]["dataCollection"]["status"], "error")

    def test_okta_verify_readable_active_phishable_method_beats_a_malformed_entry(self):
        for methods in ([{"type": "push", "status": "ACTIVE"}, "x"], [{"type": "totp", "status": "ACTIVE"}, [], {"type": "push"}],
                        [{"type": "otp", "status": "ACTIVE"}, {"status": None}], [{"type": "sms", "status": "ACTIVE"}, 5]):
            body = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, {"key": "okta_verify", "status": "ACTIVE"}],
                    "authenticatorMethods": [[], methods]}
            with self.subTest(methods=str(methods)):
                self.assertIs(self.run_(body)[1][KEY], False)

    def test_okta_verify_unrecognised_or_misaligned_active_method_is_not_evaluated(self):
        for method in ({"type": "future_method", "status": "ACTIVE"}, {"type": "webauthn", "status": "ACTIVE"},
                       {"type": " push", "status": "ACTIVE"}):
            with self.subTest(method=method):
                body = {"authenticators": [{"key": "webauthn", "type": "security_key", "status": "ACTIVE"},
                                           {"key": "okta_verify", "type": "app", "status": "ACTIVE"}],
                        "authenticatorMethods": [[], [method]]}
                out = self.t.transform(body)
                self.assertIsNone(out["transformedResponse"]["isPhishingResistantOnlyEnabled"])
        body = {"authenticators": [{"key": "webauthn", "type": "security_key", "status": "ACTIVE"},
                                   {"key": "okta_verify", "type": "app", "status": "ACTIVE"}],
                "authenticatorMethods": [[], [{"type": "future_method", "status": "ACTIVE"},
                                              {"type": "push", "status": "ACTIVE"}]]}
        self.assertIs(self.t.transform(body)["transformedResponse"]["isPhishingResistantOnlyEnabled"], False)

    def test_okta_verify_complete_method_list_keeps_its_rules(self):
        body = {"authenticators": [{"key": "webauthn", "status": "ACTIVE"}, {"key": "okta_verify", "status": "ACTIVE"}]}
        for methods, want in (([m("push", "INACTIVE"), m("totp", "INACTIVE"), m("signed_nonce", "INACTIVE")], True),
                              ([m("push", "ACTIVE")], False), ([m("totp", "ACTIVE")], False),
                              ([m("push", "INACTIVE"), m("signed_nonce", "ACTIVE")], None)):
            with self.subTest(methods=str(methods)):
                self.assertIs(self.run_(dict(body, authenticatorMethods=[[], methods]))[1][KEY], want)

    def test_workflow_output_shape_with_api_response_wrappers(self):
        # getAuthenticatorPosture merges each read as {"apiResponse": [...]}; the methods list is one entry per authenticator.
        body = posture()
        wrapped = {"authenticators": {"apiResponse": body["authenticators"]},
                   "authenticatorMethods": [{"apiResponse": m} for m in body["authenticatorMethods"]]}
        for case in (wrapped, {"response": wrapped}):
            with self.subTest(case=str(case)[:30]):
                out = self.run_(case)[1]
                self.assertIs(out[KEY], False)
                self.assertEqual(out["activePhishableFactors"], ["Okta Verify one-time code"])


try:
    import RestrictedPython  # noqa: F401

    class PhishResistantOnlySandboxTests(PhishResistantOnlyTests):
        @classmethod
        def setUpClass(cls):
            cls.t = SandboxModule()

    class AuthenticatorPostureSandboxTests(AuthenticatorPostureTests):
        @classmethod
        def setUpClass(cls):
            cls.t = SandboxModule()
except ImportError:  # CI installs RestrictedPython from requirements-test.txt
    pass


if __name__ == "__main__":
    unittest.main()
