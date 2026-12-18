import os
import tempfile
import unittest

from bbassist import policy, triage, report, db, verify, llm


SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def _read(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return f.read()


class TestPolicy(unittest.TestCase):
    def test_allows_when_explicit(self):
        txt = _read("sample_policy.txt")
        rep = policy.analyze(txt)
        self.assertTrue(rep.automation_allowed)
        self.assertIsNotNone(rep.rate_limit)
        self.assertEqual(rep.rate_limit.value, 5)
        self.assertIn("*.acme-example.com", rep.in_scope)
        self.assertIn("blog.acme-example.com", rep.out_of_scope)

    def test_deny_wins_over_allow(self):
        txt = ("Automated testing is allowed. However, automated scanning is "
               "prohibited on this program.")
        rep = policy.analyze(txt)
        self.assertFalse(rep.automation_allowed)

    def test_not_mentioned_is_denied(self):
        rep = policy.analyze("Please test our site responsibly.")
        self.assertFalse(rep.automation_allowed)

    def test_scope_matching(self):
        rep = policy.analyze(_read("sample_policy.txt"))
        self.assertTrue(policy.host_in_scope(rep, "api.acme-example.com"))
        self.assertTrue(policy.host_in_scope(rep, "anything.acme-example.com"))
        self.assertFalse(policy.host_in_scope(rep, "blog.acme-example.com"))
        self.assertFalse(policy.host_in_scope(rep, "evil.com"))


class TestTriage(unittest.TestCase):
    def setUp(self):
        self.items = triage.parse_burp(os.path.join(SAMPLES, "sample_burp.xml"))

    def test_parse(self):
        self.assertEqual(len(self.items), 7)

    def test_detects_all_kinds_but_not_boring(self):
        cands = triage.detect(self.items)
        kinds = {c.kind for c in cands}
        for k in ("idor", "auth", "info-leak", "ssrf", "jwt", "open-redirect"):
            self.assertIn(k, kinds, f"missing detector: {k}")
        # the /about page must not be flagged
        self.assertFalse(any("/about" in c.url for c in cands))

    def test_redirect_not_double_flagged_as_ssrf(self):
        cands = triage.detect(self.items)
        login = [c for c in cands if "/login" in c.url]
        self.assertTrue(login)
        self.assertTrue(all(c.kind == "open-redirect" for c in login),
                        "login?next= should be open-redirect only, not SSRF")

    def test_jwt_alg_none_is_high(self):
        cands = triage.detect(self.items)
        jwt = [c for c in cands if c.kind == "jwt"]
        self.assertTrue(jwt)
        self.assertEqual(jwt[0].severity_hint, "high")

    def test_ranked_high_first(self):
        cands = triage.detect(self.items)
        sev_order = [c.severity_hint for c in cands]
        rank = {"high": 0, "medium": 1, "low": 2}
        self.assertEqual(sev_order, sorted(sev_order, key=lambda s: rank[s]))


class TestVerifyGates(unittest.TestCase):
    def _report(self, allowed=True):
        return policy.PolicyReport(
            automation_allowed=allowed, automation_reason="test",
            rate_limit=policy.RateLimit(5, "second"),
            in_scope=["*.acme-example.com"], out_of_scope=["blog.acme-example.com"],
        )

    def _spec(self, url="https://api.acme-example.com/x", method="GET"):
        return verify.ReplaySpec(method=method, url=url, headers={})

    def test_requires_authorization(self):
        with self.assertRaises(verify.GateError):
            verify.verify_idor(self._report(), self._spec(), "m", authorized=False)

    def test_blocks_when_policy_denies(self):
        with self.assertRaises(verify.GateError):
            verify.verify_idor(self._report(allowed=False), self._spec(), "m",
                               authorized=True)

    def test_blocks_out_of_scope(self):
        with self.assertRaises(verify.GateError):
            verify.verify_idor(self._report(),
                               self._spec("https://blog.acme-example.com/x"),
                               "m", authorized=True)

    def test_blocks_state_changing_by_default(self):
        with self.assertRaises(verify.GateError):
            verify.verify_idor(self._report(),
                               self._spec(method="DELETE"), "m", authorized=True)


class TestDbAndReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".sqlite3", delete=False)
        self.tmp.close()
        self.conn = db.connect(self.tmp.name)

    def tearDown(self):
        self.conn.close()
        os.unlink(self.tmp.name)

    def test_lifecycle_and_report_guard(self):
        pid = db.add_program(self.conn, "Acme", "hackerone", True, 5.0,
                             {"in": ["*.acme-example.com"], "out": []})
        cands = triage.detect(triage.parse_burp(
            os.path.join(SAMPLES, "sample_burp.xml")))
        fid = db.add_finding(self.conn, pid, cands[0])

        # cannot draft a raw candidate
        row = dict(db.get_finding(self.conn, fid))
        with self.assertRaises(ValueError):
            report.build_draft(row)

        # approve then draft works
        db.set_state(self.conn, fid, "approved")
        row = dict(db.get_finding(self.conn, fid))
        md = report.build_draft(row)
        self.assertIn("## Steps to Reproduce", md)
        self.assertIn("Impact", md)


class TestLLMLayer(unittest.TestCase):
    def test_disabled_without_key_is_graceful(self):
        import os as _os
        saved = _os.environ.pop("ANTHROPIC_API_KEY", None)
        try:
            self.assertFalse(llm.is_enabled())
            res = llm.summarize_policy("some policy text")
            self.assertFalse(res.ok)
            self.assertIsNotNone(res.disabled_reason)
            self.assertEqual(res.text, "")
        finally:
            if saved is not None:
                _os.environ["ANTHROPIC_API_KEY"] = saved


if __name__ == "__main__":
    unittest.main()
