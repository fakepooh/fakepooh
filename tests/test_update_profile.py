from http.client import RemoteDisconnected, IncompleteRead
from io import BytesIO
from urllib.error import HTTPError, URLError
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import update_profile as p

class ProfileTests(unittest.TestCase):
    @staticmethod
    def response():
        result = BytesIO(b'{"ok": true}')
        result.headers = {}
        return result

    @staticmethod
    def http_error(code, headers=None, body=b""):
        return HTTPError(p.API + "/advisories", code, "Test error", headers or {}, BytesIO(body))

    def test_retry_remote_disconnect_and_timeout(self):
        for error in (RemoteDisconnected("closed"), TimeoutError("timeout"),
                      URLError("temporary network failure"), IncompleteRead(b"x")):
            with self.subTest(error=type(error).__name__), \
                 patch.object(p, "urlopen", side_effect=[error, self.response()]) as request, \
                 patch.object(p.time, "sleep") as sleep:
                self.assertEqual(p.request(p.API + "/advisories"), ({"ok": True}, None))
                self.assertEqual(request.call_count, 2)
                sleep.assert_called_once_with(2)

    def test_retry_rate_limit_403_and_429(self):
        cases = [
            (self.http_error(403, body=b'{"message":"secondary rate limit"}'), 60),
            (self.http_error(429, {"Retry-After": "17"}), 17),
            (self.http_error(403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1010"}), 11),
        ]
        for error, delay in cases:
            with self.subTest(code=error.code, delay=delay), \
                 patch.object(p, "urlopen", side_effect=[error, self.response()]) as request, \
                 patch.object(p.time, "time", return_value=1000), \
                 patch.object(p.time, "sleep") as sleep:
                self.assertEqual(p.request(p.API + "/advisories"), ({"ok": True}, None))
                self.assertEqual(request.call_count, 2)
                sleep.assert_called_once_with(delay)

    def test_retry_server_error(self):
        with patch.object(p, "urlopen", side_effect=[self.http_error(503), self.response()]), \
             patch.object(p.time, "sleep") as sleep:
            self.assertEqual(p.request(p.API + "/advisories"), ({"ok": True}, None))
            sleep.assert_called_once_with(2)

    def test_permanent_http_error_and_long_rate_limit_fail_fast(self):
        for error in (self.http_error(403, body=b'{"message":"Resource not accessible"}'),
                      self.http_error(401), self.http_error(404),
                      self.http_error(429, {"Retry-After": "600"})):
            with self.subTest(code=error.code), \
                 patch.object(p, "urlopen", side_effect=error) as request, \
                 patch.object(p.time, "sleep") as sleep:
                with self.assertRaises(HTTPError):
                    p.request(p.API + "/advisories")
                request.assert_called_once()
                sleep.assert_not_called()

    def test_retry_exhaustion_remains_failure(self):
        with patch.object(p, "urlopen", side_effect=RemoteDisconnected("closed")) as request, \
             patch.object(p.time, "sleep") as sleep:
            with self.assertRaises(RemoteDisconnected):
                p.request(p.API + "/advisories")
            self.assertEqual(request.call_count, p.REQUEST_ATTEMPTS)
            self.assertEqual(sleep.call_count, p.REQUEST_ATTEMPTS - 1)

    def test_public_filter_required(self):
        with self.assertRaises(ValueError):
            p.search("author:fakepooh is:pr", "pullrequests")

    def test_incomplete_search_rejected(self):
        with patch.object(p, "request", return_value=({"incomplete_results": True}, None)):
            with self.assertRaises(RuntimeError):
                p.search("is:public is:pr", "pullrequests")

    def test_reject_external_personal_repo(self):
        result = {"total_count": 1, "items": [{"html_url": "https://github.com/fakepooh/foo/pull/1", "title": "test"}]}
        with patch.object(p, "request", return_value=(result, None)):
            with self.assertRaises(ValueError):
                p.search("is:public is:pr -user:fakepooh", "pullrequests")

    def test_escape_untrusted_text(self):
        text = p.safe_text("![bad](url) <img> \u202e **hello**")
        self.assertIn(r"\[bad\]", text)
        self.assertIn("&lt;img&gt;", text)
        self.assertNotIn("\u202e", text)
        self.assertNotIn("**hello**", text)

    def test_credit_matching_and_publication(self):
        row = {"ghsa_id": "GHSA-abcd-efgh-ijkl", "published_at": "2025-01-01",
               "credits": [{"user": {"login": "FakePooh"}, "type": "finder"},
                           {"user": {"login": "someone-else"}, "type": "analyst"}]}
        rec = p.advisory_record(row)
        self.assertEqual(rec["ghsa"], row["ghsa_id"])
        self.assertEqual(rec["roles"], ["finder"])
        self.assertIsNone(p.advisory_record({**row, "published_at": None}))
        self.assertIsNone(p.advisory_record({**row, "credits": []}))

    def test_partial_index_does_not_claim_zero_total(self):
        self.assertEqual(p.advisory_section({"entries": {}, "progress": {}}), [])

    def test_marker_replacement_preserves_static_text(self):
        original = "before\n" + p.START + "\nold\n" + p.END + "\nafter\n"
        self.assertEqual(p.replace_section(original, "new"), original.replace("old", "new"))
        with self.assertRaises(ValueError):
            p.replace_section("missing", "new")

    def test_render_has_no_fixed_width_or_external_images(self):
        metrics = self.zero_metrics()
        metrics["reviews"] = (1, [])
        rendered = p.render({"entries": {}, "progress": {}}, metrics)
        self.assertNotIn("<table", rendered)
        self.assertNotIn("<img", rendered)
        self.assertNotIn("![", rendered)
        self.assertIn("is%3Apublic", rendered)
        self.assertIn("Community engagement", rendered)
        self.assertNotIn("Public projects", rendered)
        self.assertNotIn("tab=repositories", rendered)

    def test_security_section_matches_other_sections(self):
        ghsa = "GHSA-abcd-efgh-ijkl"
        row = {"ghsa": ghsa, "summary": "Public disclosure", "severity": "medium",
               "roles": ["reporter"], "published": "2026-01-01", "withdrawn": False, "type": "reviewed"}
        rendered = "\n".join(p.advisory_section({"entries": {ghsa: row}, "progress": {}}))
        self.assertIn("**1 verified published disclosure**", rendered)
        self.assertIn("- [" + ghsa + "](https://github.com/advisories/" + ghsa + ") · **Medium**", rendered)
        self.assertIn("type%3Areviewed+credit%3Afakepooh", rendered)
        self.assertNotIn("type%3Aunreviewed", rendered)
        self.assertNotIn("type%3Amalware", rendered)
        other = {**row, "ghsa": "GHSA-1234-5678-abcd", "type": "unreviewed"}
        expanded = "\n".join(p.advisory_section({"entries": {ghsa: row, other["ghsa"]: other}, "progress": {}}))
        self.assertIn("type%3Aunreviewed+credit%3Afakepooh", expanded)
        self.assertNotIn("type%3Amalware", expanded)

    def test_direct_credit_search_and_migration(self):
        ghsa = "GHSA-abcd-efgh-ijkl"
        row = {"ghsa_id": ghsa, "published_at": "2026-01-01", "type": "reviewed",
               "credits": [{"user": {"login": p.USER}, "type": "finder"}]}
        state = {"entries": {}, "progress": {"reviewed": {"next": "old cursor"}}, "version": 2}
        with patch.object(p, "discover_advisories", side_effect=[{ghsa}, set(), set()]) as discover, \
             patch.object(p, "request", return_value=(row, None)) as request:
            fresh = p.refresh_advisories(state, object())
        self.assertEqual(fresh["version"], 3)
        self.assertNotIn("progress", fresh)
        self.assertIn(ghsa, fresh["entries"])
        self.assertEqual(discover.call_count, 3)
        request.assert_called_once_with(p.API + "/advisories/" + ghsa)
        self.assertNotIn("index in progress", "\n".join(p.advisory_section(fresh)))

    def test_discovered_credit_must_be_verified(self):
        ghsa = "GHSA-abcd-efgh-ijkl"
        with patch.object(p, "discover_advisories", side_effect=[{ghsa}, set(), set()]), \
             patch.object(p, "request", return_value=({"ghsa_id": ghsa}, None)):
            with self.assertRaises(RuntimeError):
                p.refresh_advisories({"entries": {}}, object())

    def test_previous_verified_credit_cannot_silently_disappear(self):
        ghsa = "GHSA-abcd-efgh-ijkl"
        row = {"ghsa_id": ghsa, "published_at": "2026-01-01", "type": "reviewed",
               "credits": [{"user": {"login": p.USER}, "type": "finder"}]}
        with patch.object(p, "discover_advisories", return_value=set()), \
             patch.object(p, "request", return_value=(row, None)):
            with self.assertRaises(RuntimeError):
                p.refresh_advisories({"entries": {ghsa: {}}}, object())

    @staticmethod
    def zero_metrics():
        return {k: (0, []) for k in ("merged", "prs", "issues", "closed", "reviews", "issue_comments", "pr_comments", "all_prs", "all_issues", "commits", "discussions")}

    def test_zero_sections_hidden_and_positive_sections_restored(self):
        metrics = self.zero_metrics()
        empty = p.render({"entries": {}, "progress": {}}, metrics)
        self.assertNotIn("### ", empty)
        metrics["all_prs"] = (2, [])
        metrics["all_issues"] = (1, [])
        metrics["prs"] = (2, [])
        metrics["issues"] = (1, [])
        metrics["commits"] = (1, [])
        shown = p.render({"entries": {}, "progress": {}}, metrics)
        self.assertIn("Code contributions", shown)
        self.assertIn("Product quality & feedback", shown)
        self.assertIn("Public commits", shown)
        self.assertNotIn("merged PR", shown)
        self.assertNotIn("0 closed", shown)
        self.assertNotIn("Public discussions", shown)
        self.assertNotIn("PRs reviewed", shown)
        metrics["discussions"] = (1, [])
        metrics["reviews"] = (1, [])
        restored = p.render({"entries": {}, "progress": {}}, metrics)
        self.assertIn("Public discussions", restored)
        self.assertIn("1 PR reviewed", restored)

    def test_activity_counts_require_success(self):
        with patch.object(p, "request", return_value=({"total_count": 0, "incomplete_results": False}, None)):
            self.assertEqual(p.count_search("is:public author:fakepooh", "commits"), 0)
        with patch.object(p, "request", return_value=({"incomplete_results": True, "total_count": 0}, None)):
            with self.assertRaises(RuntimeError):
                p.count_search("is:public author:fakepooh", "commits")
        with patch.object(p, "request", return_value=({"data": {"search": {"discussionCount": 1}}}, None)):
            self.assertEqual(p.count_search("is:public author:fakepooh", "discussions"), 1)
        with patch.object(p, "request", return_value=({"errors": [{"message": "access denied"}]}, None)):
            with self.assertRaises(RuntimeError):
                p.count_search("is:public author:fakepooh", "discussions")

if __name__ == "__main__":
    unittest.main()
