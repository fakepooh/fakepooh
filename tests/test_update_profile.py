import datetime as dt
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import update_profile as p

class ProfileTests(unittest.TestCase):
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
        self.assertIn("indexing in progress", "\n".join(p.advisory_section({"entries": {}, "progress": {}})))
        self.assertNotIn("0 published advisory credits", "\n".join(p.advisory_section({"entries": {}, "progress": {}})))

    def test_pagination_resume(self):
        row = {"ghsa_id": "GHSA-abcd-efgh-ijkl", "published_at": "2025-01-01",
               "credits": [{"user": {"login": "fakepooh"}, "type": "finder"}]}
        nxt = "https://api.github.com/advisories?after=cursor"
        state = {"entries": {}, "progress": {}}
        with patch.object(p, "PAGE_BUDGET", 1), patch.object(p, "TYPES", ("reviewed",)), \
             patch.object(p, "request", side_effect=[([row], nxt), (row, None), ([], None)]), \
             patch.object(p.time, "sleep"):
            state = p.refresh_advisories(state, "2026-12-01")
            self.assertEqual(state["progress"]["reviewed"]["next"], nxt)
            self.assertEqual(len(state["entries"]), 1)
            state = p.refresh_advisories(state, "2026-12-02")
            self.assertIsNone(state["progress"]["reviewed"]["next"])
            self.assertEqual(state["progress"]["reviewed"]["complete_through"], "2026-12-01")

    def test_marker_replacement_preserves_static_text(self):
        original = "before\n" + p.START + "\nold\n" + p.END + "\nafter\n"
        self.assertEqual(p.replace_section(original, "new"), original.replace("old", "new"))
        with self.assertRaises(ValueError):
            p.replace_section("missing", "new")

    def test_render_has_no_fixed_width_or_external_images(self):
        metrics = {k: (0, []) for k in ("merged", "prs", "issues", "closed", "reviews", "issue_comments", "pr_comments")}
        rendered = p.render({"entries": {}, "progress": {}}, metrics, [])
        self.assertNotIn("<table", rendered)
        self.assertNotIn("<img", rendered)
        self.assertNotIn("![", rendered)
        self.assertIn("is%3Apublic", rendered)
        self.assertIn("Community engagement", rendered)

if __name__ == "__main__":
    unittest.main()
