import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import public_web as w

BASE = "https://github.com/advisories?query=type%3Areviewed+credit%3Afakepooh"
A = "https://github.com/advisories/GHSA-abcd-efgh-ijkl"
B = "https://github.com/advisories/GHSA-1234-5678-abcd"
OLD = "https://github.com/owner/repo/issues/1"
NEW = "https://github.com/owner/repo/issues/2"


def search_page(url, count, links=()):
    noun = "advisory" if count == 1 else "advisories"
    return w.Page(200, url, "GitHub Advisory Database", f"GitHub Advisory Database\n{count} {noun}\n", links)


class PublicWebTests(unittest.TestCase):
    def test_search_zero_and_positive(self):
        browser = Mock()
        browser.get.return_value = search_page(BASE, 0)
        self.assertEqual(w.discover_advisories(browser, "reviewed", "fakepooh"), set())
        browser.get.return_value = search_page(BASE, 1, (A, A))
        self.assertEqual(w.discover_advisories(browser, "reviewed", "fakepooh"), {"GHSA-abcd-efgh-ijkl"})

    def test_search_pagination_requires_exact_count(self):
        browser = Mock()
        page2 = BASE + "&page=2"
        browser.get.side_effect = [search_page(BASE, 2, (A, page2)), search_page(page2, 2, (B,))]
        self.assertEqual(len(w.discover_advisories(browser, "reviewed", "fakepooh")), 2)
        browser.get.side_effect = None
        browser.get.return_value = search_page(BASE, 2, (A,))
        with self.assertRaises(RuntimeError):
            w.discover_advisories(browser, "reviewed", "fakepooh")

    def test_search_failure_is_not_zero(self):
        browser = Mock()
        for page in (w.Page(429, BASE, "", ""), w.Page(200, BASE, "Unexpected", "Unknown"),
                     w.Page(200, "https://github.com/login", "", "")):
            browser.get.return_value = page
            with self.assertRaises(RuntimeError):
                w.discover_advisories(browser, "reviewed", "fakepooh")

    def test_link_status_classification(self):
        for status in (400, 404, 410, 422):
            self.assertEqual(w.classify(OLD, w.Page(status, OLD, "", "")), "broken")
        for status in (0, 403, 429, 500, 999):
            self.assertEqual(w.classify(OLD, w.Page(status, OLD, "", "")), "unavailable")
        self.assertEqual(w.classify(OLD, w.Page(200, OLD, "Issue", "")), "ok")
        self.assertEqual(w.classify(OLD, w.Page(200, "https://github.com/login", "", "")), "unavailable")
        self.assertEqual(w.classify(BASE, w.Page(200, "https://github.com/advisories", "", "")), "broken")

    def test_transient_navigation_retried(self):
        browser = w.PublicBrowser()
        with patch.object(browser, "navigate", side_effect=[w.Page(503, OLD, "", ""), w.Page(200, OLD, "Issue", "")]) as nav, \
             patch.object(w.time, "sleep"):
            self.assertEqual(browser.get(OLD).status, 200)
            self.assertEqual(browser.get(OLD).status, 200)
            self.assertEqual(nav.call_count, 2)

    def test_existing_unavailable_warns_new_unavailable_blocks(self):
        browser = Mock()
        browser.get.side_effect = lambda url: w.Page(503, url, "", "")
        original = f"[old]({OLD})"
        self.assertEqual(w.verify_links(browser, original, original), [OLD])
        with self.assertRaises(RuntimeError):
            w.verify_links(browser, original, original + f"\n[new]({NEW})")

    def test_broken_existing_link_blocks_and_removed_links_not_checked(self):
        browser = Mock()
        browser.get.side_effect = lambda url: w.Page(404 if url == OLD else 200, url, "", "")
        original = f"[old]({OLD})"
        with self.assertRaises(RuntimeError):
            w.verify_links(browser, original, original)
        browser.reset_mock()
        self.assertEqual(w.verify_links(browser, original, f"[new]({NEW})"), [])
        browser.get.assert_called_once_with(NEW)

if __name__ == "__main__":
    unittest.main()
