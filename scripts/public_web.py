"""Unauthenticated public page checks; no credentials or private content."""
from dataclasses import dataclass
import json
import os
import re
import subprocess
import time
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

HOSTS = {"github.com", "www.linkedin.com", "linkedin.com", "pl.linkedin.com"}
GHSA = re.compile(r"/advisories/(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", re.I)
MARKDOWN_LINK = re.compile(r"\]\((https://[^\s)]+)\)")
COUNT = re.compile(r"(?m)^\s*([\d,]+) advisor(?:y|ies)\s*$")


@dataclass(frozen=True)
class Page:
    status: int
    url: str
    title: str
    text: str
    links: tuple = ()


def allowed_url(url):
    u = urlsplit(url)
    return u.scheme == "https" and u.netloc.lower() in HOSTS


def classify(expected, page):
    """Distinguish confirmed broken links from inaccessible/temporary pages."""
    if page.status in (400, 404, 410, 422):
        return "broken"
    if not 200 <= page.status < 300 or not allowed_url(page.url):
        return "unavailable"
    final = urlsplit(page.url)
    original = urlsplit(expected)
    if final.path.startswith(("/login", "/signin", "/authwall", "/checkpoint", "/uas/login", "/challenge")):
        return "unavailable"
    if final.netloc == "github.com":
        if final.path in ("/search", "/advisories"):
            wanted = parse_qs(original.query)
            actual = parse_qs(final.query)
            if final.path != original.path or any(actual.get(k) != v for k, v in wanted.items()):
                return "broken"
            text = page.text.lower()
            if "you must be signed in" in text or "sign in to search" in text or "too many requests" in text:
                return "unavailable"
        elif original.netloc == "github.com" and original.path != final.path:
            # Do not silently accept a redirect to an unrelated page.
            return "unavailable"
        if "page not found" in page.title.lower():
            return "broken"
    if "authwall" in final.path or "sign in | linkedin" in page.title.lower():
        return "unavailable"
    return "ok"


class PublicBrowser:
    """One local Chrome session per refresh, using the hosted runner's ChromeDriver."""
    def __init__(self):
        self.base = "http://127.0.0.1:9515"
        self.process = None
        self.session = None
        self.cache = {}

    def command(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = Request(self.base + path, data=data,
                      headers={"Content-Type": "application/json"}, method=method)
        with urlopen(req, timeout=40) as response:
            return json.load(response)["value"]

    def __enter__(self):
        env = {k: v for k, v in os.environ.items()
               if k not in ("GH_TOKEN", "GITHUB_TOKEN")}
        self.process = subprocess.Popen(
            ["chromedriver", "--port=9515", "--allowed-ips=127.0.0.1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        try:
            for _ in range(50):
                try:
                    self.command("GET", "/status")
                    break
                except OSError:
                    time.sleep(0.2)
            else:
                raise RuntimeError("ChromeDriver did not start")
            result = self.command("POST", "/session", {"capabilities": {"alwaysMatch": {
                "browserName": "chrome", "pageLoadStrategy": "eager",
                "goog:chromeOptions": {"args": ["--headless=new", "--disable-dev-shm-usage"]},
                "goog:loggingPrefs": {"performance": "ALL"}}}})
            self.session = "/session/" + result["sessionId"]
            self.command("POST", self.session + "/timeouts", {"pageLoad": 22000, "script": 10000})
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            if self.session:
                self.command("DELETE", self.session)
        finally:
            if self.process:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()

    def navigate(self, url):
        self.command("POST", self.session + "/log", {"type": "performance"})
        self.command("POST", self.session + "/url", {"url": url})
        time.sleep(2)
        data = self.command("POST", self.session + "/execute/sync", {"script":
            "const m=document.querySelector('main')||document.body;"
            "return {url:location.href,title:document.title,text:m.innerText,"
            "links:Array.from(m.querySelectorAll('a[href]')).map(a=>a.href)};",
            "args": []})
        logs = self.command("POST", self.session + "/log", {"type": "performance"})
        status = 0
        for row in logs:
            msg = json.loads(row["message"])["message"]
            if msg["method"] == "Network.responseReceived" and msg["params"]["type"] == "Document":
                response = msg["params"]["response"]
                if response["url"].split("#")[0] == data["url"].split("#")[0]:
                    status = int(response["status"])
        return Page(status, data["url"], data["title"], data["text"], tuple(data["links"]))

    def get(self, url):
        if not allowed_url(url):
            raise ValueError("Unexpected public link host: " + url)
        if url in self.cache:
            return self.cache[url]
        page = Page(0, url, "", "")
        for attempt in range(3):
            try:
                page = self.navigate(url)
                result = classify(url, page)
            except (OSError, ValueError, KeyError) as exc:
                print("Public page unavailable:", type(exc).__name__, url, flush=True)
                result = "unavailable"
                page = Page(0, url, "", "")
            if result in ("ok", "broken"):
                self.cache[url] = page
                return page
            if attempt < 2:
                time.sleep(2 ** (attempt + 1))
        return page


def discover_advisories(browser, category, user):
    """Use the documented credit filter, and require all advertised results."""
    query = "type:" + category + " credit:" + user
    url = "https://github.com/advisories?" + urlencode({"query": query})
    seen_pages, ids = set(), set()
    total = None
    while url:
        if url in seen_pages or len(seen_pages) >= 100:
            raise RuntimeError("Advisory search pagination did not terminate")
        seen_pages.add(url)
        page = browser.get(url)
        if classify(url, page) != "ok":
            raise RuntimeError("Advisory credit search unavailable: " + category)
        counts = COUNT.findall(page.text)
        if len(counts) != 1 or "GitHub Advisory Database" not in page.text:
            raise RuntimeError("Unrecognized advisory search results: " + category)
        count = int(counts[0].replace(",", ""))
        if total is None:
            total = count
        elif total != count:
            raise RuntimeError("Advisory search changed during pagination")
        next_page = None
        current = int(parse_qs(urlsplit(url).query).get("page", ["1"])[0])
        for href in page.links:
            u = urlsplit(href)
            if not allowed_url(href) or u.netloc != "github.com":
                continue
            match = GHSA.fullmatch(u.path)
            if match:
                ids.add("GHSA-" + match[1][5:].lower())
            elif u.path == "/advisories":
                params = parse_qs(u.query)
                if params.get("query") == [query] and params.get("page") == [str(current + 1)]:
                    next_page = href
        if len(ids) == total:
            return ids
        if len(ids) > total or not next_page:
            raise RuntimeError("Incomplete advisory search: " + category)
        url = next_page
    raise RuntimeError("Incomplete advisory search")


def verify_links(browser, original, candidate):
    old = set(MARKDOWN_LINK.findall(original))
    links = sorted(set(MARKDOWN_LINK.findall(candidate)))
    failures, warnings = [], []
    for url in links:
        result = classify(url, browser.get(url))
        print("LINK", result, url, flush=True)
        if result == "broken" or (result != "ok" and url not in old):
            failures.append(url)
        elif result != "ok":
            warnings.append(url)
    print(f"Link check: {len(links)} total; {len(warnings)} existing unavailable; {len(failures)} blocking", flush=True)
    if failures:
        raise RuntimeError("Link verification failed; refusing to publish: " + ", ".join(failures))
    return warnings
