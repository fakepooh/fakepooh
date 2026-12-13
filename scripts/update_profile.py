#!/usr/bin/env python3
"""Refresh the public profile with GitHub's documented REST APIs."""
import datetime as dt
import html
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import re
import ssl
import time
import unicodedata
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

USER = "fakepooh"
API = "https://api.github.com"
ROOT = Path(__file__).resolve().parents[1]
START = "<!-- CONTRIBUTIONS:START -->"
END = "<!-- CONTRIBUTIONS:END -->"
TYPES = ("reviewed", "unreviewed", "malware")
PAGE_BUDGET = 30  # Per category; newest first, resume bounded historical backfill.
INDEX_VERSION = 2
SEED_ADVISORIES = ("GHSA-4rj4-rcrq-gr92",)  # Known public credit; revalidate via API.
GHSA = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)
ITEM = re.compile(r"https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(pull|issues)/([1-9][0-9]*)")

def api_url(path, **params):
    return API + path + ("?" + urlencode(params) if params else "")

REQUEST_ATTEMPTS = 5
MAX_RETRY_DELAY = 120


def retry_delay(exc, attempt):
    delay = 2 ** (attempt + 1)
    if isinstance(exc, HTTPError):
        headers = exc.headers or {}
        retry_after = headers.get("Retry-After")
        exhausted = headers.get("X-RateLimit-Remaining") == "0"
        limited = exc.code == 429
        if exc.code == 403:
            limited = bool(retry_after or exhausted)
            if not limited:
                # A permission failure must not be retried as a rate limit.
                limited = b"rate limit" in exc.read(8192).lower()
        if not limited and exc.code not in (500, 502, 503, 504):
            return None
        try:
            if retry_after:
                delay = max(delay, int(retry_after))
            if limited and exhausted:
                reset = headers.get("X-RateLimit-Reset")
                delay = max(delay, int(reset) - int(time.time()) + 1 if reset else 60)
            elif limited and not retry_after:
                delay = max(delay, 60 * 2 ** attempt)
        except (ValueError, TypeError):
            return None
    elif isinstance(exc, URLError) and isinstance(exc.reason, ssl.SSLCertVerificationError):
        return None
    return delay if delay <= MAX_RETRY_DELAY else None


def request(url, payload=None):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "api.github.com":
        raise ValueError("Unexpected API origin")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "fakepooh-public-profile",
    }
    body = json.dumps(payload).encode() if payload is not None else None
    if body is not None:
        headers["Content-Type"] = "application/json"
    token = os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    for attempt in range(REQUEST_ATTEMPTS):
        try:
            with urlopen(Request(url, data=body, headers=headers), timeout=45) as response:
                data = json.load(response)
                link = response.headers.get("Link", "")
                match = re.search(r'<([^>]+)>;\s*rel="next"', link)
                return data, match.group(1) if match else None
        except (HTTPError, URLError, ConnectionError, TimeoutError, IncompleteRead) as exc:
            if attempt == REQUEST_ATTEMPTS - 1:
                raise
            delay = retry_delay(exc, attempt)
            if delay is None:
                raise
            reason = "HTTP " + str(exc.code) if isinstance(exc, HTTPError) else type(exc).__name__
            print(f"GitHub API {parsed.path}: {reason}; retry {attempt + 1}/{REQUEST_ATTEMPTS - 1} in {delay}s", flush=True)
            time.sleep(delay)
    raise RuntimeError("API request did not complete")

def safe_text(value, limit=135):
    text = " ".join(str(value or "").split())
    text = "".join(c for c in text if unicodedata.category(c) not in ("Cc", "Cf"))
    if len(text) > limit:
        text = text[:limit - 1].rstrip() + "…"
    return re.sub(r"([\\\[\]()*_~\x60])", r"\\\1", html.escape(text, quote=False))

def search_link(query, kind):
    return "https://github.com/search?" + urlencode({"q": query, "type": kind})

def link(label, url):
    return "[" + label + "](" + url + ")"

def search(query, kind, n=5):
    if "is:public" not in query.split():
        raise ValueError("Public visibility filter required")
    result, _ = request(api_url("/search/issues", q=query, sort="created", order="desc", per_page=n))
    if result.get("incomplete_results") or not isinstance(result.get("total_count"), int):
        raise RuntimeError("Incomplete search result: " + query)
    items = []
    for row in result["items"]:
        url = row.get("html_url", "")
        match = ITEM.fullmatch(url)
        if not match or (kind == "pullrequests") != (match[2] == "pull"):
            raise ValueError("Unexpected public item URL")
        if "-user:" + USER in query and match[1].split("/")[0].lower() == USER:
            raise ValueError("External search returned a personal repository")
        items.append((match[1] + " #" + match[3], url, safe_text(row.get("title"))))
    return result["total_count"], items

def count_search(query, kind):
    if "is:public" not in query.split():
        raise ValueError("Public visibility filter required")
    if kind == "commits":
        result, _ = request(api_url("/search/commits", q=query, per_page=1))
        count = result.get("total_count")
        if result.get("incomplete_results") or type(count) is not int or count < 0:
            raise RuntimeError("Incomplete commit search")
        return count
    if kind == "discussions":
        result, _ = request(API + "/graphql", {
            "query": "query($q: String!) { search(query: $q, type: DISCUSSION, first: 1) { discussionCount } }",
            "variables": {"q": query},
        })
        if result.get("errors"):
            raise RuntimeError("Discussion search failed")
        count = (result.get("data") or {}).get("search", {}).get("discussionCount")
        if type(count) is not int or count < 0:
            raise RuntimeError("Incomplete discussion search")
        return count
    raise ValueError("Unsupported search kind")


def advisory_record(row):
    ghsa = row.get("ghsa_id", "")
    if not GHSA.fullmatch(ghsa) or not row.get("published_at"):
        return None
    roles = sorted({str(c.get("type") or "credited contributor") for c in (row.get("credits") or [])
                    if (c.get("user") or {}).get("login", "").lower() == USER})
    if not roles:
        return None
    return {
        "ghsa": "GHSA-" + ghsa[5:].lower(), "cve": row.get("cve_id"),
        "summary": row.get("summary", ""), "severity": row.get("severity", "unknown"),
        "roles": roles, "published": row["published_at"],
        "type": row.get("type"),
        "withdrawn": bool(row.get("withdrawn_at")),
    }

def next_advisory_url(url):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc != "api.github.com" or parsed.path != "/advisories":
        raise ValueError("Unexpected advisory pagination URL")
    return url

def refresh_advisories(state, today):
    entries = state.setdefault("entries", {})
    if state.get("version") != INDEX_VERSION:
        state["progress"] = {}  # Discard cursors from the previous incorrect date filter.
        state["version"] = INDEX_VERSION
    progress = state.setdefault("progress", {})
    # Revalidate previously credited entries and known public seeds.
    for ghsa in sorted(set(entries) | set(SEED_ADVISORIES)):
        if not GHSA.fullmatch(ghsa):
            raise ValueError("Invalid cached advisory ID")
        try:
            row, _ = request(api_url("/advisories/" + ghsa))
        except HTTPError as exc:
            if exc.code != 404:
                raise
            entries.pop(ghsa, None)
            continue
        record = advisory_record(row)
        if record:
            entries[ghsa] = record
        else:
            entries.pop(ghsa, None)
    for category in TYPES:
        scan = progress.setdefault(category, {})
        if not scan.get("next"):
            previous = scan.get("complete_through")
            start = ((dt.date.fromisoformat(previous) - dt.timedelta(days=2)).isoformat()
                     if previous else "2000-01-01")
            scan["until"] = today
            scan["next"] = api_url("/advisories", type=category, sort="updated",
                                   direction="desc", per_page=100, modified=start + ".." + today)
        for _ in range(PAGE_BUDGET):
            rows, nxt = request(next_advisory_url(scan["next"]))
            if not isinstance(rows, list):
                raise ValueError("Unexpected advisory response")
            for row in rows:
                record = advisory_record(row)
                if record:
                    entries[record["ghsa"]] = record
            scan["next"] = next_advisory_url(nxt) if nxt else None
            if not nxt:
                scan["complete_through"] = scan["until"]
                break
            time.sleep(0.10)
        print(category + ": " + ("backfill/update pending" if scan["next"] else "scan complete"))
    return state

def advisory_section(state):
    records = sorted(state["entries"].values(), key=lambda r: (r["published"], r["ghsa"]), reverse=True)
    if not records:
        return []
    complete = all(state["progress"].get(t, {}).get("complete_through") for t in TYPES)
    current = complete and all(not state["progress"][t].get("next") for t in TYPES)
    lines = ["### Security research", ""]
    count = len(records)
    noun = "disclosure" if count == 1 else "disclosures"
    if complete:
        lines.append("**" + str(count) + " verified published " + noun + "**" +
                     ("" if current else " · Advisory index update in progress."))
    elif records:
        lines.append("**" + str(count) + " verified published " + noun + "** · Advisory index in progress.")
    else:
        lines.append("Advisory index in progress. Verified disclosures will appear here.")
    lines.append("")
    for r in records[:6]:
        ghsa = r["ghsa"]
        ids = ghsa + (" · " + safe_text(r["cve"]) if r.get("cve") else "")
        severity = safe_text(str(r.get("severity") or "unknown").capitalize())
        roles = ", ".join(safe_text(role.replace("_", " ").replace("-", " ").capitalize()) for role in r["roles"])
        label = "Withdrawn" if r.get("withdrawn") else severity
        lines.append("- " + link(ids, "https://github.com/advisories/" + ghsa) +
                     " · **" + label + "** · " + safe_text(r.get("summary")) + " (" + roles + ")")
    categories = {r.get("type") for r in records}
    credit_links = [link(label, "https://github.com/advisories?" + urlencode({"query": "type:" + category + " credit:" + USER}))
                    for label, category in (("Reviewed advisory credits", "reviewed"), ("Unreviewed advisory credits", "unreviewed"), ("Malware advisory credits", "malware"))
                    if category in categories]
    if credit_links:
        lines += ["", " · ".join(credit_links)]
    if complete:
        lines += ["", "*Global advisory index through " + min(state["progress"][t]["complete_through"] for t in TYPES) + ".*"]
    return lines

def recent(items, exclude=(), limit=4):
    return ["- " + link(label, url) + " · " + title for label, url, title in items if url not in exclude][:limit]

def render(state, metrics):
    external = "is:public -user:" + USER
    author = " author:" + USER
    pq = external + " is:pr" + author
    iq = external + " is:issue" + author
    merged, merged_items = metrics["merged"]
    pr_count, pr_items = metrics["prs"]
    issues, issue_items = metrics["issues"]
    closed = metrics["closed"][0]
    all_prs = "is:public is:pr" + author
    all_issues = "is:public is:issue" + author
    sections = []
    security = advisory_section(state)
    if security:
        sections.append(security)
    if metrics["all_prs"][0] > 0:
        code = ["### Code contributions", ""]
        counts = []
        if merged:
            counts.append("**" + link(str(merged) + (" merged PR" if merged == 1 else " merged PRs"), search_link(pq + " is:merged", "pullrequests")) + "**")
        if pr_count:
            counts.append(link(str(pr_count) + (" external PR" if pr_count == 1 else " external PRs"), search_link(pq, "pullrequests")))
        if counts:
            code += [" · ".join(counts), ""]
        if merged_items:
            code += ["**Merged contributions**", ""] + recent(merged_items, limit=3) + [""]
        other = recent(pr_items, exclude={x[1] for x in merged_items}, limit=3)
        if other:
            code += ["**Other recent contributions**", ""] + other + [""]
        code.append(link("All public PRs", search_link(all_prs, "pullrequests")))
        sections.append(code)
    if metrics["all_issues"][0] > 0:
        quality = ["### Product quality & feedback", ""]
        counts = []
        if issues:
            counts.append("**" + link(str(issues) + (" external issue" if issues == 1 else " external issues"), search_link(iq, "issues")) + "**")
        if closed:
            counts.append(link(str(closed) + " closed", search_link(iq + " is:closed", "issues")))
        if counts:
            quality += [" · ".join(counts), ""]
        if issue_items:
            quality += recent(issue_items, limit=5) + [""]
        quality.append(link("All public issues", search_link(all_issues, "issues")))
        sections.append(quality)
    community = []
    for key, singular, plural, query, kind in (
        ("reviews", "PR reviewed", "PRs reviewed", "is:public is:pr reviewed-by:" + USER, "pullrequests"),
        ("issue_comments", "issue thread with comments", "issue threads with comments", "is:public is:issue commenter:" + USER, "issues"),
        ("pr_comments", "PR thread with comments", "PR threads with comments", "is:public is:pr commenter:" + USER, "pullrequests"),
    ):
        count = metrics[key][0]
        if count:
            community.append("- " + link(str(count) + " " + (singular if count == 1 else plural), search_link(query, kind)))
    activity = [link(label, search_link("is:public author:" + USER, kind))
                for kind, label in (("commits", "Public commits"), ("discussions", "Public discussions"))
                if metrics[kind][0] > 0]
    if activity:
        community.append("- " + " · ".join(activity))
    if community:
        sections.append(["### Community engagement", ""] + community)
    sections.append(["*Automatically refreshed from public GitHub data.*"])
    return "\n\n".join("\n".join(section) for section in sections)


def replace_section(original, section):
    if original.count(START) != 1 or original.count(END) != 1 or original.index(START) >= original.index(END):
        raise ValueError("Missing or invalid README markers")
    return original.split(START)[0] + START + "\n" + section.rstrip() + "\n" + END + original.split(END)[1]

def main():
    readme = ROOT / "README.md"
    original = readme.read_text(encoding="utf-8")
    index = ROOT / "data" / "advisory-index.json"
    state = json.loads(index.read_text(encoding="utf-8")) if index.exists() else {"entries": {}, "progress": {}}
    external = "is:public -user:" + USER
    author = " author:" + USER
    queries = {
        "prs": (external + " is:pr" + author, "pullrequests"),
        "merged": (external + " is:pr is:merged" + author, "pullrequests"),
        "issues": (external + " is:issue" + author, "issues"),
        "closed": (external + " is:issue is:closed" + author, "issues"),
        "reviews": ("is:public is:pr reviewed-by:" + USER, "pullrequests"),
        "issue_comments": ("is:public is:issue commenter:" + USER, "issues"),
        "pr_comments": ("is:public is:pr commenter:" + USER, "pullrequests"),
    }
    queries["all_prs"] = ("is:public is:pr" + author, "pullrequests")
    queries["all_issues"] = ("is:public is:issue" + author, "issues")
    metrics = {k: search(*q) for k, q in queries.items()}
    for kind in ("commits", "discussions"):
        metrics[kind] = (count_search("is:public" + author, kind), [])
    state = refresh_advisories(state, dt.datetime.now(dt.timezone.utc).date().isoformat())
    updated = replace_section(original, render(state, metrics))
    # Write only after successful retrieval and rendering; no false zeros on API failures.
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_text(json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    readme.write_text(updated, encoding="utf-8")

if __name__ == "__main__":
    main()
