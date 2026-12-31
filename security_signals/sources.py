"""Collectors: Cloudflare GraphQL and Railway logs into normalized rows (SPEC-001 "Sources").

Every collector returns [(bucket start, row)] for [start, end). Rows keep the raw `ip` in memory only;
the hash is what gets stored (R3). A provider problem raises ProviderError; the run then marks only
that source failed (R5).
"""

import json
import time
import urllib.error
import urllib.request
from collections import Counter
from typing import Any

from .model import bucket_of, ip_hash, iso, parse_time

CF_GRAPHQL = "https://api.cloudflare.com/client/v4/graphql"
RAILWAY_GRAPHQL = "https://backboard.railway.com/graphql/v2"
TIMEOUT = 20  # R6
CF_LIMIT = 10_000
CF_MAX_REQUESTS = 24  # per collector call; past this a full page is kept as is
# Seconds per collector call. Four Cloudflare calls (fw, http, access, site; each at most this + one 20 s request)
# plus Railway, audit (90 s) and Telegram stay inside the 8-minute job, so a flood can never stop state being written.
# Was 60 for three calls; 45 keeps the Cloudflare total (4 x 65 s) close to the old one (3 x 80 s) after adding `site`.
CF_TIME_BUDGET = 45
RAILWAY_LIMIT = 5_000
ACCESS_MAX_SPAN = 7 * 86_400  # Cloudflare refuses a wider Access query (spike)
USER_AGENT = "platform-security-signals"


class ProviderError(Exception):
    """A source could not be read; the message is an error type only, safe for the public log."""


def _post(url, headers, body, opener):
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT, **headers},
    )
    try:
        with opener(req, timeout=TIMEOUT) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        raise ProviderError(f"http {exc.code}") from None
    except (OSError, ValueError) as exc:
        raise ProviderError(type(exc).__name__) from None


# Client names worth showing in an alert; anything else is "browser" (Mozilla-style) or its first product token.
UA_TOKENS = (
    "Scrapy",
    "python-requests",
    "python-httpx",
    "aiohttp",
    "curl",
    "Wget",
    "Go-http-client",
    "node-fetch",
    "axios",
    "HeadlessChrome",
    "Puppeteer",
    "Playwright",
    "Googlebot",
    "bingbot",
    "Applebot",
    "GPTBot",
    "ClaudeBot",
    "Bytespider",
    "AhrefsBot",
    "SemrushBot",
    "facebookexternalhit",
)


def ua_family(ua):
    """A short client name for the alert, never the full user agent (it can carry identifying detail)."""
    low = ua.lower()
    for token in UA_TOKENS:
        if token.lower() in low:
            return token
    if not ua:
        return "?"
    if ua.startswith("Mozilla/"):
        return "browser"
    return "other"  # never the raw string: an unknown agent can be unique to one device


def _path_prefix(path):
    seg = (path or "/").split("?", 1)[0].lstrip("/").split("/", 1)[0]
    return "/" + seg[:24]


class Cloudflare:
    def __init__(self, token, zone_id, account_id, key, opener=urllib.request.urlopen, clock=time.monotonic):
        self.clock = clock
        self.token, self.zone, self.account, self.key, self.opener = token, zone_id, account_id, key, opener
        self.truncated = 0  # full pages kept without splitting further (flood or request budget)
        self.partial = []  # [(start, end)] kept full pages: counts there are a lower bound
        self.skipped = []  # kept for the run's interface; nothing is left unread (see _zone_rows)

    def _gql(self, query, variables):
        data = _post(
            CF_GRAPHQL, {"Authorization": f"Bearer {self.token}"}, {"query": query, "variables": variables}, self.opener
        )
        if data.get("errors"):
            raise ProviderError("graphql error")
        return data.get("data") or {}

    def _zone_rows(self, query, field, start, end, extra=None):
        """Raw or grouped rows for [start, end); a full page is split in two, breadth first.

        Every slice is queried at least once: a split happens only while the request budget still covers
        one request for each slice waiting in the queue plus both halves. So a flood early in the window
        cannot starve later slices (security review on 0ce442a), and nothing is skipped. A full page that
        cannot be split further is kept as is (10 000 blocks still open SIG-03), counted in `truncated` and
        listed in `partial`, so its buckets never resolve a signal. Past CF_TIME_BUDGET seconds nothing more
        is queried; a split page whose halves were not all fetched by then is kept whole instead (its rows
        were already pulled), so a slow flood never loses rows it has read (reviews on 8930831, a05b213).
        """
        # node id -> (start, end, parent id, rows of its own full page or None while unfetched)
        nodes: dict[int, Any] = {0: (start, end, None, None)}
        queue, leaves, cut, left = [0], [], [], CF_MAX_REQUESTS
        deadline = self.clock() + CF_TIME_BUDGET
        while queue and self.clock() < deadline:
            n = queue.pop(0)
            a, b, parent, _ = nodes[n]
            left -= 1
            data = self._gql(query, {"z": self.zone, "a": iso(a), "b": iso(b), "n": CF_LIMIT, **(extra or {})})
            zones = (data.get("viewer") or {}).get("zones") or []
            rows = zones[0].get(field) if zones else None
            if rows is None:
                raise ProviderError("no data")
            nodes[n] = (a, b, parent, rows)
            if len(rows) >= CF_LIMIT and b - a > 60 and left >= len(queue) + 2:
                mid = (a + b) // 2
                for half in ((a, mid), (mid, b)):
                    nodes[len(nodes)] = (*half, n, None)
                    queue.append(len(nodes) - 1)
                continue
            if len(rows) >= CF_LIMIT:
                self.truncated += 1
                cut.append(n)
            leaves.append(n)
        if queue:  # out of time: every split page with an unfetched half stands in for its whole range
            self.truncated += 1
            # The nearest fetched page above each unfetched half stands in for its range; one nested
            # under another such page is covered by that one. Finished halves elsewhere keep their own rows.
            nearest = {nodes[n][2] for n in queue}

            def ancestors(n):
                n = nodes[n][2]
                while n is not None:
                    yield n
                    n = nodes[n][2]

            top = {p for p in nearest if not any(a in nearest for a in ancestors(p))}

            def under_top(n):
                return n in top or any(a in top for a in ancestors(n))

            leaves = [n for n in leaves if not under_top(n)] + sorted(top)
            cut = [n for n in cut if not under_top(n)] + sorted(top)
        self.partial += sorted(nodes[n][:2] for n in cut)
        return [r for n in sorted(leaves, key=lambda n: nodes[n][0]) for r in nodes[n][3]]

    def firewall(self, start, end):
        q = """query($z:String!,$a:Time!,$b:Time!,$n:Int!){viewer{zones(filter:{zoneTag:$z}){
 firewallEventsAdaptive(limit:$n,filter:{datetime_geq:$a,datetime_lt:$b},orderBy:[datetime_ASC]){
  datetime action source clientRequestHTTPHost clientRequestPath clientCountryName clientIP}}}}"""
        agg = Counter()
        for r in self._zone_rows(q, "firewallEventsAdaptive", start, end):
            agg[
                (
                    bucket_of(parse_time(r["datetime"])),
                    r["clientIP"],
                    r["clientRequestHTTPHost"],
                    _path_prefix(r["clientRequestPath"]),
                    r["clientCountryName"],
                    r["action"],
                    r["source"],
                )
            ] += 1
        return [
            (
                b,
                {
                    "ip": ip,
                    "ip_hash": ip_hash(ip, self.key),
                    "host": host,
                    "path_prefix": path,
                    "country": country,
                    "action": action,
                    "source": source,
                    "count": n,
                },
            )
            for (b, ip, host, path, country, action, source), n in agg.items()
        ]

    def gateway_http(self, start, end, host):
        q = """query($z:String!,$a:Time!,$b:Time!,$n:Int!,$h:String!){viewer{zones(filter:{zoneTag:$z}){
 httpRequestsAdaptiveGroups(limit:$n,filter:{datetime_geq:$a,datetime_lt:$b,clientRequestHTTPHost:$h,
  edgeResponseStatus_geq:400}){count dimensions{datetimeFifteenMinutes edgeResponseStatus clientIP clientCountryName}}}}}"""
        out = []
        for r in self._zone_rows(q, "httpRequestsAdaptiveGroups", start, end, {"h": host}):
            d = r["dimensions"]
            out.append(
                (
                    bucket_of(parse_time(d["datetimeFifteenMinutes"])),
                    {
                        "ip": d["clientIP"],
                        "ip_hash": ip_hash(d["clientIP"], self.key),
                        "status": d["edgeResponseStatus"],
                        "country": d["clientCountryName"],
                        "count": r["count"],
                    },
                )
            )
        return out

    def site_http(self, start, end, hosts):
        """Page (HTML) requests per address on the Cloudflare-proxied site hosts (SIG-08)."""
        # Pages are HTML responses (Cloudflare's own content-type class): API calls, scripts, fonts and images never count.
        q = """query($z:String!,$a:Time!,$b:Time!,$n:Int!,$h:[String!]){viewer{zones(filter:{zoneTag:$z}){
 httpRequestsAdaptiveGroups(limit:$n,filter:{datetime_geq:$a,datetime_lt:$b,clientRequestHTTPHost_in:$h,
  requestSource:"eyeball",edgeResponseContentTypeName:"html"}){count
  dimensions{datetimeFifteenMinutes clientIP clientCountryName clientRequestHTTPHost userAgent}}}}}"""
        out = []
        for r in self._zone_rows(q, "httpRequestsAdaptiveGroups", start, end, {"h": list(hosts)}):
            d = r["dimensions"]
            out.append(
                (
                    bucket_of(parse_time(d["datetimeFifteenMinutes"])),
                    {
                        "ip": d["clientIP"],
                        "ip_hash": ip_hash(d["clientIP"], self.key),
                        "host": d["clientRequestHTTPHost"],
                        "country": d["clientCountryName"],
                        "ua": ua_family(d.get("userAgent") or ""),
                        "count": r["count"],
                    },
                )
            )
        return out

    def access(self, start, end):
        if end - start > ACCESS_MAX_SPAN:  # AC10
            raise ValueError("Access query wider than 1 week")
        q = """query($acc:String!,$a:Time!,$b:Time!,$n:Int!){viewer{accounts(filter:{accountTag:$acc}){
 accessLoginRequestsAdaptiveGroups(limit:$n,filter:{datetime_geq:$a,datetime_lt:$b}){
  count dimensions{datetimeFifteenMinutes isSuccessfulLogin country deviceId ipAddress appId}}}}}"""
        data = self._gql(q, {"acc": self.account, "a": iso(start), "b": iso(end), "n": CF_LIMIT})
        accounts = (data.get("viewer") or {}).get("accounts") or []
        rows = accounts[0].get("accessLoginRequestsAdaptiveGroups") if accounts else None
        if rows is None:
            raise ProviderError("no data")
        if len(rows) >= CF_LIMIT:
            self.truncated += 1  # kept: thousands of login groups is itself what SIG-04 should see
            self.partial.append((start, end))
        out = []
        for r in rows:
            d = r["dimensions"]
            device = d.get("deviceId") or ""
            out.append(
                (
                    bucket_of(parse_time(d["datetimeFifteenMinutes"])),
                    {
                        "ip": d["ipAddress"],
                        "ip_hash": ip_hash(d["ipAddress"], self.key),
                        "success": bool(d["isSuccessfulLogin"]),
                        "country": d["country"] or "?",
                        "device_hash": ip_hash(device, self.key) if device else "",
                        "app": (d["appId"] or "")[:8],
                        "count": r["count"],
                    },
                )
            )
        return out


def _no_constant(_):
    raise ValueError("constant")


def _attribute(value):
    """Railway returns each parsed log attribute JSON-encoded (`\"habits\"`, `401`); plain text stays as is."""
    try:
        decoded = json.loads(value, parse_constant=_no_constant)  # NaN/Infinity stay text
    except (TypeError, ValueError):
        return value
    return decoded if isinstance(decoded, (str, int, float, bool)) or decoded is None else value


class Railway:
    """Structured stdout logs that Railway parsed into attributes (spike: gateway `request.completed`)."""

    def __init__(self, token, project_token=False, opener=urllib.request.urlopen):
        header = {"Project-Access-Token": token} if project_token else {"Authorization": f"Bearer {token}"}
        self.header, self.opener = header, opener

    def logs(self, environment_id, event, start, end):
        """Lines of `event` in [start, end).

        Railway reads `beforeDate` as the lower bound and keeps the newest lines when a page is full
        (spike 2026-11-12), so a full page that does not reach back to `start` is an error, not a cut.
        """
        q = """query($e:String!,$a:String!,$f:String!,$n:Int!){environmentLogs(environmentId:$e,filter:$f,
 afterDate:$a,beforeDate:$a,beforeLimit:$n){timestamp attributes{key value}}}"""
        variables = {"e": environment_id, "a": iso(start), "f": f"@event:{event}", "n": RAILWAY_LIMIT}
        data = _post(RAILWAY_GRAPHQL, self.header, {"query": q, "variables": variables}, self.opener)
        if data.get("errors"):
            raise ProviderError("graphql error")
        lines = (data.get("data") or {}).get("environmentLogs")
        if lines is None:
            raise ProviderError("no data")
        if len(lines) >= RAILWAY_LIMIT and parse_time(lines[0]["timestamp"]) > start:
            raise ProviderError("page full")
        out = []
        for line in lines:
            t = parse_time(line["timestamp"])
            if start <= t < end:
                out.append((t, {a["key"]: _attribute(a["value"]) for a in line.get("attributes") or []}))
        return out

    def gateway(self, environment_id, start, end):
        agg = Counter()
        for t, a in self.logs(environment_id, "request.completed", start, end):
            status = a.get("status")
            if isinstance(status, str) and status.isdigit():
                status = int(status)
            if isinstance(status, bool) or not isinstance(status, int):  # NaN, floats, objects: not a status
                continue
            if status >= 400:
                agg[(bucket_of(t), a.get("system") or a.get("route") or "?", status)] += 1
        return [(b, {"system": system, "status": status, "count": n}) for (b, system, status), n in agg.items()]

    def identity(self, environment_id, start, end):
        agg = Counter()
        for t, a in self.logs(environment_id, "token.issue_failed", start, end):
            agg[(bucket_of(t), a.get("reason") or "?", a.get("client_hash") or "")] += 1
        return [(b, {"reason": reason, "client_hash": client, "count": n}) for (b, reason, client), n in agg.items()]


def github_actions_ranges(opener=urllib.request.urlopen, token=None, attempts=2):
    """SIG-00: GitHub Actions egress ranges from the public meta API.

    Unauthenticated calls share the runner IP's 60/h limit and fail now and then, so the job token is
    sent when there is one and a failed call is tried once more before giving up.
    """
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    error = None
    for _ in range(attempts):
        req = urllib.request.Request("https://api.github.com/meta", headers=headers)
        try:
            with opener(req, timeout=TIMEOUT) as resp:
                return json.load(resp).get("actions") or []
        except (OSError, ValueError) as exc:
            error = exc
    raise ProviderError(type(error).__name__) from None
