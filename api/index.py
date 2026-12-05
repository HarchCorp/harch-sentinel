# -*- coding: utf-8 -*-
"""api/index.py — Harch Sentinel public status API (Chantier 48).

A Vercel Python function (BaseHTTPRequestHandler — same pattern as the
harch-security production functions) that exposes the committed data
snapshot as a small, honest, read-only JSON API:

    GET /api/index               → service card (edition, counts, buckets, endpoints)
    GET /api/index/health        → liveness probe
    GET /api/index/stats         → the committed data/stats.json, verbatim
    GET /api/index/recent        → most recent records
                                   ?limit=N (1–200, default 25)
                                   ?kind= vulnerability|advisory|development|publication
                                   ?source= cisa-kev|nvd|cert-fr|dgssi-ma|cisco-talos|...
                                   ?bucket= CRITICAL|HIGH|ELEVATED|WATCH
    GET /api/index/record?id=…   → one index entry (exact id, e.g. CVE-2026-1234)
    GET /api/index/sources       → source & license register (data/sources.json)
    GET /api/index/limitations   → source-failure register (transparency)

Everything served is read from the committed snapshot in data/ — the same
published truth the static site renders (ADR-S001). Nothing is invented:
if a snapshot file is missing from the deployment bundle the endpoint
answers 503 and says so, it never fabricates. Read-only, defensive use
only (ADR-S004).

Why this file exists: under a Vercel project configured with the
Python framework preset, the build requires a Python entrypoint
(PYTHON_ENTRYPOINT_NOT_FOUND otherwise) — pyproject.toml points at
this module with tool.vercel.entrypoint = "api.index:handler"
(module:object). Under the "Other" preset the same file builds as a
file-based function serving /api/index. Either way it is a real
product surface — not a stub.
"""
from http.server import BaseHTTPRequestHandler
import json
import os
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
REPO_DATA = os.path.join(REPO, "data")


def _resolve_data(candidates=None):
    """Pick the snapshot directory that actually carries the bundle.

    The Vercel Python runtime documents the function's working directory as
    the base of the project (includeFiles/excludeFiles globs are project-root
    relative), but that layout has never been observed on a live deployment
    for this project — verified only locally. Cover every documented shape:
    cwd/data (base-of-project layout), ../data (repo layout, api/index.py
    beside data/), ./data (flat bundle). The first candidate carrying
    index.json wins; if none does, keep the repo-layout default so every
    endpoint answers the honest 503 instead of a fabricated empty card.
    """
    if candidates is None:
        candidates = [os.path.join(os.getcwd(), "data"),
                      REPO_DATA,
                      os.path.join(HERE, "data")]
    for c in candidates:
        if os.path.isfile(os.path.join(c, "index.json")):
            return c
    return REPO_DATA


DATA = _resolve_data()

SERVICE = "Harch Sentinel Public API"
DEFAULT_LIMIT = 25
MAX_LIMIT = 200

SITE = "https://harchcorp.github.io/harch-sentinel/"
TARGET_DOMAIN = "https://sentinel.harchsecurity.tech"
REPO_URL = "https://github.com/HarchCorp/harch-sentinel"

# Mount points accepted by this function (Vercel routes /api/index here;
# /api is accepted so the function also works if mounted one level up).
PREFIXES = ("/api/index", "/api")


def load_json(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# Pure routing — returns (http_status, payload_dict); unit-tested directly.
# ---------------------------------------------------------------------------

def _sub(path):
    """Strip the function mount prefix; '' for the root, None if not ours."""
    p = path.rstrip("/") or "/"
    for pre in PREFIXES:
        if p == pre:
            return ""
        if p.startswith(pre + "/"):
            return p[len(pre):]
    return None


def _parse_limit(raw):
    """limit=1..200 with an honest fallback to the default on garbage."""
    if not raw:
        return DEFAULT_LIMIT
    try:
        n = int(str(raw[-1]))
    except (TypeError, ValueError):
        return DEFAULT_LIMIT
    if n < 1:
        return DEFAULT_LIMIT
    return min(n, MAX_LIMIT)


def _unavailable(name):
    return 503, {
        "error": "data snapshot unavailable in this deployment",
        "detail": "data/%s could not be read from the function bundle" % name,
        "hint": "The static site carries the same published truth: " + SITE,
    }


def _card():
    try:
        stats = load_json("stats.json")
        index = load_json("index.json")
    except (FileNotFoundError, NotADirectoryError, json.JSONDecodeError):
        return _unavailable("stats.json / index.json")
    buckets = {}
    kinds = {}
    edition = ""
    for e in index:
        b = e.get("b") or "?"
        k = e.get("k") or "?"
        buckets[b] = buckets.get(b, 0) + 1
        kinds[k] = kinds.get(k, 0) + 1
        d = e.get("d") or ""
        if d > edition:
            edition = d
    return 200, {
        "service": SERVICE,
        "status": "ok",
        "edition": edition,
        "description": ("Independent cyber threat intelligence observatory: "
                        "public sources, provenance-gated, deterministically "
                        "scored, published as a committed snapshot."),
        "counts": {
            "total": stats.get("total"),
            "vulnerabilities": stats.get("vulnerabilities"),
            "exploited": stats.get("exploited"),
            "advisories": stats.get("advisories"),
            "developments": stats.get("developments"),
            "publications": stats.get("publications"),
            "sources": stats.get("sources"),
        },
        "buckets": buckets,
        "kinds": kinds,
        "endpoints": [
            {"path": "/api/index/stats", "what": "committed stats, verbatim"},
            {"path": "/api/index/recent", "what": "most recent records (limit, kind, source, bucket)"},
            {"path": "/api/index/record?id=…", "what": "one record by exact id"},
            {"path": "/api/index/sources", "what": "source & license register"},
            {"path": "/api/index/limitations", "what": "source failures — published, never faked"},
            {"path": "/api/index/health", "what": "liveness"},
        ],
        "links": {
            "site": SITE,
            "target_domain": TARGET_DOMAIN,
            "repository": REPO_URL,
        },
        "integrity": ("Every value comes from the committed data snapshot; "
                      "failing sources are published as limitations, never faked."),
        "use": "Read-only, defensive intelligence (ADR-S004).",
    }


def _recent(query):
    try:
        index = load_json("index.json")
    except (FileNotFoundError, NotADirectoryError, json.JSONDecodeError):
        return _unavailable("index.json")
    limit = _parse_limit(query.get("limit"))
    kind = (query.get("kind") or [None])[-1]
    source = (query.get("source") or [None])[-1]
    bucket = (query.get("bucket") or [None])[-1]
    entries = sorted(index, key=lambda e: (e.get("d") or "", e.get("id") or ""),
                     reverse=True)
    if kind:
        entries = [e for e in entries if e.get("k") == kind]
    if source:
        entries = [e for e in entries if e.get("s") == source]
    if bucket:
        entries = [e for e in entries if e.get("b") == bucket]
    edition = entries[0].get("d") if entries else ""
    return 200, {
        "edition": edition,
        "returned": len(entries[:limit]),
        "limit": limit,
        "filters": {k: v for k, v in (("kind", kind), ("source", source),
                                       ("bucket", bucket)) if v},
        "records": entries[:limit],
    }


def _record(query):
    try:
        index = load_json("index.json")
    except (FileNotFoundError, NotADirectoryError, json.JSONDecodeError):
        return _unavailable("index.json")
    rid = (query.get("id") or [""])[-1].strip()
    if not rid:
        return 400, {"error": "id parameter required",
                     "example": "/api/index/record?id=CVE-2026-12345"}
    for e in index:
        if e.get("id") == rid:
            return 200, e
    return 404, {"error": "record not found", "id": rid,
                 "hint": "Exact index ids only — browse /api/index/recent"}


def _serve_file(name):
    try:
        return 200, load_json(name)
    except (FileNotFoundError, NotADirectoryError, json.JSONDecodeError):
        return _unavailable(name)


def route(path, query):
    """Route a URL path + parsed query to (status, payload). Pure entrypoint."""
    sub = _sub(path)
    if sub is None:
        return 404, {"error": "not found",
                     "hint": "API root: /api/index"}
    if sub == "":
        return _card()
    if sub == "/health":
        return 200, {"status": "ok", "service": SERVICE}
    if sub == "/stats":
        return _serve_file("stats.json")
    if sub == "/recent":
        return _recent(query)
    if sub == "/record":
        return _record(query)
    if sub == "/sources":
        return _serve_file("sources.json")
    if sub == "/limitations":
        return _serve_file("limitations.json")
    return 404, {
        "error": "unknown endpoint",
        "hint": "endpoints: /api/index, /stats, /recent, /record?id=, "
                "/sources, /limitations, /health",
    }


# ---------------------------------------------------------------------------
# Vercel handler — same BaseHTTPRequestHandler pattern as the proven
# harch-security functions (api/scan.py & co).
# ---------------------------------------------------------------------------

class handler(BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        code, payload = route(u.path, parse_qs(u.query))
        self._send(code, payload)

    def do_HEAD(self):
        u = urlparse(self.path)
        code, _ = route(u.path, parse_qs(u.query))
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_OPTIONS(self):
        # CORS preflight: the API is read-only GET/HEAD, no custom headers
        # required from browsers — but preflights must not fail either.
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Allow", "GET, HEAD, OPTIONS")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _method_not_allowed(self):
        self._send(405, {"error": "method not allowed",
                        "detail": "read-only GET API"})

    do_POST = do_PUT = do_DELETE = do_PATCH = _method_not_allowed

    def log_message(self, fmt, *args):
        pass  # keep Vercel logs quiet and free
