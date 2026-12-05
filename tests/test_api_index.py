"""Tests for the Vercel public status API (api/index.py — chantier 48).

Loads the function module directly from its file (it is not a package)
and exercises route() — the same pure entrypoint the Vercel handler
calls. Runs against the REAL committed snapshot (data/) plus a
missing-data simulation for the 503 honesty path.
"""
import importlib.util
import json
import os

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _load_api():
    spec = importlib.util.spec_from_file_location(
        "sentinel_api_index", os.path.join(REPO, "api", "index.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


api = _load_api()


@pytest.fixture
def real_index():
    with open(os.path.join(REPO, "data", "index.json"), encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- service card

def test_service_card(real_index):
    code, card = api.route("/api/index", {})
    assert code == 200
    assert card["service"] == "Harch Sentinel Public API"
    assert card["status"] == "ok"
    assert card["counts"]["total"] == len(real_index)
    assert sum(card["buckets"].values()) == len(real_index)
    # edition = the most recent record date in the index
    assert card["edition"] == max(e.get("d") or "" for e in real_index)
    assert card["endpoints"] and card["links"]["repository"]


def test_service_card_mount_variants():
    for path in ("/api/index", "/api/index/", "/api"):
        code, card = api.route(path, {})
        assert code == 200, path
        assert card["service"] == "Harch Sentinel Public API"


def test_health():
    code, payload = api.route("/api/index/health", {})
    assert code == 200
    assert payload["status"] == "ok"


# ---------------------------------------------------------------- data endpoints

def test_stats_verbatim():
    with open(os.path.join(REPO, "data", "stats.json"), encoding="utf-8") as f:
        stats = json.load(f)
    code, payload = api.route("/api/index/stats", {})
    assert code == 200
    assert payload == stats


def test_sources_verbatim():
    with open(os.path.join(REPO, "data", "sources.json"), encoding="utf-8") as f:
        sources = json.load(f)
    code, payload = api.route("/api/index/sources", {})
    assert code == 200
    assert payload == sources


def test_limitations_verbatim():
    with open(os.path.join(REPO, "data", "limitations.json"), encoding="utf-8") as f:
        limitations = json.load(f)
    code, payload = api.route("/api/index/limitations", {})
    assert code == 200
    assert payload == limitations


# ---------------------------------------------------------------- recent

def test_recent_default_limit_and_order(real_index):
    code, payload = api.route("/api/index/recent", {})
    assert code == 200
    assert payload["limit"] == 25
    assert payload["returned"] == 25
    dates = [e["d"] for e in payload["records"]]
    assert dates == sorted(dates, reverse=True)


def test_recent_limit_parsing():
    assert api._parse_limit(None) == 25
    assert api._parse_limit([]) == 25
    assert api._parse_limit(["7"]) == 7
    assert api._parse_limit(["0"]) == 25
    assert api._parse_limit(["-3"]) == 25
    assert api._parse_limit(["99999"]) == api.MAX_LIMIT
    assert api._parse_limit(["abc"]) == 25


def test_recent_filters(real_index):
    kinds = {e["k"] for e in real_index}
    for kind in kinds:
        code, payload = api.route("/api/index/recent", {"kind": [kind]})
        assert code == 200
        assert payload["records"], "kind %s returned nothing" % kind
        assert all(e["k"] == kind for e in payload["records"])
    code, payload = api.route("/api/index/recent", {"bucket": ["CRITICAL"]})
    assert code == 200
    assert all(e["b"] == "CRITICAL" for e in payload["records"])
    # an impossible filter returns an honest empty page, not an error
    code, payload = api.route("/api/index/recent", {"kind": ["no-such-kind"]})
    assert code == 200
    assert payload["records"] == []
    assert payload["returned"] == 0


# ---------------------------------------------------------------- record

def test_record_found(real_index):
    target = real_index[0]
    code, payload = api.route("/api/index/record", {"id": [target["id"]]})
    assert code == 200
    assert payload == target


def test_record_not_found():
    code, payload = api.route("/api/index/record", {"id": ["NO-SUCH-ID-9999"]})
    assert code == 404
    assert payload["error"] == "record not found"


def test_record_missing_id():
    code, payload = api.route("/api/index/record", {})
    assert code == 400
    assert "id" in payload["error"]


# ---------------------------------------------------------------- errors

def test_unknown_endpoint():
    code, payload = api.route("/api/index/nope", {})
    assert code == 404
    assert "hint" in payload


def test_unmounted_path():
    code, payload = api.route("/something/else", {})
    assert code == 404


# ------------------------------------------------- data-dir resolution (wall 3)

def test_data_resolution_picks_dir_carrying_snapshot(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    flat = tmp_path / "flat"
    flat.mkdir()
    (flat / "index.json").write_text("[]", encoding="utf-8")
    # the first candidate that actually carries the snapshot wins
    assert api._resolve_data([str(empty), str(flat)]) == str(flat)
    assert api._resolve_data([str(flat), str(empty)]) == str(flat)


def test_data_resolution_defaults_to_repo_layout(tmp_path):
    empty = tmp_path / "nothing"
    empty.mkdir()
    # no candidate valid -> repo-layout default keeps the 503 honesty path
    assert api._resolve_data([str(empty)]) == api.REPO_DATA
    assert os.path.isfile(os.path.join(api.REPO_DATA, "index.json"))


# --------------------------------------- real handler over HTTP: OPTIONS/HEAD/405

def test_handler_methods_over_http():
    import http.server
    import threading
    import urllib.error
    import urllib.request
    srv = http.server.HTTPServer(("127.0.0.1", 0), api.handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d/api/index" % port
    try:
        req = urllib.request.Request(base, method="OPTIONS")
        with urllib.request.urlopen(req, timeout=10) as r:
            assert r.status == 204
            assert r.headers.get("Access-Control-Allow-Origin") == "*"
            assert "OPTIONS" in r.headers.get("Allow", "")
        req = urllib.request.Request(base, method="HEAD")
        with urllib.request.urlopen(req, timeout=10) as r:
            assert r.status == 200
            assert r.headers.get("Access-Control-Allow-Origin") == "*"
            assert r.headers.get("Content-Length") == "0"
        req = urllib.request.Request(base, method="POST")
        try:
            urllib.request.urlopen(req, timeout=10)
            raised = False
        except urllib.error.HTTPError as e:
            raised = True
            assert e.code == 405
        assert raised
    finally:
        srv.shutdown()


# ---------------------------------------------------------------- honesty: no data → 503

def test_missing_data_answers_503(tmp_path, monkeypatch):
    monkeypatch.setattr(api, "DATA", str(tmp_path))
    for path, query in (
        ("/api/index", {}),
        ("/api/index/stats", {}),
        ("/api/index/recent", {}),
        ("/api/index/record", {"id": ["CVE-2026-12345"]}),
        ("/api/index/sources", {}),
        ("/api/index/limitations", {}),
    ):
        code, payload = api.route(path, query)
        assert code == 503, path
        assert "unavailable" in payload["error"]
    # health stays honest without any data — it reports the service, not data
    code, _ = api.route("/api/index/health", {})
    assert code == 200
