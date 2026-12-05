"""Site build integrity — pages, links, feeds, counts consistency."""
import glob
import json
import os
import re
import shutil
import sys
import xml.etree.ElementTree as ET

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "site"))
sys.path.insert(0, os.path.join(REPO, "pipeline"))


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """Build the real site into a temp dir (from the real committed data)."""
    if not glob.glob(os.path.join(REPO, "data", "records", "*.json")):
        pytest.skip("no data snapshot yet — run the pipeline first")
    tmp = tmp_path_factory.mktemp("dist")
    import build
    orig_out = build.OUT
    build.OUT = str(tmp)
    try:
        build.main()
    finally:
        build.OUT = orig_out
    return str(tmp)


def test_pages_exist(built):
    for page in ["index.html", "vulnerabilities/index.html",
                 "advisories/index.html", "observatory/index.html",
                 "reports/index.html", "publications/index.html",
                 "sources/index.html", "methodology/index.html",
                 "about/index.html", "search/index.html", "404.html",
                 "feed.xml", "sitemap.xml", "robots.txt",
                 "assets/main.css", "assets/app.js", "assets/favicon.svg"]:
        assert os.path.exists(os.path.join(built, page)), page
    assert glob.glob(os.path.join(built, "assets", "fonts", "*.woff2"))


def test_no_placeholder_markers(built):
    for p in glob.glob(os.path.join(built, "**", "*.html"), recursive=True):
        text = open(p, encoding="utf-8").read()
        for marker in ("TODO", "XXX", "lorem", "undefined", "NaN"):
            assert marker not in text, f"{p}: contains {marker}"


def test_internal_links_resolve(built):
    pages = glob.glob(os.path.join(built, "**", "*.html"), recursive=True)
    missing = []
    for p in pages:
        text = open(p, encoding="utf-8").read()
        for href in re.findall(r'href="(/[^"]*)"', text):
            if href.startswith("//"):
                continue
            target = os.path.join(built, href.lstrip("/"))
            if not (os.path.exists(target)
                    or os.path.exists(os.path.join(target, "index.html"))
                    or os.path.exists(target + ".html")):
                missing.append(f"{os.path.relpath(p, built)} -> {href}")
    assert not missing, missing[:10]


def test_sitemap_and_feed_wellformed(built):
    ET.parse(os.path.join(built, "sitemap.xml"))
    ET.parse(os.path.join(built, "feed.xml"))


def test_counts_consistent_with_data(built):
    stats = json.load(open(os.path.join(REPO, "data", "stats.json"),
                           encoding="utf-8"))
    home = open(os.path.join(built, "index.html"), encoding="utf-8").read()
    # total appears in the hero stat row (v = value cell)
    assert f'<div class="v">{stats["total"]}<' in home
    assert "Daily" in home and "06:30 UTC" in home  # cadence meta, no dup stats
    idx = json.loads(open(os.path.join(built, "search", "index.html"),
                          encoding="utf-8").read()
                     .split('id="sentinel-index">')[1].split("</script>")[0])
    assert len(idx) == stats["total"]


def test_vulnerability_detail_pages_complete(built):
    """Every vulnerability record has a detail page — no 404 from search."""
    recs = []
    for p in glob.glob(os.path.join(REPO, "data", "records", "*.json")):
        recs.append(json.load(open(p, encoding="utf-8")))
    vulns = sorted([r for r in recs if r["rtype"] == "vulnerability"],
                   key=lambda r: -r["priority"])
    expected = len(vulns)
    found = len(glob.glob(os.path.join(built, "vulnerabilities", "CVE-*")))
    assert found == expected


def test_methodology_mentions_limitations(built):
    meth = open(os.path.join(built, "methodology", "index.html"),
                encoding="utf-8").read()
    assert "four levels" in meth or "source-confirmed" in meth
    lim = json.load(open(os.path.join(REPO, "data", "limitations.json"),
                         encoding="utf-8")) if os.path.exists(
        os.path.join(REPO, "data", "limitations.json")) else {"limitations": []}
    for l in lim.get("limitations", []):
        assert l[:40] in meth  # every limitation is shown honestly


def test_base_path_build(tmp_path, monkeypatch):
    """A subpath deployment (GitHub Pages) prefixes every internal URL."""
    if not glob.glob(os.path.join(REPO, "data", "records", "*.json")):
        pytest.skip("no data snapshot yet — run the pipeline first")
    import build
    monkeypatch.setattr(build, "BASE", "/harch-sentinel")
    monkeypatch.setattr(build, "ORIGIN",
                        "https://harchcorp.github.io/harch-sentinel")
    monkeypatch.setattr(build, "OUT", str(tmp_path))
    build.main()

    home = open(os.path.join(tmp_path, "index.html"), encoding="utf-8").read()
    assert 'href="/harch-sentinel/vulnerabilities/"' in home
    assert 'href="/harch-sentinel/assets/main.css"' in home
    assert 'href="/assets/' not in home          # no un-prefixed asset link
    assert 'src="/harch-sentinel/assets/app.js"' in home

    advis = open(os.path.join(tmp_path, "advisories", "index.html"),
                 encoding="utf-8").read()
    assert 'href="/harch-sentinel/advisories/"' in advis

    page404 = open(os.path.join(tmp_path, "404.html"), encoding="utf-8").read()
    assert 'href="/harch-sentinel/"' in page404

    css = open(os.path.join(tmp_path, "assets", "main.css"), encoding="utf-8").read()
    assert "url('/harch-sentinel/assets/fonts/" in css

    sitemap = open(os.path.join(tmp_path, "sitemap.xml"), encoding="utf-8").read()
    assert "https://harchcorp.github.io/harch-sentinel/vulnerabilities/" in sitemap

    search = open(os.path.join(tmp_path, "search", "index.html"),
                  encoding="utf-8").read()
    assert '"u":"/harch-sentinel/' in search or '"u": "/harch-sentinel/' in search


def test_custom_output_dir_argument(tmp_path):
    """`python3 site/build.py public` — the Vercel buildCommand renders the
    same site into public/ (dual-preset deployment, chantier 52)."""
    if not glob.glob(os.path.join(REPO, "data", "records", "*.json")):
        pytest.skip("no data snapshot yet — run the pipeline first")
    import build
    out = str(tmp_path / "public")
    try:
        build.main(out)
        for page in ["index.html", "404.html", "feed.xml", "sitemap.xml",
                     "vulnerabilities/index.html", "assets/main.css"]:
            assert os.path.exists(os.path.join(out, page)), page
    finally:
        build.OUT = os.path.join(REPO, "dist")  # restore the default
