"""E7: GET /dashboard in a real browser (Playwright / Chromium).  Black-box against the spec's testid table."""
import json
import os
import pathlib
import re
from urllib.parse import urlparse

import httpx
import pytest

from lib import *

pw = pytest.importorskip("playwright.sync_api")
SHOTS = pathlib.Path(os.environ.get("SHOT_DIR", pathlib.Path(__file__).parent / "screenshots"))
VIEWPORTS = {"mobile": {"width": 390, "height": 844}, "desktop": {"width": 1440, "height": 900}}


def seed():
    """60+ exposures over four ecosystems, with exploited, overdue and plain open ones"""
    deps = [{"deployment_id": f"d{i}", "team_id": "t1", "criticality": 1 + i % 5, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(1, 5)]
    w = World(default_reset(deps, teams=("t1",)))
    spec = {"plain": ("1.0.0", "2.0.0"), "wren": ("1.0.0-rc.1", "1.0.0"), "heron": ("1.0", "2.0rc1"),
            "crane": ("1.0~rc1", "1.0")}
    for eco, (lo, hi) in spec.items():
        for pkg in ("libz", "libq"):
            for v in (lo, hi):
                expect(w.release(pkg, v, 0, eco=eco), 201)
    n = 0
    for eco, (lo, hi) in spec.items():
        for pkg in ("libz", "libq"):
            for k in range(8):
                n += 1
                sev = 95 if k == 0 else 50
                expect(w.advise(f"A{n:03d}", pkg=pkg, eco=eco, ranges=[{"introduced": None, "fixed": hi}], sev=sev,
                                day=0), 201)
    for d in ("d1", "d2", "d3", "d4"):
        pk = {(eco, pkg): spec[eco][0] for eco in spec for pkg in ("libz", "libq")}
        expect(w.scan(d, pk), 200)
    expect(w.flag("A002", 0), 200)
    expect(w.flag("A020", 0), 200)
    expect(w.release("late", "1.0.0", 9), 201)           # day 9: the severity-95 advisories (fix_by 7) are overdue
    return w


@pytest.fixture(scope="module")
def browser():
    with pw.sync_playwright() as p:
        try:
            b = p.chromium.launch()
        except Exception as ex:  # noqa: BLE001
            pytest.skip(f"no browser available: {ex}")
        yield b
        b.close()


@pytest.fixture
def world():
    return seed()


def new_page(browser, vp, hosts):
    ctx = browser.new_context(viewport=VIEWPORTS[vp])
    page = ctx.new_page()
    seen = []

    def route(r):
        host = urlparse(r.request.url).netloc
        seen.append(r.request.url)
        if host != urlparse(BASE).netloc and not r.request.url.startswith(("data:", "about:")):
            hosts.append(r.request.url)
            return r.abort()
        r.continue_()
    page.route("**/*", route)
    return ctx, page


def tid(page, t):
    return page.locator(f'[data-testid="{t}"]')


def visible_fleet(page):
    return page.locator('[data-testid^="summary-"]:visible, [data-testid^="exposure-"]:visible').count()


def api_rows(w, eco=""):
    out = []
    after = None
    r = w.ops.get("/exposures", params={"limit": 50, **({"ecosystem": eco} if eco else {})})
    return r.json()["exposures"]


def check_rows(page, rows):
    box = tid(page, "exposures")
    kids = box.locator(":scope > *")
    want = [f"exposure-{r['deployment_id']}/{r['advisory_id']}" for r in rows]
    got = [kids.nth(i).get_attribute("data-testid") for i in range(kids.count())]
    assert got == want, (got[:5], want[:5])
    for r in rows:
        base = f"exposure-{r['deployment_id']}/{r['advisory_id']}"
        assert tid(page, base + "-package").inner_text().strip() == f"{r['ecosystem']} {r['package']}"
        assert tid(page, base + "-version").inner_text().strip() == r["version"]
        assert tid(page, base + "-due").inner_text().strip() == str(r["fix_by"])
        state = "exploited" if r["exploited"] else "overdue" if r["overdue"] else "open"
        assert tid(page, base + "-state").inner_text().strip() == state, (base, state)


def open_fleet(page, who=OPS):
    tid(page, "dashboard-token").fill(who)
    tid(page, "dashboard-open").click()


@pytest.mark.parametrize("vp", ["mobile", "desktop"])
def test_dashboard_full_flow(browser, world, vp):
    w = world
    external = []
    ctx, page = new_page(browser, vp, external)
    try:
        r = httpx.get(f"{BASE}/dashboard", timeout=5)          # no token needed
        assert r.status_code == 200 and "text/html" in r.headers["content-type"]
        page.goto(f"{BASE}/dashboard")
        assert tid(page, "dashboard-token").is_visible() and tid(page, "dashboard-open").is_visible()
        assert tid(page, "dashboard-refresh").count() == 1
        assert tid(page, "exposures-ecosystem").count() == 1
        # before a successful open: no fleet, no error
        assert visible_fleet(page) == 0
        assert not tid(page, "dashboard-error").is_visible()
        page.screenshot(path=str(SHOTS / f"{vp}-initial.png"), full_page=True)

        # wrong tokens: an error, and nothing of the fleet
        for bad in (FEED, SCAN, TEAM_TOK["t1"], "nonsense", ""):
            open_fleet(page, bad)
            page.wait_for_timeout(400)
            err = tid(page, "dashboard-error")
            assert err.is_visible() and err.inner_text().strip(), bad
            assert visible_fleet(page) == 0, bad
            html = page.content()
            assert "d1/A001" not in page.inner_text("body") and "libz" not in page.inner_text("body"), bad
        page.screenshot(path=str(SHOTS / f"{vp}-error.png"), full_page=True)

        # an injection attempt typed as a token neither runs nor breaks the page
        page.on("dialog", lambda d: (_ for _ in ()).throw(AssertionError("dialog opened")) or d.dismiss())
        open_fleet(page, '"><img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>')
        page.wait_for_timeout(300)
        assert page.evaluate("window.__pwned") is None
        assert tid(page, "dashboard-error").is_visible()

        # the right token
        open_fleet(page, OPS)
        tid(page, "summary-day").wait_for(state="visible", timeout=5000)
        assert not tid(page, "dashboard-error").is_visible()
        s = w.summary()
        for k, t in (("day", "summary-day"), ("open_exposures", "summary-open-exposures"), ("overdue", "summary-overdue"),
                     ("exploited_open", "summary-exploited-open"), ("risk", "summary-risk")):
            txt = tid(page, t).inner_text().strip()
            assert re.fullmatch(r"[0-9]+", txt) and int(txt) == s[k], (t, txt, s[k])
        assert s["overdue"] > 0 and s["exploited_open"] > 0
        check_rows(page, api_rows(w))
        assert tid(page, "exposures").locator(":scope > *").count() == 50 and s["open_exposures"] > 50
        page.screenshot(path=str(SHOTS / f"{vp}-fleet.png"), full_page=True)

        # the ecosystem select
        sel = tid(page, "exposures-ecosystem")
        opts = sel.locator("option")
        assert [opts.nth(i).get_attribute("value") for i in range(opts.count())] == ["", "plain", "wren", "heron", "crane"]
        for eco in ("heron", "crane", "wren", "plain", ""):
            sel.select_option(eco)
            page.wait_for_timeout(300)
            check_rows(page, api_rows(w, eco))
            if eco:
                assert all(a.startswith(eco + " ") for a in
                           [tid(page, f"exposure-{r['deployment_id']}/{r['advisory_id']}-package").inner_text().strip()
                            for r in api_rows(w, eco)])
        sel.select_option("heron")
        page.wait_for_timeout(300)
        page.screenshot(path=str(SHOTS / f"{vp}-heron.png"), full_page=True)

        # refresh keeps token and filter, and reads the fleet again
        expect(w.advise("ANEW", pkg="libz", eco="heron", ranges=[{"introduced": None, "fixed": "2.0rc1"}], sev=95, day=9), 201)
        tid(page, "dashboard-refresh").click()
        page.wait_for_timeout(500)
        assert tid(page, "dashboard-token").input_value() == OPS
        assert sel.input_value() == "heron"
        s2 = w.summary()
        assert s2["open_exposures"] == s["open_exposures"] + 4 and int(tid(page, "summary-open-exposures").inner_text()) == s2["open_exposures"]
        check_rows(page, api_rows(w, "heron"))
        assert tid(page, "exposure-d1/ANEW").count() == 1

        # nothing was fetched from another host
        assert external == [], external
        # layout: no horizontal scroll of the page at the narrow width
        if vp == "mobile":
            over = page.evaluate("document.documentElement.scrollWidth - window.innerWidth")
            assert over <= 2, f"horizontal overflow {over}px"
    finally:
        ctx.close()


def test_dashboard_error_then_recovery_and_reload(browser, world):
    ctx, page = new_page(browser, "desktop", [])
    try:
        page.goto(f"{BASE}/dashboard")
        open_fleet(page, "wrong")
        page.wait_for_timeout(300)
        assert tid(page, "dashboard-error").is_visible() and visible_fleet(page) == 0
        open_fleet(page, OPS)
        tid(page, "summary-day").wait_for(state="visible", timeout=5000)
        assert not tid(page, "dashboard-error").is_visible()
        # a failing refresh (token changed) removes the fleet again
        tid(page, "dashboard-token").fill("wrong")
        tid(page, "dashboard-refresh").click()
        page.wait_for_timeout(400)
        assert tid(page, "dashboard-error").is_visible() and visible_fleet(page) == 0
        # a reload starts from nothing
        page.reload()
        assert visible_fleet(page) == 0 and not tid(page, "dashboard-error").is_visible()
    finally:
        ctx.close()


def test_dashboard_empty_fleet_and_no_js_errors(browser):
    w = World()
    errs = []
    ctx, page = new_page(browser, "desktop", [])
    page.on("pageerror", lambda e: errs.append(str(e)))
    try:
        page.goto(f"{BASE}/dashboard")
        open_fleet(page, OPS)
        tid(page, "summary-day").wait_for(state="visible", timeout=5000)
        assert [tid(page, t).inner_text().strip() for t in ("summary-day", "summary-open-exposures", "summary-overdue",
                                                             "summary-exploited-open", "summary-risk")] == ["0"] * 5
        assert tid(page, "exposures").locator(":scope > *").count() == 0
        assert errs == []
    finally:
        ctx.close()
