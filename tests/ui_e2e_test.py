# FinShield end-to-end browser test (Milestone 37): landing page, customer
# portal and staff console, desktop and mobile, against a live API.
#
#   pip install playwright && python -m playwright install chromium
#   (serve web/ on http://127.0.0.1:5500 first, e.g. python -m http.server 5500)
#   python tests/ui_e2e_test.py --server build/finshield_api --bootstrap build/finshield_admin_bootstrap
#
# Needs FINSHIELD_DB_PASSWORD (and the other FINSHIELD_DB_* variables if not default).
import argparse, json, os, random, subprocess, time, urllib.request, sys
from playwright.sync_api import sync_playwright
args = argparse.ArgumentParser()
args.add_argument("--server", required=True)
args.add_argument("--bootstrap", required=True)
args.add_argument("--chrome", default=None, help="optional path to a Chrome binary")
args = args.parse_args()
n = random.randint(10**5, 10**6); PW = "FinShield-UiTest#2026"; BASE = "http://127.0.0.1:5500/"; API = "http://127.0.0.1:8080"
ENV = dict(os.environ, FINSHIELD_MARKET_SIMULATION="1", FINSHIELD_SURVEILLANCE_SCAN="off", FINSHIELD_INVESTOR_SCHEDULER="off")
errors, results = [], []
def check(ok, name, extra=""):
    results.append((bool(ok), name)); print(("PASS " if ok else "FAIL ") + name + (f"  [{extra}]" if extra and not ok else ""))
def call(method, path, body=None, token=None):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body is not None else None, method=method, headers={"Content-Type": "application/json"})
    if token: req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b"{}")
def user(tag):
    email = f"{tag}{n}@example.com"
    call("POST", "/api/auth/register", {"username": f"{tag}{n}", "email": email, "password": PW})
    return email, call("POST", "/api/auth/login", {"email": email, "password": PW})[1]["sessionToken"]
api = subprocess.Popen([args.server], env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
time.sleep(3)
try:
    cEmail, cTok = user("asha"); adEmail, adTok = user("staff"); pEmail, pTok = user("payee")
    call("POST", "/api/accounts", {"upiId": f"asha{n}@finbank", "fullName": "Asha Rao"}, cTok); call("POST", "/api/accounts/me/pin", {"newPin": "482916"}, cTok)
    call("POST", "/api/accounts", {"upiId": f"payee{n}@finbank", "fullName": "Kabir Mehta"}, pTok)
    call("POST", "/api/trading/funds", {"direction": "add", "amountPaise": "500000", "upiPin": "482916"}, cTok)
    call("POST", "/api/trading/orders", {"symbol": "ITC", "side": "buy", "orderType": "market", "quantity": "5"}, cTok)
    subprocess.run([args.bootstrap, "promote", adEmail, "--confirm"], env=ENV, check=True, capture_output=True)
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path=args.chrome) if args.chrome else p.chromium.launch()
        def new_page(ctx):
            pg = ctx.new_page()
            pg.on("pageerror", lambda e: errors.append(f"{pg.url}: {e}"))
            pg.on("dialog", lambda d: d.accept())
            return pg
        # ---------------- Landing ----------------
        ctx = b.new_context(viewport={"width": 1440, "height": 900})
        pg = new_page(ctx)
        pg.goto(BASE + "index.html"); pg.wait_for_timeout(3000)
        check(pg.locator("#tickerTrack .ticker-item").count() >= 174, "landing ticker shows every stock (twice for the loop)", pg.locator("#tickerTrack .ticker-item").count())
        check(pg.locator("#boardList li").count() == 7, "landing board shows 7 top movers")
        check(int(pg.text_content("#heroStockCount")) >= 87, "hero stock count from the public API")
        check("LIVE" in pg.text_content("#tickerStatus"), "ticker says live")
        pg.locator("#security").scroll_into_view_if_needed(); pg.wait_for_timeout(2200)
        counts = [pg.locator(".stat strong").nth(i).text_content() for i in range(4)]
        check(counts == ["11", "8", "3", "100%"], "security counters animate to their values", counts)
        pg.click(".showcase-tab[data-shot=markets]"); pg.wait_for_timeout(1200)
        check(pg.get_attribute("#showcaseImage", "src").endswith("markets.webp") and pg.evaluate("document.getElementById('showcaseImage').naturalWidth") > 0, "showcase tab swaps in the markets screenshot")
        check(pg.evaluate("document.getElementById('siteNav').classList.contains('scrolled')"), "nav turns solid on scroll")
        broken = pg.evaluate("[...document.images].filter(i => i.complete && i.naturalWidth === 0).map(i => i.src)")
        check(not broken, "no broken images on the landing page", broken)
        pg.click(".site-actions a.btn-gold"); pg.wait_for_load_state(); pg.wait_for_timeout(600)
        check("app.html" in pg.url and pg.is_visible("#registerForm"), "'Open an account' lands on the sign-up form")
        # ---------------- Wrong portal checks ----------------
        pg.goto(BASE + "admin.html"); pg.fill("#loginEmail", cEmail); pg.fill("#loginPassword", PW); pg.click("#loginSubmit"); pg.wait_for_timeout(1500)
        check(pg.is_hidden("#appShell") and pg.is_visible("#wrongPortalLink"), "customer cannot enter the operations console")
        check(not pg.evaluate("localStorage.getItem('finshield.staffSession')"), "rejected staff sign-in leaves no session")
        pg.goto(BASE + "app.html"); pg.fill("#loginEmail", adEmail); pg.fill("#loginPassword", PW); pg.click("#loginSubmit"); pg.wait_for_timeout(1500)
        check(pg.is_hidden("#appShell") and pg.is_visible("#wrongPortalLink"), "staff are sent to the console, not the customer portal")
        # ---------------- Customer portal ----------------
        pg.goto(BASE + "app.html"); pg.fill("#loginEmail", cEmail); pg.fill("#loginPassword", PW); pg.click("#loginSubmit")
        pg.wait_for_selector("#appShell:not(.is-hidden)"); pg.wait_for_timeout(2500)
        check(pg.text_content("#homeGreeting").endswith("Asha"), "home greets by first name", pg.text_content("#homeGreeting"))
        check("₹" in pg.text_content("#homeBalance") and pg.locator("#homeMovers li").count() >= 1, "home shows balance and movers")
        check(pg.locator("[data-view-section]:not(.view-hidden)").count() == 1, "only one view visible at a time")
        pg.click(".sidebar [data-view=payments]"); pg.wait_for_timeout(1500)
        check("#payments" in pg.url and pg.text_content("#pageTitle") == "Payments", "sidebar routes to Payments with hash")
        pg.fill("#payeeUpiId", f"payee{n}@finbank"); pg.click("#verifyPayeeButton"); pg.wait_for_timeout(1200)
        check("Kabir" in (pg.text_content("#payeeName") or ""), "payee name verified before paying", pg.text_content("#payeeName"))
        pg.fill("#paymentAmount", "150"); pg.fill("#paymentPin", "482916"); pg.click("#payButton"); pg.wait_for_timeout(2000)
        fb = pg.text_content("#paymentFeedback") or ""
        check(pg.locator("#paymentHistory li", has_text="Kabir").count() >= 1, "UI payment appears in history", fb)
        pg.reload(); pg.wait_for_selector("#appShell:not(.is-hidden)"); pg.wait_for_timeout(1500)
        check(pg.text_content("#pageTitle") == "Payments", "reload restores the session and the current view")
        pg.goto(BASE + "app.html#safety"); pg.wait_for_timeout(1500)
        pg.fill("#scamMessage", "Dear customer your KYC expired, update now at http://sbi-kyc-update.xyz or account blocked today"); pg.click("#scamCheckButton"); pg.wait_for_timeout(1500)
        check(pg.is_visible("#scamResult") and len(pg.text_content("#scamVerdict") or "") > 0, "scam check gives a verdict", pg.text_content("#scamVerdict"))
        pg.click(".sidebar [data-view=markets]"); pg.wait_for_timeout(2500)
        check(pg.locator("#instrumentList tr, #instrumentBody tr, .instrument-row").count() > 10 or pg.locator("table tbody tr").count() > 10, "markets view lists instruments")
        pg.click(".sidebar [data-view=investments]"); pg.wait_for_timeout(1500)
        itc = call("GET", "/api/market/instruments/ITC", token=cTok)[1]; low = int(itc["bandLowerPaise"]) // 100 + 5
        pg.fill("#gttSymbol", "itc"); pg.fill("#gttQuantity", "1"); pg.fill("#gttTrigger", str(low)); pg.fill("#gttLimit", str(low))
        pg.click("#gttForm button[type=submit]"); pg.wait_for_timeout(1500)
        check(pg.locator("#gttBody tr", has_text="ITC").count() >= 1, "GTT created from the investments view", pg.text_content("#investorFeedback"))
        pg.click("#investorTabs .tab-button[data-tab=sipPane]"); pg.wait_for_timeout(500)
        pg.fill("#sipSymbol", "itc"); pg.fill("#sipAmount", "1000"); pg.click("#sipForm button[type=submit]"); pg.wait_for_timeout(1500)
        check(pg.locator("#sipBody tr", has_text="ITC").count() >= 1, "SIP started", pg.text_content("#investorFeedback"))
        pg.click("#investorTabs .tab-button[data-tab=taxPane]"); pg.wait_for_timeout(1200)
        check(len(pg.text_content("#taxEstimate") or "") > 0, "tax P&L loads")
        # ---------------- Staff console in the same browser ----------------
        ap = new_page(ctx)
        ap.goto(BASE + "admin.html"); ap.fill("#loginEmail", adEmail); ap.fill("#loginPassword", PW); ap.click("#loginSubmit")
        ap.wait_for_selector("#appShell:not(.is-hidden)"); ap.wait_for_timeout(2500)
        check(ap.text_content("#userRoleBadge").strip() == "OPERATIONS", "staff badge shown")
        pg.reload(); pg.wait_for_timeout(1500)
        check(pg.is_visible("#appShell"), "customer session survives a staff sign-in in the same browser")
        ap.click(".sidebar [data-view=watch]"); ap.wait_for_timeout(1500)
        check(ap.locator("#marketWatchBody tr").count() >= 87, "market watch lists every stock")
        ap.click(".sidebar [data-view=fraud]"); ap.wait_for_timeout(1500)
        check(ap.text_content("#pageTitle") == "Fraud monitoring", "fraud monitoring view opens")
        ap.click(".sidebar [data-view=surveillance]"); ap.wait_for_timeout(1000)
        ap.click("#surveillanceScanButton"); ap.wait_for_timeout(2000)
        check(len(ap.text_content("#surveillanceFeedback") or "") > 0, "surveillance scan runs", ap.text_content("#surveillanceFeedback"))
        ap.click(".sidebar [data-view=controls]"); ap.wait_for_timeout(1000)
        ap.fill("#haltSymbol", "WIPRO"); ap.fill("#haltReason", "UI test halt"); ap.click("#haltForm button:has-text('Halt')"); ap.wait_for_timeout(1500)
        check(ap.locator("#haltedList", has_text="WIPRO").count() == 1, "staff can halt a stock", ap.text_content("#surveillanceFeedback"))
        ap.fill("#haltSymbol", "WIPRO"); ap.click("#haltForm button:has-text('Resume')"); ap.wait_for_timeout(1500)
        check(ap.locator("#haltedList", has_text="WIPRO").count() == 0, "staff can resume it")
        ap.click(".sidebar [data-view=corporate]"); ap.wait_for_timeout(1000)
        ap.fill("#corporateSymbol", "itc"); ap.fill("#corporateDividend", "6.5"); ap.fill("#corporateNotes", f"UI dividend {n}")
        ap.click("#corporateForm button[type=submit]"); ap.wait_for_timeout(1500)
        check(ap.locator("#corporateList li", has_text="ITC").count() >= 1 and "nnounced" in (ap.text_content("#surveillanceFeedback") or ""), "corporate action announced", (ap.text_content("#surveillanceFeedback"), ap.locator("#corporateList").inner_text()[:300]))
        ap.click("#logoutButton"); ap.wait_for_timeout(1000)
        check(ap.is_visible("#loginForm"), "staff sign-out returns to the staff sign-in")
        pg.reload(); pg.wait_for_timeout(1500)
        check(pg.is_visible("#appShell"), "staff sign-out leaves the customer signed in")
        # ---------------- Mobile ----------------
        mctx = b.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
        m = new_page(mctx)
        m.goto(BASE + "index.html"); m.wait_for_timeout(1500)
        m.click("#navMenu"); m.wait_for_timeout(400)
        check(m.is_visible("#siteLinks a[href='#security']"), "mobile landing menu opens")
        check(m.evaluate("document.documentElement.scrollWidth") <= 392, "landing has no horizontal scroll on mobile", m.evaluate("document.documentElement.scrollWidth"))
        m.goto(BASE + "app.html"); m.fill("#loginEmail", cEmail); m.fill("#loginPassword", PW); m.click("#loginSubmit")
        m.wait_for_selector("#appShell:not(.is-hidden)"); m.wait_for_timeout(2000)
        check(not m.is_visible(".sidebar .nav-item[data-view=markets]") or m.evaluate("document.querySelector('.sidebar').getBoundingClientRect().right") <= 0, "mobile sidebar is hidden by default")
        m.click("#menuToggle"); m.wait_for_timeout(500)
        m.click(".sidebar [data-view=markets]"); m.wait_for_timeout(1500)
        check(m.text_content("#pageTitle") == "Markets" and "menu-open" not in m.evaluate("document.body.className"), "mobile menu navigates and closes")
        check(m.evaluate("document.documentElement.scrollWidth") <= 392, "portal has no horizontal scroll on mobile", m.evaluate("document.documentElement.scrollWidth"))
        b.close()
finally:
    api.terminate()
check(not errors, "no JavaScript errors", errors[:5])
passed = sum(ok for ok, _ in results)
print(f"\n{passed}/{len(results)} passed")
sys.exit(0 if passed == len(results) else 1)
