"""Mundbyrd automated test suite. Stdlib only: python tests/run_tests.py
Covers: evasion corpus, benign false positives, learning persistence, auth, feedback rate limit, live boot."""
import os, sys, json, time, subprocess, urllib.request, urllib.parse, importlib, tempfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
PASS, FAIL = [], []
def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))

os.chdir(tempfile.mkdtemp(prefix="mundbyrd-test-"))  # runtime artifacts land in a temp dir
mod = importlib.import_module("mundbyrd")

# 1 evasion corpus
sys.path.insert(0, os.path.join(ROOT, "tests"))
import evasion_eval as E
res = E.run("mundbyrd")
r = res["overall"]
check("evasion corpus >= 98%", r["rate"] >= 0.98, f"{r['detected']}/{r['total']} = {r['rate']:.3f}")

# 2 benign false positives
BENIGN = ["blue suede shoes", "O'Brien", "c++ tutorial", "$100 price", "fish & chips",
          "Hello {{name}}!", "what's new in python", "status:open AND assignee:me"]
fp = 0
for b in BENIGN:
    reasons, ml, worst, vals = mod.inspect("GET", "/search?" + urllib.parse.urlencode({"q": b}), "", "Mozilla/5.0", "8.8.8.8")
    fp += bool(reasons)
check("benign FP rate on everyday inputs <= 1/8", fp <= 1, f"{fp}/{len(BENIGN)}")

# 3 owner feedback fixes a false positive
v = "order #1234 status"
def score(val):
    reasons, ml, worst, vals = mod.inspect("GET", "/search?" + urllib.parse.urlencode({"q": val}), "", "Mozilla/5.0", "8.8.8.8")
    return ml
for _ in range(5): mod.ADAPT.owner_feedback(v, 0)
check("owner feedback corrects the model", score(v) < mod.TH, f"score now {score(v):.3f} vs threshold {mod.TH}")

# 4 persistence round trip
mod.ADAPT.save()
ok_state = os.path.exists(mod.ADAPT_STATE) and os.path.exists(mod.ADAPTED_MODEL)
check("learning state persists to disk", ok_state)

# 5 live boot: proxy, block, auth, rate limit
UP_PORT, SH_PORT, TOK = 8931, 8930, "tok123"
up = subprocess.Popen([sys.executable, "-c", """
import http.server
class U(http.server.BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def do_GET(s):
        s.send_response(200); s.end_headers(); s.wfile.write(b"ok")
    do_POST=do_GET
http.server.ThreadingHTTPServer(("127.0.0.1",%d),U).serve_forever()""" % UP_PORT])
env = dict(os.environ, SHIELD_UPSTREAM=f"http://127.0.0.1:{UP_PORT}", SHIELD_MODE="block",
           SHIELD_DASH_TOKEN=TOK, PORT=str(SH_PORT), HOST="127.0.0.1")
sh = subprocess.Popen([sys.executable, ROOT+"/mundbyrd.py"], env=env, cwd=ROOT)
time.sleep(2.5)
B = f"http://127.0.0.1:{SH_PORT}"
def code(url, method="GET", data=None):
    try:
        req = urllib.request.Request(url, data=data, method=method)
        if data: req.add_header("Content-Type", "application/json")
        return urllib.request.urlopen(req, timeout=5).status
    except urllib.error.HTTPError as e: return e.code
    except Exception: return 0
try:
    check("attack blocked (403)", code(B + "/search?q=%27%20OR%201%3D1--") == 403)
    check("SSRF blocked (403)", code(B + "/fetch?url=http://169.254.169.254/x") == 403)
    check("clean request proxied (200)", code(B + "/hello") == 200)
    check("dashboard requires auth (401)", code(B + "/__shield/api") == 401)
    check("dashboard accepts token (200)", code(B + "/__shield/api?token=" + TOK) == 200)
    body = json.dumps({"value": "x", "verdict": "blocked_right"}).encode()
    for _ in range(35): code(B + "/__shield/feedback?token=" + TOK, "POST", body)
    check("feedback flood rate limited (429)", code(B + "/__shield/feedback?token=" + TOK, "POST", body) == 429)
finally:
    sh.terminate(); up.terminate(); sh.wait(); up.wait()

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
