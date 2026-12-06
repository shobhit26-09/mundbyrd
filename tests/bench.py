"""Throughput/latency benchmark for the Mundbyrd proxy. Stdlib only: python tests/bench.py
Measures end-to-end latency through the proxy against a local echo upstream, plus model score time."""
import os, sys, json, time, subprocess, urllib.request, urllib.error, tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UP_PORT, SH_PORT = 8941, 8940
N_SEQ, N_PAR, PAR = 100, 200, 10

up = subprocess.Popen([sys.executable, "-c", """
import http.server
class U(http.server.BaseHTTPRequestHandler):
    def log_message(s,*a): pass
    def do_GET(s):
        b=b"ok"
        s.send_response(200); s.send_header("Content-Length","2"); s.end_headers(); s.wfile.write(b)
http.server.ThreadingHTTPServer(("127.0.0.1",%d),U).serve_forever()""" % UP_PORT])
env = dict(os.environ, SHIELD_UPSTREAM=f"http://127.0.0.1:{UP_PORT}", SHIELD_MODE="block",
           PORT=str(SH_PORT), HOST="127.0.0.1")
sh = subprocess.Popen([sys.executable, ROOT+"/mundbyrd.py"], env=env, cwd=ROOT)
time.sleep(2.5)
B = f"http://127.0.0.1:{SH_PORT}"

def one(path):
    t0 = time.perf_counter()
    try:
        urllib.request.urlopen(B + path, timeout=10).read()
    except urllib.error.HTTPError:
        pass
    return (time.perf_counter() - t0) * 1000

def pct(x, p):
    x = sorted(x); return x[min(len(x)-1, int(p*len(x)))]

try:
    one("/hello")  # warm
    seq = [one("/hello") for _ in range(N_SEQ)]
    with ThreadPoolExecutor(max_workers=PAR) as ex:
        t0 = time.perf_counter()
        par = list(ex.map(one, ["/hello"] * N_PAR))
        wall = time.perf_counter() - t0
    atk = [one("/search?q=%27%20OR%201%3D1--") for _ in range(20)]
    print(json.dumps({
        "sequential": {"n": N_SEQ, "p50_ms": round(pct(seq,.5),2), "p95_ms": round(pct(seq,.95),2), "p99_ms": round(pct(seq,.99),2)},
        "parallel":   {"n": N_PAR, "threads": PAR, "p50_ms": round(pct(par,.5),2), "p95_ms": round(pct(par,.95),2),
                       "throughput_rps": round(N_PAR/wall,1)},
        "blocked_attack": {"n": 20, "p50_ms": round(pct(atk,.5),2)},
    }, indent=2))
finally:
    sh.terminate(); up.terminate(); sh.wait(); up.wait()
