"""Reverse proxy that scores each request with our trained model + a small rule layer, blocks live. 127.0.0.1 only."""
import os,pickle,re,json,time,threading,urllib.request,urllib.error,numpy as np
from collections import deque,defaultdict
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qsl
import socket
_ga=socket.getaddrinfo
socket.getaddrinfo=lambda *a,**k:[r for r in _ga(*a,**k) if r[0]==socket.AF_INET]
from sklearn.feature_extraction.text import HashingVectorizer
from feats import dec
from shield_rules import rule_reasons
D=os.path.dirname(os.path.abspath(__file__))
ADAPTED_MODEL=D+"/"+os.environ.get("MODEL_ADAPTED","model_adapted.pkl")
tf,clf=pickle.load(open(D+"/"+os.environ.get("MODEL_PATH","model.pkl"),"rb"))
if os.path.exists(ADAPTED_MODEL):
    try:clf=pickle.load(open(ADAPTED_MODEL,"rb"))
    except Exception:pass  # corrupt adapted model: fall back to the shipped one
hv=HashingVectorizer(analyzer="char",ngram_range=(2,5),n_features=2**20,alternate_sign=False,norm=None)
UPSTREAM=os.environ.get("SHIELD_UPSTREAM","http://127.0.0.1:8781");TH=float(os.environ.get("SHIELD_TH","0.6"))  # 0.6: knee of the measured recall/FPR tradeoff (see README "Operating point")
LOG=deque(maxlen=500);MODE=os.environ.get("SHIELD_MODE","block");EVENTS=open(os.path.join(D,"events.jsonl"),"a");STAT=defaultdict(int);HITS=defaultdict(deque)
MAX_BODY=int(os.environ.get("SHIELD_MAX_BODY","1048576"))  # bodies past 1 MB are truncated for scoring; the proxy forwards the read part
DASH_TOKEN=os.environ.get("SHIELD_DASH_TOKEN","")  # when set, /__shield and /__attention require ?token= or Authorization: Bearer
ALERT_WEBHOOK=os.environ.get("SHIELD_ALERT_WEBHOOK","")  # POST JSON to this URL on blocked attacks and leaks (throttled)
ALERT_MIN=float(os.environ.get("SHIELD_ALERT_MIN_INTERVAL","300"))  # seconds between alerts of the same kind
ALERT_LAST=defaultdict(float)
def alert(kind,payload):
    if not ALERT_WEBHOOK:return
    now=time.time()
    if now-ALERT_LAST[kind]<ALERT_MIN:return
    ALERT_LAST[kind]=now
    def _post():
        try:
            req=urllib.request.Request(ALERT_WEBHOOK,data=json.dumps({"kind":kind,**payload}).encode(),headers={"Content-Type":"application/json"})
            urllib.request.urlopen(req,timeout=5)
        except Exception:pass
    threading.Thread(target=_post,daemon=True).start()
FB_HITS=defaultdict(deque)  # feedback rate limit
def dash_ok(s):
    if not DASH_TOKEN:return True
    tok=""
    q=parse_qsl(urlparse(s.path).query)
    for k,v in q:
        if k=="token":tok=v
    auth=s.headers.get("Authorization","")
    if auth.startswith("Bearer "):tok=auth[7:]
    return bool(tok) and tok==DASH_TOKEN
ADAPT_STATE=D+"/adapt_state.json"

class Adapt:
    """Defensive continual learning: online updates with anti-poisoning gates.
    Auto-learn only from deep-benign traffic (score < -1) from clean IPs, capped per IP.
    Owner feedback always applied at 5x weight. State persists to disk."""
    FLOOR=-1.0; AUTO_CAP=50; SAVE_EVERY=25
    def __init__(s,clf):
        s.clf=clf; s.ip_bad=set(); s.ip_auto=defaultdict(int); s.stats=defaultdict(int); s.lock=threading.Lock(); s.dirty=0
        if os.path.exists(ADAPT_STATE):
            try:
                st=json.load(open(ADAPT_STATE)); s.ip_bad=set(st.get("ip_bad",[]))
                s.ip_auto=defaultdict(int,{k:int(v) for k,v in st.get("ip_auto",{}).items()})
                s.stats=defaultdict(int,{k:int(v) for k,v in st.get("stats",{}).items()})
            except Exception:pass
    def _after_update(s):
        s.dirty+=1
        if s.dirty%s.SAVE_EVERY==0: s.save()
    def save(s):
        try:
            pickle.dump(s.clf,open(ADAPTED_MODEL,"wb"))
            json.dump({"ip_bad":sorted(s.ip_bad),"ip_auto":dict(s.ip_auto),"stats":dict(s.stats)},open(ADAPT_STATE,"w"))
        except Exception:pass
    def observe(s,val,ip,score):
        if score>0: s.ip_bad.add(ip)
    def auto_learn(s,val,ip,score):
        with s.lock:
            if score>=s.FLOOR: s.stats['auto_rej_score']+=1; return
            if ip in s.ip_bad: s.stats['auto_rej_ip']+=1; return
            if s.ip_auto[ip]>=s.AUTO_CAP: s.stats['auto_rej_cap']+=1; return
            s.ip_auto[ip]+=1; s.stats['auto_accepted']+=1
            s.clf.partial_fit(tf.transform(hv.transform([dec(val)])),[0],classes=[0,1],sample_weight=[0.3]); s._after_update()
    def owner_feedback(s,val,label):
        with s.lock:
            s.clf.partial_fit(tf.transform(hv.transform([dec(val)])),[label],classes=[0,1],sample_weight=[5.0])
            s.stats['owner_applied']+=1; s._after_update()
ADAPT=Adapt(clf)

def score_values(vals):
    vals=[v for v in vals if v.strip()]
    if not vals:return 0.0,""
    p=clf.predict_proba(tf.transform(hv.transform(vals)))[:,1];i=int(p.argmax());return float(p[i]),vals[i]
def inspect(method,rawpath,body,ua,ip):
    u=urlparse(rawpath);reasons=[];ml=0.0;worst=""
    pairs=parse_qsl(u.query,keep_blank_values=True)
    b=body.strip()
    if b[:1] in "{[":
        try:
            def flat(o):
                if isinstance(o,dict):
                    for v in o.values():yield from flat(v)
                elif isinstance(o,list):
                    for v in o:yield from flat(v)
                elif isinstance(o,str):yield ("j",o)
            pairs+=list(flat(json.loads(b)))
        except Exception:pairs+=parse_qsl(body,keep_blank_values=True)
    else:pairs+=parse_qsl(body,keep_blank_values=True)
    vals=[dec(v) for _,v in pairs]+[dec(u.query)] if pairs else []
    ml,worst=score_values(vals)
    if ml>=TH:reasons.append(f"model: {ml:.2f} attack-like input")
    reasons+=rule_reasons(dec(rawpath)+" "+" ".join(vals),ua)
    now=time.time();h=HITS[ip];h.append(now)
    while h and now-h[0]>10:h.popleft()
    if len(h)>40:reasons.append("rule: rate limit (>40 req/10s)")
    return reasons,ml,worst,vals
HOP_BY_HOP=set("connection keep-alive proxy-authenticate proxy-authorization te trailers transfer-encoding upgrade host content-length accept-encoding".split())
def fwd_headers(s,has_body):
    """Client headers worth passing upstream: everything except hop-by-hop, framing and spoofable identity headers."""
    h={}
    for k in s.headers:
        lk=k.lower()
        if lk in HOP_BY_HOP or lk.startswith("x-forwarded-") or lk=="x-demo-client":continue
        h[k]=s.headers[k]
    if has_body and "Content-Type" not in h:h["Content-Type"]="application/x-www-form-urlencoded"
    return h
def tail_lines(path,n):
    """Last n lines of a file without reading it whole."""
    with open(path,"rb") as f:
        f.seek(0,2);size=f.tell();data=b""
        while size>0 and data.count(b"\n")<=n:
            step=min(65536,size);size-=step;f.seek(size);data=f.read(step)+data
    return data.decode("utf-8","replace").splitlines()[-n:]

class P(BaseHTTPRequestHandler):
    def log_message(s,*a):pass
    def handle_any(s):
        if s.path.startswith("/__shield") or s.path.startswith("/__attention"):return s.dash()
        n=min(int(s.headers.get("Content-Length",0)),MAX_BODY);body=s.rfile.read(n).decode("utf-8","replace") if n else ""
        ua=s.headers.get("User-Agent","")
        # client identity: first X-Forwarded-For hop when present (only trustworthy when shield sits behind
        # an edge that sets/strips it; client-supplied XFF is spoofable - noted in the report), else peer IP
        ip=s.headers.get("X-Forwarded-For","").split(",")[0].strip() or s.headers.get("X-Demo-Client","") or s.client_address[0]
        user=s.headers.get("X-Demo-User",ip);t0=time.time()
        reasons,ml,worst,vals=inspect(s.command,s.path,body,ua,ip);flagged=bool(reasons);blocked=flagged and MODE=="block"
        LOG.appendleft({"t":time.strftime("%H:%M:%S"),"m":s.command,"path":s.path[:140],"body":body[:80],"score":round(ml,2),"blocked":blocked,"why":"; ".join(reasons),"ms":round((time.time()-t0)*1000,1)})
        STAT["blocked" if blocked else "allowed"]+=1
        if flagged:STAT["flagged"]+=1
        def ev(status,ms,leak):
            e={"ts":time.time(),"client":ip,"user":user,"method":s.command,"path":urlparse(s.path).path,"status":status,"ms":ms,"score":round(ml,3),"flagged":flagged,"blocked":blocked,"reasons":reasons,"leak":leak}
            EVENTS.write(json.dumps(e)+"\n");EVENTS.flush()
            clip=(s.headers.get("X-Forwarded-For","").split(",")[0].strip() or s.client_address[0])
            for v in vals[:5]:
                ADAPT.observe(v,clip,ml)
                ADAPT.auto_learn(v,clip,ml)
        if blocked:
            ev(403,round((time.time()-t0)*1000,1),False)
            alert("attack_blocked",{"client":ip,"method":s.command,"path":s.path[:200],"score":round(ml,3),"reasons":reasons})
            s.send_response(403);s.send_header("Content-Type","text/plain");s.end_headers();s.wfile.write(b"Blocked by shield");return
        req=urllib.request.Request(UPSTREAM+s.path,data=body.encode() if body else None,method=s.command,headers=fwd_headers(s,bool(body)))
        try:r=urllib.request.urlopen(req,timeout=10);code,data,rh=r.status,r.read(),r.headers
        except urllib.error.HTTPError as e:code,data,rh=e.code,e.read(),e.headers
        except Exception as e:
            print('UPSTREAM_ERR',repr(e),flush=True);code,data,rh=502,b'upstream error',{"Content-Type":"text/plain"}
        leak=bool(re.search(rb"FAKE-DEMO-SECRET|root:x:0:0",data));ev(code,round((time.time()-t0)*1000,1),leak)
        if leak:alert("possible_data_leak",{"client":ip,"path":urlparse(s.path).path,"status":code})
        s.send_response(code)
        for k,v in rh.items():
            if k.lower() in HOP_BY_HOP:continue
            s.send_header(k,v)
        s.send_header("Content-Length",str(len(data)));s.end_headers()
        if s.command!="HEAD":s.wfile.write(data)
    do_GET=do_POST=do_PUT=do_PATCH=do_DELETE=do_HEAD=do_OPTIONS=handle_any
    def dash(s):
        if not dash_ok(s):
            s.send_response(401);s.send_header("Content-Type","text/plain");s.end_headers();s.wfile.write(b"auth required");return
        if s.path.startswith("/__shield/feedback") and s.command=="POST":
            fip=s.client_address[0];now=time.time();fh=FB_HITS[fip];fh.append(now)
            while fh and now-fh[0]>60:fh.popleft()
            if len(fh)>30:
                out=json.dumps({"ok":False,"err":"rate limited"}).encode()
                s.send_response(429);s.send_header("Content-Type","application/json");s.send_header("Content-Length",str(len(out)));s.end_headers();s.wfile.write(out);return
            try:
                n=int(s.headers.get("Content-Length",0)); d=json.loads(s.rfile.read(n) or b"{}")
                lab=1 if d.get("verdict")=="blocked_right" else 0
                ADAPT.owner_feedback(str(d.get("value",""))[:2000],lab)
                out=json.dumps({"ok":True,"stats":dict(ADAPT.stats)}).encode()
            except Exception as ex:
                out=json.dumps({"ok":False,"err":str(ex)}).encode()
            s.send_response(200);s.send_header("Content-Type","application/json");s.send_header("Content-Length",str(len(out)));s.end_headers();s.wfile.write(out);return
        if s.path.startswith("/__attention/api"):
            from monitor import build_issues
            p=os.path.join(D,"events.jsonl");ev=[json.loads(l) for l in tail_lines(p,5000)] if os.path.exists(p) else []
            iss=build_issues(ev);b=json.dumps({"events":len(ev),"issues":iss[:8]}).encode();s.send_response(200);s.send_header("Content-Type","application/json");s.end_headers();s.wfile.write(b);return
        if s.path.startswith("/__attention"):
            s.send_response(200);s.send_header("Content-Type","text/html");s.end_headers();s.wfile.write(open(D+"/attention.html","rb").read());return
        if s.path.startswith("/__shield/learn"):
            out=json.dumps({"learn":dict(ADAPT.stats)}).encode()
            s.send_response(200);s.send_header("Content-Type","application/json");s.send_header("Content-Length",str(len(out)));s.end_headers();s.wfile.write(out);return
        if s.path.startswith("/__shield/api"):
            b=json.dumps({"stat":dict(STAT),"mode":MODE,"log":list(LOG)[:40]}).encode();s.send_response(200);s.send_header("Content-Type","application/json");s.end_headers();s.wfile.write(b);return
        s.send_response(200);s.send_header("Content-Type","text/html");s.end_headers();s.wfile.write(open(D+"/dashboard.html","rb").read())
if __name__=="__main__":
    import atexit,signal
    atexit.register(ADAPT.save)
    signal.signal(signal.SIGTERM,lambda *a:(ADAPT.save(),os._exit(0)))
    srv=ThreadingHTTPServer((os.environ.get("HOST","127.0.0.1"),int(os.environ.get("PORT","8780"))),P)
    CERT,KEY=os.environ.get("SHIELD_TLS_CERT",""),os.environ.get("SHIELD_TLS_KEY","")
    if CERT and KEY:
        import ssl
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(CERT,KEY);srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    srv.serve_forever()
