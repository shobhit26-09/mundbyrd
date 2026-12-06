"""'What needs attention': turns raw events (from Shield) into a ranked list of issues, each with a plain reason.
Weights below were written once, before any evaluation run, and not tuned on the eval."""
import math,json,time
from collections import defaultdict
BASE={"leak":100,"checkout_errors":50,"bruteforce":42,"attack_campaign":40,"error_spike":30,"slow":15,"noise":3}
CRIT=("checkout","pay","login","order","auth")
def p95(x):x=sorted(x);return x[int(.95*(len(x)-1))] if x else 0
def build_issues(ev,now=None):
    now=now or max([e["ts"] for e in ev]+[0]);I=[]
    def rec(ts):return 0.6+0.4*math.exp(-(now-ts)/1800)
    # 1 data leaks
    lk=[e for e in ev if e.get("leak")]
    for path in {e["path"] for e in lk}:
        g=[e for e in lk if e["path"]==path];c=len({e["client"] for e in g})
        I.append(dict(kind="leak",key=f"leak:{path}",score=BASE["leak"]*(1+math.log10(1+len(g))/2)*rec(max(e["ts"] for e in g)),count=len(g),
          title=f"Data exposed through {path}",why=f"{len(g)} responses from {path} contained secret-looking data (from {c} client{'s' if c>1 else ''}). An attack on this endpoint worked."))
    # 2 error spikes by endpoint
    byp=defaultdict(list)
    for e in ev:byp[e["path"]].append(e)
    for path,g in byp.items():
        er=[e for e in g if e["status"]>=500]
        if len(er)>=5 and len(er)/len(g)>=0.05:
            users=len({e["user"] for e in er});crit=any(k in path.lower() for k in CRIT)
            kind="checkout_errors" if crit else "error_spike"
            I.append(dict(kind=kind,key=f"err:{path}",score=BASE[kind]*(1+math.log10(1+users)/2)*(1+math.log10(1+len(er))/3)*rec(max(e["ts"] for e in er)),count=len(er),
              title=f"{path} is failing for users",why=f"{len(er)} server errors on {path} ({round(100*len(er)/len(g))}% of its requests), affecting {users} distinct user{'s' if users>1 else ''}."+(" This is a revenue/login path." if crit else "")))
        # slow
        ms=[e["ms"] for e in g if e["status"]<500]
        if len(ms)>=10 and p95(ms)>1200:
            I.append(dict(kind="slow",key=f"slow:{path}",score=BASE["slow"]*(1+math.log10(1+len(ms))/2)*rec(max(e["ts"] for e in g)),count=len(ms),
              title=f"{path} is slow",why=f"95% of requests take under {int(p95(ms))} ms on {path}, with {len(ms)} requests in the window. Users wait."))
        nf=[e for e in g if e["status"]==404]
        if len(nf)>=20:
            site404=sum(1 for e in ev if e["status"]==404)/len(ev)
            note=(f" Site-wide 404 rate is high ({round(100*site404)}%), so this fits the background - likely a broken link, not an attack." if site404>=0.3 else f" Unusual for this site (site-wide 404 rate {round(100*site404)}%).")
            I.append(dict(kind="noise",key=f"404:{path}",score=BASE["noise"]*(1+math.log10(1+len(nf))/2),count=len(nf),title=f"Repeated 404s on {path}",why=f"{len(nf)} requests for a missing page."+note))
    # 3 per-client: attack campaign, brute force
    byc=defaultdict(list)
    for e in ev:byc[e["client"]].append(e)
    for c,g in byc.items():
        loginfail=lambda e:e["status"] in(401,403) and "login" in e["path"].lower()
        fl=[e for e in g if e["flagged"] and not loginfail(e)]   # login failures belong to the brute-force issue, not a second attack issue
        if len(fl)>=3 and len(fl)/len(g)>=0.3:
            blk=sum(1 for e in fl if e["blocked"]);got=len(fl)-blk
            I.append(dict(kind="attack_campaign",key=f"atk:{c}",score=BASE["attack_campaign"]*(1+math.log10(1+len(fl))/2)*(1.3 if got else 1)*rec(max(e["ts"] for e in fl)),count=len(fl),
              title=f"Attack traffic from {c}",why=f"{len(fl)} attack-like requests from {c}; {blk} blocked"+(f", {got} reached the app (shield in monitor mode)." if got else ".")))
        bf=[e for e in g if e["status"] in(401,403) and "login" in e["path"].lower() and not e["blocked"]]
        if len(bf)>=8:
            I.append(dict(kind="bruteforce",key=f"bf:{c}",score=BASE["bruteforce"]*(1+math.log10(1+len(bf))/2)*rec(max(e["ts"] for e in bf)),count=len(bf),
              title=f"Password guessing from {c}",why=f"{len(bf)} failed logins from {c}. Looks like credential guessing."))
        # probing: 404s relative to the site's own 404 baseline, across many distinct paths
        nf=[e for e in g if e["status"]==404];dp=len({e["path"] for e in nf});site404=sum(1 for e in ev if e["status"]==404)/len(ev)
        if len(nf)>=20 and len(nf)/len(g)>=max(0.5,3*site404) and dp>=10:
            I.append(dict(kind="probing",key=f"probe:{c}",score=25*(1+math.log10(1+len(nf))/2)*rec(max(e["ts"] for e in nf)),count=len(nf),
              title=f"Possible scanning from {c}",why=f"{len(nf)} requests for missing pages from {c} ({round(100*len(nf)/len(g))}% of its requests; site average {round(100*site404)}%) across {dp} different paths. Looks like path guessing."))
    # merge: one card per hostile client (campaign + brute force + probing combine into a single issue)
    client_kind={"attack_campaign":"atk:","bruteforce":"bf:","probing":"probe:"}
    byclient=defaultdict(list)
    for i in I:
        for k,pref in client_kind.items():
            if i.get("key","").startswith(pref):byclient[i["key"].split(":",1)[1]].append(i)
    merged=[];drop=set()
    for c,g in byclient.items():
        if len(g)<=1:continue
        for i in g:drop.add(i["key"])
        kinds={i["kind"] for i in g};tot=sum(i["count"] for i in g);mx=max(g,key=lambda i:-i["score"])
        parts=[]
        if "attack_campaign" in kinds:parts.append("attack-like requests")
        if "bruteforce" in kinds:parts.append("failed logins")
        if "probing" in kinds:parts.append("path guessing")
        merged.append(dict(kind="hostile_client",key=f"hostile:{c}",score=sum(i["score"] for i in g)*0.9,count=tot,
          title=f"Hostile activity from {c}",why="; ".join(i["why"] for i in g)+f" Combined: {', '.join(sorted(parts))} from one client."))
    I=[i for i in I if i.get("key") not in drop]+merged
    return sorted(I,key=lambda i:-i["score"])
def load(path):return [json.loads(l) for l in open(path)]
