"""Throwaway demo app for Mundbyrd testing: real SQLite login, deliberately vulnerable. Demo only, no real data."""
import os,sqlite3
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qsl
D=os.path.dirname(os.path.abspath(__file__))
db=sqlite3.connect(D+"/demo.db",check_same_thread=False)
db.execute("create table if not exists users(u text,p text)")
if not db.execute("select count(*) from users").fetchone()[0]:
    db.execute("insert into users values('admin','s3cr3t-p4ss'),('alice','wonderland')");db.commit()
db.execute("create table if not exists notes(t text)")
if not db.execute("select count(*) from notes").fetchone()[0]:
    db.execute("insert into notes values('Q3 revenue deck link: https://internal.example/deck'),('vendor contract renewal due friday')");db.commit()
PAGE="""<html><head><title>NorthDesk - team portal</title><style>body{font-family:sans-serif;max-width:520px;margin:60px auto;background:#0d1117;color:#e6edf3}input,button{padding:8px;width:100%%;margin:4px 0;box-sizing:border-box}button{background:#1f6feb;color:#fff;border:0;cursor:pointer}.card{border:1px solid #30363d;border-radius:8px;padding:20px;margin-bottom:20px}</style></head>
<body><h2>NorthDesk</h2><div class="card"><h3>Sign in</h3><form method="post" action="/login"><input name="u" placeholder="username"><input name="p" type="password" placeholder="password"><button>Log in</button></form></div>
<div class="card"><h3>Search notes</h3><form method="get" action="/search"><input name="q" placeholder="search notes"><button>Search</button></form></div></body></html>"""
GATE=os.environ.get("DEMO_GATE_SECRET","")  # when set, only the Mundbyrd proxy may reach this app
class H(BaseHTTPRequestHandler):
    def log_message(s,*a):pass
    def _gate(s):
        if GATE and s.headers.get("X-Shield-Origin","")!=GATE:
            s._send(403,"<html><body style='font-family:sans-serif;background:#0d1117;color:#e6edf3'><h2>Reach this demo through the Mundbyrd proxy.</h2></body></html>");return False
        return True
    def _send(s,code,body):
        b=body.encode();s.send_response(code);s.send_header("Content-Type","text/html");s.send_header("Content-Length",str(len(b)));s.end_headers();s.wfile.write(b)
    def do_GET(s):
        if not s._gate():return
        u=urlparse(s.path)
        if u.path=="/search":
            q=dict(parse_qsl(u.query)).get("q","")
            rows=db.execute("select t from notes where t like '%"+q+"%'").fetchall()
            s._send(200,"<html><body style='font-family:sans-serif;background:#0d1117;color:#e6edf3'><h3>Results for: "+q+"</h3>"+"".join("<p>"+r[0]+"</p>" for r in rows)+"</body></html>");return
        s._send(200,PAGE)
    def do_POST(s):
        if not s._gate():return
        n=int(s.headers.get("Content-Length",0));f=dict(parse_qsl(s.rfile.read(n).decode()))
        if s.path=="/login":
            q="select * from users where u='"+f.get("u","")+"' and p='"+f.get("p","")+"'"
            rows=db.execute(q).fetchall()
            if rows:
                s._send(200,"<html><body style='font-family:sans-serif;background:#0d1117;color:#e6edf3'><h2>Welcome, "+rows[0][0]+"</h2><p>Vault: launch codes 49-A2, payroll sheet unlocked.</p></body></html>")
            else:
                s._send(401,"<html><body style='font-family:sans-serif;background:#0d1117;color:#e6edf3'><h2>Login failed</h2></body></html>")
            return
        s._send(404,"nope")
if __name__=="__main__":
    ThreadingHTTPServer(("0.0.0.0",int(os.environ.get("PORT","8781"))),H).serve_forever()
