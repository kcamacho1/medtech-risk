"""Shared, dependency-free HTTP shell; binds to loopback only."""
import argparse
import json
import os
import re
import secrets
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parent
MAX_BODY = 64 * 1024

class APIError(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message

def read_json(url, payload=None, headers=None, timeout=15, max_bytes=8_000_000):
    h = {"Accept": "application/json", "User-Agent": "Key-Security-Lab/2.0"}
    h.update(headers or {})
    data = None
    if payload is not None:
        h["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    with urlopen(Request(url, data=data, headers=h), timeout=timeout) as response:
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("Response exceeds limit")
        return json.loads(raw)

def model_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,100}", value) or value.startswith("-"):
        raise APIError(400, "Invalid local model name")
    return value

def local_model(path, payload):
    # Only fixed loopback endpoints; no arbitrary URL, tools or command execution.
    if path not in ("/api/embed", "/api/generate"):
        raise APIError(400, "Unsupported model endpoint")
    return read_json("http://127.0.0.1:11434" + path, payload, timeout=90, max_bytes=2_000_000)

class Handler(BaseHTTPRequestHandler):
    server_version = "SecurityLab"
    sys_version = ""
    def log_message(self, fmt, *args):
        # Deliberately avoid logging request paths, questions, CVEs or credentials.
        pass
    def reply(self, code, value, cookie=None):
        data = json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.headers_common()
        if cookie: self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(data)
    def headers_common(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' http://localhost:11434 http://127.0.0.1:11434; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
    def trusted_host(self):
        port = self.server.server_port
        return self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}")
    def dispatch(self):
        try:
            if not self.trusted_host(): raise APIError(403, "Untrusted host")
            parts = urlsplit(self.path)
            path = parts.path
            if self.command == "GET" and path in ("/","/index.html"):
                data = (ROOT / "index.html").read_bytes()
                self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
                self.send_header("Content-Length",str(len(data))); self.headers_common(); self.end_headers(); self.wfile.write(data); return
            if self.command == "GET" and path == "/api/health":
                self.reply(200, {"status":"ok","app":APP}); return
            data = {}
            if self.command == "POST":
                origin = self.headers.get("Origin")
                if origin and origin != "http://" + self.headers.get("Host",""):
                    raise APIError(403,"Cross-origin request denied")
                if self.headers.get_content_type() != "application/json":
                    raise APIError(415,"Use application/json")
                try: n = int(self.headers.get("Content-Length", "0"))
                except ValueError: raise APIError(400,"Invalid content length")
                if not 0 < n <= MAX_BODY: raise APIError(413,"Invalid request size")
                try: data = json.loads(self.rfile.read(n))
                except (ValueError, UnicodeError): raise APIError(400,"Invalid JSON")
                if not isinstance(data, dict): raise APIError(400,"Expected JSON object")
            result = route(self, self.command, path, parse_qs(parts.query), data)
            if isinstance(result, tuple):
                self.reply(*result)
            else: self.reply(200, result)
        except APIError as exc: self.reply(exc.status, {"error":exc.message})
        except (TimeoutError, URLError, HTTPError, ValueError, OSError, KeyError, TypeError):
            self.reply(502, {"error":"Requested operation unavailable; verify inputs, service and connection."})
        except Exception:
            self.reply(500, {"error":"Unexpected server error"})
    do_GET = dispatch
    do_POST = dispatch

def run():
    parser = argparse.ArgumentParser(description=APP)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--test", action="store_true")
    configure(parser)
    args = parser.parse_args()
    if args.test:
        unittest.main(argv=[__file__]); return
    if not prepare(args): return
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"{APP}: http://localhost:{args.port} (loopback only)", flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

import sqlite3
import hashlib
import hmac
import getpass
import tempfile
from http.cookies import SimpleCookie

APP = "medtech-risk"
PORT = 8102
DB = Path.home()/".medtech-risk.sqlite3"
STATUSES=("Unreviewed","Assessment","Mitigation planned","Verification complete")
ROLES=("viewer","analyst","admin")
SEED=[
 ("MD-001","Infusion pump fleet","Clinical VLAN",40,15,"Supported",15,"Assessment"),
 ("MD-002","Legacy ultrasound","Flat network",30,25,"End of support",15,"Unreviewed"),
 ("MD-003","Telemetry station","Clinical VLAN",40,15,"Supported",0,"Mitigation planned"),
 ("MD-004","Service workstation","Isolated",10,0,"Supported",0,"Verification complete"),
 ("MD-005","Imaging review station","Clinical VLAN",20,15,"End of support",15,"Assessment")]
FIELDS=("id","type","network","clinical","exposure","support","vuln","status")
login_lock=threading.Lock()
login_attempts=[]

def connect():
    # Never place the database inside the public web root.
    c=sqlite3.connect(DB,timeout=10)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def init_db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS device(id TEXT PRIMARY KEY,type TEXT NOT NULL,network TEXT NOT NULL,
         clinical INTEGER CHECK(clinical BETWEEN 10 AND 40),exposure INTEGER CHECK(exposure BETWEEN 0 AND 25),
         support TEXT NOT NULL,vuln INTEGER CHECK(vuln BETWEEN 0 AND 15),status TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS account(username TEXT PRIMARY KEY,role TEXT NOT NULL,salt TEXT NOT NULL,digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS session(token_hash TEXT PRIMARY KEY,username TEXT REFERENCES account(username),expires REAL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,at TEXT DEFAULT CURRENT_TIMESTAMP,actor TEXT,action TEXT,asset TEXT,detail TEXT);
        CREATE TABLE IF NOT EXISTS alert(asset TEXT REFERENCES device(id),kind TEXT,active INTEGER,score INTEGER,checked TEXT,PRIMARY KEY(asset,kind));
        CREATE TABLE IF NOT EXISTS run(id INTEGER PRIMARY KEY,at TEXT DEFAULT CURRENT_TIMESTAMP,device_count INTEGER,alert_count INTEGER);
        """)
        c.executemany("INSERT OR IGNORE INTO device VALUES(?,?,?,?,?,?,?,?)",SEED)
    try: DB.chmod(0o600)
    except OSError: pass

def password_digest(password,salt):
    return hashlib.scrypt(password.encode(),salt=bytes.fromhex(salt),n=16384,r=8,p=1).hex()

def add_user(username, role, password):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{3,40}",username) or role not in ROLES or not 12<=len(password)<=128:
        raise ValueError("Username 3–40 characters; password 12–128; valid role required.")
    salt=secrets.token_hex(16)
    with connect() as c:
        c.execute("INSERT INTO account VALUES(?,?,?,?)",(username,role,salt,password_digest(password,salt)))

def login(username,password):
    if not isinstance(username,str) or not isinstance(password,str) or len(username)>40 or not 1<=len(password)<=128:
        raise APIError(401,"Invalid credentials")
    now=time.monotonic()
    with login_lock:
        login_attempts[:]=[t for t in login_attempts if now-t<60]
        if len(login_attempts)>=10: raise APIError(429,"Try again in one minute")
        login_attempts.append(now)
    with connect() as c:
        u=c.execute("SELECT * FROM account WHERE username=?",(username,)).fetchone()
        salt=u["salt"] if u else "0"*32
        digest=password_digest(password,salt)
        if not u or not hmac.compare_digest(digest,u["digest"]): raise APIError(401,"Invalid credentials")
        token=secrets.token_urlsafe(32)
        c.execute("DELETE FROM session WHERE expires<=?",(time.time(),))
        c.execute("INSERT INTO session VALUES(?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),username,time.time()+3600))
        return token,{"username":username,"role":u["role"]}

def session_token(h):
    jar=SimpleCookie()
    try: jar.load(h.headers.get("Cookie",""))
    except Exception: return ""
    return jar["medtech_session"].value if "medtech_session" in jar else ""

def actor(token):
    if not token or len(token)>128: raise APIError(401,"Sign in required")
    with connect() as c:
        u=c.execute("SELECT a.username,a.role FROM session s JOIN account a USING(username) WHERE s.token_hash=? AND s.expires>?",
                    (hashlib.sha256(token.encode()).hexdigest(),time.time())).fetchone()
    if not u: raise APIError(401,"Session expired. Sign in again.")
    return dict(u)

def require(user,roles):
    if user["role"] not in roles: raise APIError(403,"Role does not permit this operation")

def device_rows():
    with connect() as c: return [dict(x) for x in c.execute("SELECT * FROM device ORDER BY id")]

def device_risk(d):
    return d["clinical"]+d["exposure"]+(20 if d["support"]=="End of support" else 0)+d["vuln"]

def update(user,asset,status):
    require(user,("analyst","admin"))
    if not isinstance(asset,str) or status not in STATUSES: raise APIError(400,"Invalid asset or status")
    with connect() as c:
        old=c.execute("SELECT status FROM device WHERE id=?",(asset,)).fetchone()
        if not old: raise APIError(404,"Asset not found")
        c.execute("UPDATE device SET status=? WHERE id=?",(status,asset))
        c.execute("INSERT INTO audit(actor,action,asset,detail) VALUES(?,?,?,?)",(user["username"],"status",asset,old["status"]+" → "+status))
    return {"status":status}

def create_asset(user,d):
    require(user,("admin",))
    if not isinstance(d.get("id"),str) or not re.fullmatch(r"MD-[0-9]{3,8}",d["id"]): raise APIError(400,"Use a synthetic MD- identifier")
    for f in ("type","network"):
        if not isinstance(d.get(f),str) or not 1<=len(d[f].strip())<=80: raise APIError(400,"Invalid "+f)
    for f,values in (("clinical",(10,20,30,40)),("exposure",(0,10,15,25)),("vuln",(0,15))):
        if type(d.get(f)) is not int or d[f] not in values: raise APIError(400,"Invalid "+f)
    if d.get("support") not in ("Supported","End of support"): raise APIError(400,"Invalid lifecycle")
    data={**d,"status":"Unreviewed"}
    try:
        with connect() as c:
            c.execute("INSERT INTO device VALUES(?,?,?,?,?,?,?,?)",tuple(data[f] for f in FIELDS))
            c.execute("INSERT INTO audit(actor,action,asset,detail) VALUES(?,?,?,?)",(user["username"],"create",data["id"],"Synthetic asset added"))
    except sqlite3.IntegrityError: raise APIError(409,"Asset already exists")
    return data

def monitor():
    """Persist current alerts; no device/network contact. Keeps bounded run history."""
    with connect() as c:
        devices=[dict(r) for r in c.execute("SELECT * FROM device")]
        c.execute("UPDATE alert SET active=0")
        count=0
        for d in devices:
            score=device_risk(d)
            kinds=[]
            if score>=60 and d["status"]!="Verification complete": kinds.append("High risk requires review")
            if d["support"]=="End of support": kinds.append("Lifecycle replacement review")
            for kind in kinds:
                c.execute("""INSERT INTO alert VALUES(?,?,1,?,CURRENT_TIMESTAMP)
                  ON CONFLICT(asset,kind) DO UPDATE SET active=1,score=excluded.score,checked=CURRENT_TIMESTAMP""",(d["id"],kind,score))
                count+=1
        c.execute("INSERT INTO run(device_count,alert_count) VALUES(?,?)",(len(devices),count))
        c.execute("DELETE FROM run WHERE id NOT IN (SELECT id FROM run ORDER BY id DESC LIMIT 100)")
        return {"deviceCount":len(devices),"alertCount":count}

def monitoring_loop():
    while True:
        try: monitor()
        except sqlite3.Error: pass
        time.sleep(60)

def route(h,method,path,query,data):
    if method=="POST" and path=="/api/login":
        token,u=login(data.get("username"),data.get("password"))
        return 200,u,"medtech_session="+token+"; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600"
    if method=="POST" and path=="/api/logout":
        t=session_token(h)
        if t:
            with connect() as c: c.execute("DELETE FROM session WHERE token_hash=?",(hashlib.sha256(t.encode()).hexdigest(),))
        return 200,{"status":"signed out"},"medtech_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
    user=actor(session_token(h))
    if method=="GET" and path=="/api/me": return user
    if method=="GET" and path=="/api/devices": return {"devices":device_rows()}
    if method=="POST" and path=="/api/status": return update(user,data.get("id"),data.get("status"))
    if method=="POST" and path=="/api/devices": return 201,create_asset(user,data)
    if method=="POST" and path=="/api/monitor":
        require(user,("analyst","admin"))
        return monitor()
    if method=="GET" and path=="/api/alerts":
        with connect() as c:
            return {"alerts":[dict(r) for r in c.execute("SELECT * FROM alert WHERE active=1 ORDER BY score DESC")],
                    "runs":[dict(r) for r in c.execute("SELECT * FROM run ORDER BY id DESC LIMIT 10")]}
    if method=="GET" and path=="/api/audit":
        require(user,("admin",))
        with connect() as c: return {"entries":[dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100")]}
    raise APIError(404,"Not found")

def configure(p):
    p.add_argument("--db",type=Path,default=DB)
    p.add_argument("--create-user")
    p.add_argument("--role",choices=ROLES,default="viewer")
    p.add_argument("--monitor-once",action="store_true")

def prepare(a):
    global DB
    DB=a.db.resolve()
    if ROOT==DB or ROOT in DB.parents: raise SystemExit("Database must live outside repository")
    init_db()
    if a.create_user:
        pw=getpass.getpass("New password (12+ chars): ")
        if pw!=getpass.getpass("Confirm password: "): raise SystemExit("Passwords differ")
        add_user(a.create_user,a.role,pw); print("Account created"); return False
    if a.monitor_once: print(json.dumps(monitor())); return False
    threading.Thread(target=monitoring_loop,daemon=True).start()
    return True

class Tests(unittest.TestCase):
    def setUp(self):
        global DB
        self.previous=DB; self.temp=tempfile.TemporaryDirectory(); DB=Path(self.temp.name)/"test.sqlite3"
        init_db(); login_attempts.clear()
        self.admin={"username":"admin","role":"admin"}; self.analyst={"username":"analyst","role":"analyst"}; self.viewer={"username":"viewer","role":"viewer"}
    def tearDown(self):
        global DB
        DB=self.previous; self.temp.cleanup()
    def test_risk_persistence(self):
        self.assertEqual(device_risk(device_rows()[1]),90)
        update(self.analyst,"MD-002","Assessment"); init_db()
        self.assertEqual(device_rows()[1]["status"],"Assessment")
        with connect() as c: self.assertEqual(c.execute("SELECT COUNT(*) FROM audit").fetchone()[0],1)
    def test_rbac(self):
        for u in (self.viewer,):
            with self.assertRaises(APIError) as e: update(u,"MD-001","Assessment")
            self.assertEqual(e.exception.status,403)
        with self.assertRaises(APIError): create_asset(self.analyst,{})
        with self.assertRaises(APIError): update(self.admin,"MD-002","INVALID")
    def test_auth(self):
        add_user("admin","admin","Test-only-password-123")
        with self.assertRaises(APIError): login("admin","wrong")
        token,u=login("admin","Test-only-password-123")
        self.assertEqual(actor(token),u)
        with connect() as c:
            self.assertNotEqual(c.execute("SELECT digest FROM account").fetchone()[0],"Test-only-password-123")
            self.assertNotEqual(c.execute("SELECT token_hash FROM session").fetchone()[0],token)
        with self.assertRaises(APIError): actor("fake")
    def test_monitor(self):
        first=monitor(); self.assertGreater(first["alertCount"],0)
        self.assertEqual(monitor()["alertCount"],first["alertCount"])
        update(self.analyst,"MD-002","Verification complete")
        self.assertEqual(monitor()["alertCount"],first["alertCount"]-1)
    def test_http_role_enforcement(self):
        from urllib.error import HTTPError
        add_user("reader","viewer","Test-only-password-123")
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        th=threading.Thread(target=server.serve_forever,daemon=True); th.start()
        base=f"http://127.0.0.1:{server.server_port}"
        try:
            def post(path,data,cookie=""):
                return urlopen(Request(base+path,data=json.dumps(data).encode(),headers={"Content-Type":"application/json","Cookie":cookie}),timeout=5)
            with post("/api/login",{"username":"reader","password":"Test-only-password-123"}) as res:
                cookie=res.headers["Set-Cookie"].split(";")[0]
                self.assertIn("HttpOnly",res.headers["Set-Cookie"])
                self.assertEqual(json.load(res)["role"],"viewer")
            with urlopen(Request(base+"/api/devices",headers={"Cookie":cookie}),timeout=3) as res: self.assertEqual(len(json.load(res)["devices"]),5)
            with self.assertRaises(HTTPError) as e: post("/api/status",{"id":"MD-001","status":"Verification complete"},cookie)
            self.assertEqual(e.exception.code,403)
            with self.assertRaises(HTTPError) as e: post("/api/monitor",{},cookie)
            self.assertEqual(e.exception.code,403)
            with post("/api/logout",{},cookie) as res: self.assertEqual(json.load(res)["status"],"signed out")
            with self.assertRaises(HTTPError) as e: urlopen(Request(base+"/api/devices",headers={"Cookie":cookie}),timeout=3)
            self.assertEqual(e.exception.code,401)
        finally:
            server.shutdown();server.server_close();th.join()
    def test_admin_inventory(self):
        d=dict(zip(FIELDS,SEED[0])); d["id"]="MD-099"
        self.assertEqual(create_asset(self.admin,d)["status"],"Unreviewed")
        self.assertEqual(len(device_rows()),6)
        with self.assertRaises(APIError): create_asset(self.admin,d)
class HTTPTests(unittest.TestCase):
    def setUp(self):
        self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.url=f"http://127.0.0.1:{self.server.server_port}"
    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join()
    def error(self,path,code,headers=None,data=None):
        with self.assertRaises(HTTPError) as e: urlopen(Request(self.url+path,headers=headers or {},data=data),timeout=3)
        self.assertEqual(e.exception.code,code)
    def test_health_and_headers(self):
        with urlopen(self.url+"/api/health",timeout=3) as r:
            self.assertEqual(json.load(r)["app"],APP)
            self.assertEqual(r.headers["X-Content-Type-Options"],"nosniff")
            self.assertIn("frame-ancestors 'none'",r.headers["Content-Security-Policy"])
        with urlopen(self.url+"/",timeout=3) as r:
            self.assertIn(b"<!doctype html>",r.read())
    def test_host_origin_and_content_type(self):
        self.error("/api/health",403,{"Host":"evil.test"})
        self.error("/api/nope",403,{"Origin":"https://evil.test","Content-Type":"application/json"},b"{}")
        self.error("/api/nope",415,{"Content-Type":"text/plain"},b"{}")
        self.error("/api/nope",413,{"Content-Type":"application/json"},b" "*65537)
        self.error("/api/nope",400,{"Content-Type":"application/json"},b"[]")
    def test_no_source_or_database_exposure(self):
        # MedTech unauthenticated routes respond 401, other servers 404.
        expected=401 if APP=="medtech-risk" else 404
        for path in ("/app.py","/../app.py","/.git/config","/private.sqlite3"):
            self.error(path,expected)

if __name__ == "__main__":
    run()
