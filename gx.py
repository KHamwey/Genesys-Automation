"""
gx.py - Genesys Cloud investigation toolkit (USW2), runs as YOU via PKCE sign-in.

Commands
  py gx.py whoami
  py gx.py call  <conversationId> [<conversationId> ...] [--save]
  py gx.py agent <user> [--days N]        user = email, alias (mmoran) or name
  py gx.py audit [text] [--from YYYY-MM-DD] [--to YYYY-MM-DD] [--days N] [--service Architect,Routing]
                                          who changed what (default: Architect + Routing, last 7 days)
  py gx.py flow "<flow name>" [--from ..] [--to ..]   Architect flow version / publish history
  py gx.py login                          force a fresh browser sign-in
  py gx.py logout                         delete the saved sign-in
  py gx.py status                         show how long the saved sign-in lasts
  py gx.py update                         pull the newest gx.py from your OneDrive Cowork folder

Sign-in is saved encrypted for your Windows account (DPAPI) in
%LOCALAPPDATA%\\GenesysAutomation\\token.bin and reused until it expires,
so the browser only opens when needed.

Read-only: every Genesys call here is a GET, except the analytics/user *search*
POSTs, which only query data and change nothing.
Requires: Python 3.9+ (standard library only). Client ID from env GENESYS_CLIENT_ID.
"""

import base64, hashlib, http.server, json, os, secrets, sys, threading, time
import urllib.error, urllib.parse, urllib.request, webbrowser
from datetime import datetime, timedelta, timezone

# ---- Settings ---------------------------------------------------------------
REGION = "usw2.pure.cloud"
LOGIN_HOST = f"https://login.{REGION}"
API_HOST = f"https://api.{REGION}"
REDIRECT_PORT = 8080
REDIRECT_URI = f"http://localhost:{REDIRECT_PORT}/callback"
EMAIL_DOMAIN = "excelsior.edu"            # used when you type an alias like "mmoran"
TOKEN_DIR = os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "GenesysAutomation")
TOKEN_FILE = os.path.join(TOKEN_DIR, "token.bin")

KEY_METRICS = {"nConsult", "nConsultTransferred", "nBlindTransferred", "nTransferred",
               "nConnected", "tTalk", "tHeld", "tAcw", "tAlert", "tAnswered", "tAbandon",
               "nOffered", "tNotResponding"}


# ---- Token storage (Windows DPAPI; plain file elsewhere) --------------------
def _dpapi(data: bytes, protect: bool) -> bytes:
    if os.name != "nt":
        return data
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0, ctypes.byref(blob_out)):
        raise OSError("Windows could not encrypt/decrypt the saved sign-in.")
    out = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    ctypes.windll.kernel32.LocalFree(blob_out.pbData)
    return out


def save_token(tok):
    os.makedirs(TOKEN_DIR, exist_ok=True)
    life = int(tok.get("expires_in", 3600))
    rec = {"access_token": tok["access_token"], "lifetime_s": life,
           "expires_at": time.time() + life - 300}
    with open(TOKEN_FILE, "wb") as f:
        f.write(_dpapi(json.dumps(rec).encode(), True))


def read_token_record():
    """Return (record or None, reason)."""
    if not os.path.exists(TOKEN_FILE):
        return None, "no saved sign-in yet"
    try:
        with open(TOKEN_FILE, "rb") as f:
            return json.loads(_dpapi(f.read(), False)), "ok"
    except Exception as e:
        return None, f"saved sign-in could not be read ({e})"


def load_token():
    rec, why = read_token_record()
    if rec and rec.get("expires_at", 0) > time.time():
        return rec["access_token"]
    if rec:
        why = "saved sign-in expired"
    print(f"[sign-in] {why} - opening browser.", file=sys.stderr)
    return None


def status():
    rec, why = read_token_record()
    if not rec:
        print(f"Sign-in: {why}."); return
    left = rec["expires_at"] - time.time()
    exp = datetime.fromtimestamp(rec["expires_at"]).strftime("%Y-%m-%d %I:%M %p")
    if left <= 0:
        print(f"Sign-in: expired at {exp}. Next command will open the browser.")
    else:
        h, m = int(left // 3600), int(left % 3600 // 60)
        print(f"Sign-in: valid until {exp} ({h}h {m}m left; saved at {TOKEN_FILE}).")
        if rec.get("lifetime_s"):
            print(f"Token lifetime granted by Genesys: {rec['lifetime_s'] / 3600:.1f} hours.")


def logout():
    if os.path.exists(TOKEN_FILE):
        os.remove(TOKEN_FILE)
    print("Saved sign-in removed.")


# ---- Sign-in (OAuth PKCE) ---------------------------------------------------
def browser_sign_in(client_id):
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    result = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            p = urllib.parse.urlparse(self.path)
            if p.path != "/callback":
                self.send_response(404); self.end_headers(); return
            q = urllib.parse.parse_qs(p.query)
            result.update(code=q.get("code", [None])[0], state=q.get("state", [None])[0],
                          error=q.get("error_description", q.get("error", [None]))[0])
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            msg = "Sign-in failed - check PowerShell." if result["error"] else \
                  "Signed in to Genesys Cloud. You can close this tab and return to PowerShell."
            self.wfile.write(f"<html><body style='font-family:Segoe UI'><h3>{msg}</h3></body></html>".encode())

        def log_message(self, *a):
            pass

    try:
        server = http.server.HTTPServer(("localhost", REDIRECT_PORT), Handler)
    except OSError:
        sys.exit(f"Port {REDIRECT_PORT} is already in use. Close whatever is using it and try again.")
    t = threading.Thread(target=server.handle_request, daemon=True); t.start()

    url = f"{LOGIN_HOST}/oauth/authorize?" + urllib.parse.urlencode({
        "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": state})
    print("Opening your browser for Genesys Cloud sign-in...", file=sys.stderr)
    webbrowser.open(url)
    t.join(timeout=300); server.server_close()

    if not result:
        sys.exit("Timed out waiting for sign-in (5 minutes).")
    if result.get("error"):
        sys.exit(f"Sign-in error from Genesys: {result['error']}")
    if result.get("state") != state:
        sys.exit("Sign-in response did not match this request. Try again.")

    body = urllib.parse.urlencode({"grant_type": "authorization_code", "code": result["code"],
                                   "redirect_uri": REDIRECT_URI, "client_id": client_id,
                                   "code_verifier": verifier}).encode()
    req = urllib.request.Request(f"{LOGIN_HOST}/oauth/token", data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            tok = json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"Token request failed (HTTP {e.code}): {e.read().decode(errors='replace')[:300]}")
    try:
        save_token(tok)
        life = int(tok.get("expires_in", 0))
        print(f"[sign-in] saved - valid for about {life / 3600:.1f} hours.", file=sys.stderr)
    except Exception as e:
        print(f"[sign-in] WARNING: could not save sign-in ({e}); you'll be asked again next time.", file=sys.stderr)
    return tok["access_token"]


def get_token(force=False):
    client_id = os.environ.get("GENESYS_CLIENT_ID")
    if not client_id:
        sys.exit("Set your client ID first:  $env:GENESYS_CLIENT_ID = \"<client id>\"")
    if not force:
        tok = load_token()
        if tok:
            return tok
    return browser_sign_in(client_id)


# ---- API helpers ------------------------------------------------------------
class Api:
    HINTS = {401: "Not authorised - run 'py gx.py login'.",
             403: "Forbidden - your role or the OAuth client's scopes don't allow this call.",
             404: "Not found - check the ID / name.",
             429: "Rate limited - wait a minute and retry."}

    def __init__(self):
        self.token = get_token()
        self._names = {}

    def _req(self, method, path, body=None, retried=False):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(API_HOST + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            if e.code == 401 and not retried:          # saved sign-in no longer valid
                self.token = get_token(force=True)
                return self._req(method, path, body, retried=True)
            raise RuntimeError(f"HTTP {e.code} on {method} {path.split('?')[0]}. {self.HINTS.get(e.code, '')}") from None

    def get(self, path):
        return self._req("GET", path)

    def post(self, path, body):
        return self._req("POST", path, body)

    def pages(self, path, page_size=100):
        n, out = 1, []
        sep = "&" if "?" in path else "?"
        while True:
            r = self.get(f"{path}{sep}pageSize={page_size}&pageNumber={n}")
            out += r.get("entities", [])
            if n >= r.get("pageCount", 1) or not r.get("entities"):
                return out
            n += 1

    def user_name(self, uid):
        if uid not in self._names:
            try:
                self._names[uid] = self.get(f"/api/v2/users/{uid}").get("name", uid)
            except RuntimeError:
                self._names[uid] = uid
        return self._names[uid]


# ---- Formatting helpers -----------------------------------------------------
def to_local(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone() if ts else None


def tstr(ts, with_date=False):
    d = to_local(ts)
    if not d:
        return "-"
    return d.strftime("%Y-%m-%d %I:%M:%S %p") if with_date else d.strftime("%I:%M:%S %p")


def tzname():
    return datetime.now().astimezone().tzname()


def dur(ms):
    s = round(ms / 1000)
    return f"{s // 60}m {s % 60:02d}s" if s >= 60 else f"{ms / 1000:.1f}s"


def metric_text(name, value):
    return f"{name} = {dur(value)}" if name.startswith("t") else f"{name} = {value}"


def heading(title):
    print("\n" + title)
    print("-" * len(title))


# ---- Command: call ----------------------------------------------------------
def cmd_call(api, ids, save=False):
    for cid in ids:
        try:
            conv = api.get(f"/api/v2/analytics/conversations/{cid}/details")
        except RuntimeError as e:
            print(f"{cid}: {e}"); continue

        print("=" * 90)
        print(f"Conversation    : {cid}")
        print(f"Date            : {to_local(conv.get('conversationStart')).strftime('%A %Y-%m-%d')}  (times in {tzname()})")
        print(f"Start / End     : {tstr(conv.get('conversationStart'))}  ->  {tstr(conv.get('conversationEnd'))}")
        print(f"Direction       : {conv.get('originatingDirection', '-')}")
        cs = conv.get("conferenceStart")
        print(f"conferenceStart : {tstr(cs) if cs else 'not present (absence alone does not prove no conference)'}")
        print("=" * 90)

        events = []
        for p in conv.get("participants", []):
            purpose = p.get("purpose", "?")
            if purpose == "agent" and p.get("userId"):
                who = f"agent: {api.user_name(p['userId'])}"
            elif purpose in ("customer", "external"):
                who = purpose                                   # never print caller details
            elif p.get("participantName"):
                who = f"{purpose}: {p['participantName']}"
            else:
                who = purpose
            for s in p.get("sessions", []):
                for seg in s.get("segments", []):
                    txt = seg.get("segmentType", "?")
                    if seg.get("segmentEnd") and seg.get("segmentStart"):
                        ms = (to_local(seg["segmentEnd"]) - to_local(seg["segmentStart"])).total_seconds() * 1000
                        txt += f" ({dur(ms)})"
                    if seg.get("conference"):
                        txt += "  [conference]"
                    if seg.get("disconnectType"):
                        txt += f"  disconnect={seg['disconnectType']}"
                    events.append((seg.get("segmentStart", ""), 0, who, txt))
                for m in s.get("metrics", []):
                    if m.get("name") in KEY_METRICS:
                        flag = "  <<<" if m["name"] in ("nConsult", "nConsultTransferred", "nBlindTransferred") else ""
                        events.append((m.get("emitDate", ""), 1, who, "  * " + metric_text(m["name"], m.get("value")) + flag))
        events.sort(key=lambda e: (e[0], e[1]))
        print(f"{'Time':<12} {'Participant':<34} Event")
        print("-" * 90)
        for ts, _, who, txt in events:
            print(f"{tstr(ts):<12} {who[:34]:<34} {txt}")
        print("-" * 90)
        print("Analytics show what Genesys recorded, not which button an agent clicked.")

        if save:
            fn = f"conversation_{cid}.json"
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(conv, f, indent=2)
            print(f"Raw JSON saved to {os.path.abspath(fn)} - keep it in an approved secure location.")


# ---- Command: agent ---------------------------------------------------------
USER_EXPAND = ["routingStatus", "presence", "station", "skills", "languages", "dateLastLogin", "groups"]


def find_user(api, who):
    if "@" not in who and " " not in who:
        who_email = f"{who}@{EMAIL_DOMAIN}"
    else:
        who_email = who if "@" in who else None

    def search(query):
        body = {"query": query, "expand": USER_EXPAND, "pageSize": 25}
        try:
            return api.post("/api/v2/users/search", body).get("results", [])
        except RuntimeError as e:
            if "HTTP 400" in str(e):                       # unsupported expand - retry plain
                body.pop("expand")
                return api.post("/api/v2/users/search", body).get("results", [])
            raise

    if who_email:
        hits = search([{"type": "EXACT", "fields": ["email"], "value": who_email}])
        if hits:
            return hits[0]
    term = who.split("@")[0]
    hits = search([{"type": "CONTAINS", "fields": ["name", "email"], "value": term}])
    if len(hits) == 1:
        return hits[0]
    if not hits:
        sys.exit(f"No Genesys user found for '{who}'.")
    print(f"'{who}' matched {len(hits)} users - rerun with the exact email:")
    for h in hits:
        print(f"  {h.get('name')}  <{h.get('email')}>  ({h.get('state')})")
    sys.exit(1)


def cmd_agent(api, who, days=1):
    u = find_user(api, who)
    uid = u["id"]
    print("=" * 90)
    print(f"{u.get('name')}  <{u.get('email')}>")
    print(f"Title / Dept : {u.get('title', '-')} / {u.get('department', '-')}")
    print(f"Account      : {u.get('state', '-')}   Division: {u.get('division', {}).get('name', '-')}")
    if u.get("dateLastLogin"):
        print(f"Last login   : {tstr(u['dateLastLogin'], True)}")
    print(f"User ID      : {uid}")
    print("=" * 90)
    flags = []

    # Status now
    heading("Status now")
    pres = (u.get("presence") or {})
    if not pres:
        try:
            pres = api.get(f"/api/v2/users/{uid}/presences/purecloud")
        except RuntimeError:
            pres = {}
    pd = pres.get("presenceDefinition", {})
    print(f"Presence       : {pd.get('systemPresence', '-')}"
          + (f"  since {tstr(pres['modifiedDate'], True)}" if pres.get("modifiedDate") else ""))
    rs = u.get("routingStatus") or {}
    if not rs:
        try:
            rs = api.get(f"/api/v2/users/{uid}/routingstatus")
        except RuntimeError:
            rs = {}
    print(f"Routing status : {rs.get('status', '-')}"
          + (f"  since {tstr(rs['startTime'], True)}" if rs.get("startTime") else ""))
    sp = pd.get("systemPresence", "").upper().replace(" ", "_")
    if sp != "ON_QUEUE":
        print("Note           : not On Queue - will not receive ACD queue calls (direct calls still ring).")
    if sp == "ON_QUEUE" and rs.get("status") == "NOT_RESPONDING":
        flags.append("Agent is NOT_RESPONDING (missed an alert) - they must go Off/On Queue to receive calls.")

    # Station / phone
    heading("Station / phone")
    st = u.get("station") or {}
    eff = st.get("effectiveStation") or st.get("associatedStation")
    if eff and eff.get("id"):
        try:
            s = api.get(f"/api/v2/stations/{eff['id']}")
            print(f"Effective station : {s.get('name', eff['id'])}  type={s.get('type', '-')}  status={s.get('status', '-')}")
        except RuntimeError as e:
            print(f"Effective station : {eff['id']}  (name not readable: {e})")
    else:
        print("Effective station : NONE")
        flags.append("No station/phone associated - calls cannot ring this agent.")
    if st.get("defaultStation", {}).get("id"):
        print(f"Default station   : {st['defaultStation']['id']}")

    # Queues
    heading("Queues")
    try:
        qs = api.pages(f"/api/v2/users/{uid}/queues")
        joined = [q for q in qs if q.get("joined")]
        print(f"Member of {len(qs)} queue(s); joined (active) in {len(joined)}.")
        for q in sorted(qs, key=lambda q: q.get("name", "")):
            print(f"  {'[ON] ' if q.get('joined') else '[off]'} {q.get('name')}")
        if qs and not joined:
            flags.append("Member of queues but joined to none - all queue toggles are off.")
        if not qs:
            flags.append("Not a member of any queue.")
    except RuntimeError as e:
        print(f"  could not read queues: {e}")

    # Skills / languages
    heading("Skills / languages")
    sk = u.get("skills") or []
    lg = u.get("languages") or []
    print("Skills    : " + (", ".join(f"{s.get('name')} ({s.get('proficiency')})" for s in sk) or "none"))
    print("Languages : " + (", ".join(f"{l.get('name')} ({l.get('proficiency')})" for l in lg) or "none"))

    # Roles
    heading("Roles")
    try:
        grants = api.get(f"/api/v2/authorization/subjects/{uid}").get("grants", [])
        roles = sorted({(g.get("role", {}).get("name"), g.get("division", {}).get("name")) for g in grants})
        for r, d in roles:
            print(f"  {r}  ({d})")
        if not roles:
            print("  none")
    except RuntimeError as e:
        print(f"  could not read roles: {e}")

    # Recent conversations
    heading(f"Conversations in the last {days} day(s) (newest first, max 25)")
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    iv = f"{start.strftime('%Y-%m-%dT%H:%M:%S.000Z')}/{end.strftime('%Y-%m-%dT%H:%M:%S.000Z')}"
    body = {"interval": iv, "order": "desc", "orderBy": "conversationStart",
            "paging": {"pageSize": 25, "pageNumber": 1},
            "segmentFilters": [{"type": "and", "predicates": [{"dimension": "userId", "value": uid}]}]}
    try:
        convs = api.post("/api/v2/analytics/conversations/details/query", body).get("conversations", [])
        if not convs:
            print("  none")
        for c in convs:
            media, queue, disc = "-", "-", "-"
            for p in c.get("participants", []):
                if p.get("purpose") == "acd" and p.get("participantName"):
                    queue = p["participantName"]
                if p.get("userId") == uid:
                    for s in p.get("sessions", []):
                        media = s.get("mediaType", media)
                        segs = s.get("segments", [])
                        if segs and segs[-1].get("disconnectType"):
                            disc = segs[-1]["disconnectType"]
            print(f"  {tstr(c.get('conversationStart'), True)}  {c.get('originatingDirection', '-'):<9} "
                  f"{media:<8} queue={queue[:30]:<30} agent-disconnect={disc:<10} {c.get('conversationId')}")
    except RuntimeError as e:
        print(f"  could not query conversations: {e}")

    heading("Flags")
    for f in flags or ["None detected."]:
        print(f"  ! {f}" if flags else f"  {f}")
    print()


# ---- Command: audit ---------------------------------------------------------
DEFAULT_AUDIT_SERVICES = ["Architect", "Routing"]


def local_day_to_utc(day, end=False):
    d = datetime.strptime(day, "%Y-%m-%d")
    if end:
        d = d + timedelta(days=1)
    return d.astimezone().astimezone(timezone.utc)      # local midnight -> UTC


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _audit_realtime(api, interval, service):
    out, page = [], 1
    while True:
        body = {"interval": interval, "serviceName": service, "pageNumber": page, "pageSize": 100,
                "expand": ["user"], "sort": [{"name": "Timestamp", "sortOrder": "ascending"}]}
        r = api.post("/api/v2/audits/query/realtime", body)
        out += r.get("entities", [])
        if page >= (r.get("pageCount") or 1) or not r.get("entities"):
            return out
        page += 1


def _audit_async(api, interval, service):
    job = api.post("/api/v2/audits/query", {"interval": interval, "serviceName": service})
    jid = job["id"]
    for _ in range(90):
        st = api.get(f"/api/v2/audits/query/{jid}").get("state", "")
        if st.lower() == "succeeded":
            break
        if st.lower() in ("failed", "cancelled"):
            raise RuntimeError(f"Audit query {st}")
        time.sleep(2)
    else:
        raise RuntimeError("Audit query timed out")
    out, cursor = [], None
    while True:
        q = f"/api/v2/audits/query/{jid}/results?pageSize=500&expand=user" + (f"&cursor={urllib.parse.quote(cursor)}" if cursor else "")
        r = api.get(q)
        out += r.get("entities", [])
        cursor = r.get("cursor")
        if not cursor or not r.get("entities"):
            return out


def _ts(v):
    """Audit/flow timestamps may be ISO strings or epoch ms."""
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return v


def _short(v, n=60):
    if isinstance(v, list):
        v = ", ".join(str(x) for x in v)
    v = str(v)
    return v if len(v) <= n else v[:n - 3] + "..."


def cmd_audit(api, services, start, end, match=None, show_changes=True):
    interval = f"{iso(start)}/{iso(end)}"
    print("=" * 100)
    print(f"Audit: {', '.join(services)}   {start.astimezone().strftime('%Y-%m-%d %I:%M %p')} -> "
          f"{end.astimezone().strftime('%Y-%m-%d %I:%M %p')} ({tzname()})"
          + (f"   entity contains '{match}'" if match else ""))
    print("=" * 100)
    rows = []
    for svc in services:
        try:
            ents = _audit_realtime(api, interval, svc)
        except RuntimeError as e:
            if "HTTP 400" in str(e):                    # outside the real-time window - use async job
                print(f"[{svc}] using background audit query (older data)...", file=sys.stderr)
                ents = _audit_async(api, interval, svc)
            else:
                print(f"[{svc}] {e}"); continue
        for a in ents:
            ent = a.get("entity") or {}
            name = ent.get("name") or ""
            if match and match.lower() not in name.lower() and match.lower() not in json.dumps(a.get("propertyChanges", [])).lower():
                continue
            rows.append((a.get("eventDate", ""), svc, a))
    rows.sort(key=lambda r: r[0])
    if not rows:
        print("No matching audit events."); return

    client_names, unresolved = {}, set()
    def who(a):
        u = a.get("user") or {}
        if u.get("name"):
            return u["name"]
        if u.get("id"):
            n = api.user_name(u["id"])
            if n == u["id"]:
                unresolved.add(n)
                return "unknown user " + n[:8]
            return n
        c = (a.get("client") or {}).get("id")
        if c:
            if c not in client_names:
                try:
                    client_names[c] = "app: " + api.get(f"/api/v2/oauth/clients/{c}").get("name", c)
                except RuntimeError:
                    client_names[c] = f"app: {c}"
            return client_names[c]
        return "system"

    for ts, svc, a in rows:
        ent = a.get("entity") or {}
        print(f"{tstr(ts, True)}  {who(a)[:24]:<24} {a.get('action', '-'):<12} "
              f"{a.get('entityType', '-'):<14} {ent.get('name') or ent.get('id', '-')}")
        if show_changes:
            for pc in (a.get("propertyChanges") or [])[:8]:
                print(f"{'':24}   - {pc.get('property')}: {_short(pc.get('oldValues'))}  ->  {_short(pc.get('newValues'))}")
            if len(a.get("propertyChanges") or []) > 8:
                print(f"{'':24}   ... {len(a['propertyChanges']) - 8} more changes")
    print("-" * 100)
    print(f"{len(rows)} event(s). Who = the Genesys user (or OAuth app) that made the change.")
    for uid in sorted(unresolved):
        print(f"Unknown user {uid[:8]} = full ID {uid} (name not visible to you - deleted, "
              f"another division, or a vendor account; check Admin > People or the Audit Viewer).")


# ---- Command: flow (version history) ----------------------------------------
def cmd_flow(api, name, start=None, end=None):
    try:
        allflows = api.pages("/api/v2/flows?includeSchemas=false")
    except RuntimeError as e:
        sys.exit(f"{e}\nAdd the 'architect:readonly' scope to your OAuth client, then run: py gx.py login")
    flows = [f for f in allflows if name.lower() in (f.get("name") or "").lower()]
    if not flows:
        sys.exit(f"No Architect flow name contains '{name}'.")
    for f in flows:
        print("=" * 100)
        print(f"Flow: {f.get('name')}   type={f.get('type')}   id={f['id']}")
        pub = f.get("publishedVersion") or {}
        print(f"Published version now: {pub.get('id', '-')}"
              + (f"   checked out by: {f['checkedInVersion'].get('createdBy', {}).get('name', '')}" if False else "")
              + (f"   LOCKED by {f['lockedUser'].get('name', f['lockedUser'].get('id'))}" if f.get("lockedUser") else ""))
        print("-" * 100)
        try:
            vers = api.pages(f"/api/v2/flows/{f['id']}/versions")
        except RuntimeError as e:
            print(f"  could not read versions: {e}"); continue
        shown = 0
        for v in sorted(vers, key=lambda v: _ts(v.get("dateCreated")) or ""):
            ts = _ts(v.get("dateCreated"))
            if start and ts and to_local(ts) < start.astimezone():
                continue
            if end and ts and to_local(ts) >= end.astimezone():
                continue
            by = (v.get("createdBy") or {})
            byname = by.get("name") or (api.user_name(by["id"]) if by.get("id") else None) \
                or ("app: " + v["createdByClient"]["id"] if v.get("createdByClient") else "-")
            print(f"  v{v.get('id'):<6} {tstr(ts, True)}  by {byname}")
            shown += 1
        if not shown:
            print("  no versions in that date range")


# ---- Command: update --------------------------------------------------------
def update():
    """Copy the newest gx.py from your OneDrive Cowork folder over this one."""
    import shutil
    root = os.environ.get("OneDriveCommercial") or os.environ.get("OneDrive")
    if not root:
        sys.exit("OneDrive folder not found.")
    me = os.path.abspath(__file__)
    best = None
    for dirpath, _, files in os.walk(root):
        if "gx.py" in files and "Cowork" in dirpath:
            p = os.path.join(dirpath, "gx.py")
            if os.path.abspath(p) != me and (best is None or os.path.getmtime(p) > os.path.getmtime(best)):
                best = p
    if not best:
        sys.exit("No gx.py found in your OneDrive Cowork folder (it may still be syncing).")
    if os.path.getmtime(best) <= os.path.getmtime(me):
        print("Already up to date."); return
    shutil.copy2(best, me)
    print(f"Updated from {best}")


# ---- Main -------------------------------------------------------------------
def main():
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__); return
    cmd, rest = argv[0].lower(), argv[1:]

    if cmd == "logout":
        logout(); return
    if cmd == "status":
        status(); return
    if cmd == "update":
        update(); return
    if cmd == "login":
        get_token(force=True); print("Signed in."); return

    api = Api()
    if cmd == "whoami":
        me = api.get("/api/v2/users/me")
        print(f"Signed in as: {me.get('name')} <{me.get('email')}>  (region {REGION})")
    elif cmd == "call":
        ids = [a for a in rest if not a.startswith("--")]
        if not ids:
            sys.exit("Usage: py gx.py call <conversationId> [--save]")
        cmd_call(api, ids, save="--save" in rest)
    elif cmd in ("audit", "flow"):
        opts = {"--from": None, "--to": None, "--service": None, "--match": None}
        pos, i = [], 0
        while i < len(rest):
            if rest[i] in opts and i + 1 < len(rest):
                opts[rest[i]] = rest[i + 1]; i += 2
            elif rest[i] == "--days" and i + 1 < len(rest):
                opts["--days"] = rest[i + 1]; i += 2
            else:
                pos.append(rest[i]); i += 1
        now = datetime.now(timezone.utc)
        start = local_day_to_utc(opts["--from"]) if opts["--from"] else now - timedelta(days=int(opts.get("--days") or 7))
        end = local_day_to_utc(opts["--to"], end=True) if opts["--to"] else now
        end = min(end, now)
        if cmd == "audit":
            services = opts["--service"].split(",") if opts["--service"] else DEFAULT_AUDIT_SERVICES
            match = opts["--match"] or (" ".join(pos) if pos else None)
            cmd_audit(api, [s.strip() for s in services], start, end, match)
        else:
            if not pos:
                sys.exit('Usage: py gx.py flow "<flow name>" [--from YYYY-MM-DD --to YYYY-MM-DD]')
            cmd_flow(api, " ".join(pos), start if opts["--from"] or opts.get("--days") else None,
                     end if opts["--to"] else None)
    elif cmd == "agent":
        days = 1
        if "--days" in rest:
            i = rest.index("--days"); days = int(rest[i + 1]); rest = rest[:i] + rest[i + 2:]
        if not rest:
            sys.exit("Usage: py gx.py agent <email|alias|name> [--days N]")
        cmd_agent(api, " ".join(rest), days)
    else:
        sys.exit(f"Unknown command '{cmd}'. Run: py gx.py help")


if __name__ == "__main__":
    main()
