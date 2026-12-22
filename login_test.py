"""
login_test.py - Genesys Cloud (USW2) sign-in test + conversation lookup, run as YOU.

What it does
  1. Opens your browser to the normal Genesys Cloud login (PKCE - no secret needed).
  2. Confirms who you are signed in as (GET /api/v2/users/me).
  3. Optionally pulls GET /api/v2/analytics/conversations/{conversationId}/details
     and prints a readable timeline in your local time (Eastern), following the
     "Genesys Cloud API Explorer" SOP. Caller phone numbers / ANI / DNIS are NOT printed.

Usage (PowerShell, from your Genesys Automation folder)
  $env:GENESYS_CLIENT_ID = "<your OAuth client id>"
  py login_test.py
  py login_test.py c3e226c1-beca-4aab-bb72-86c9a4736bb4
  py login_test.py c3e226c1-beca-4aab-bb72-86c9a4736bb4 --save   (also writes raw JSON locally)

Requirements: Python 3.9+ only (standard library). Nothing else to install.
Read-only: this script only makes GET requests.
"""

import base64
import hashlib
import http.server
import json
import os
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from datetime import datetime

# ---- Settings ---------------------------------------------------------------
REGION = "usw2.pure.cloud"                       # Excelsior University = US West (Oregon)
LOGIN_HOST = f"https://login.{REGION}"
API_HOST = f"https://api.{REGION}"
REDIRECT_PORT = 8080
REDIRECT_URI = f"http://localhost:{REDIRECT_PORT}/callback"   # must match the OAuth client exactly

# Metrics the SOP cares about (section 5)
KEY_METRICS = {"nConsult", "nConsultTransferred", "nBlindTransferred", "nTransferred",
               "nConnected", "tTalk", "tHeld", "tAcw", "tAlert", "tAnswered"}


# ---- Sign-in (OAuth PKCE) ---------------------------------------------------
def _pkce_pair():
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).rstrip(b"=").decode()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def sign_in(client_id):
    verifier, challenge = _pkce_pair()
    state = secrets.token_urlsafe(16)
    result = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/callback":
                self.send_response(404); self.end_headers(); return
            q = urllib.parse.parse_qs(parsed.query)
            result["code"] = q.get("code", [None])[0]
            result["state"] = q.get("state", [None])[0]
            result["error"] = q.get("error_description", q.get("error", [None]))[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            msg = "Sign-in failed - check the PowerShell window." if result["error"] else \
                  "Signed in to Genesys Cloud. You can close this tab and return to PowerShell."
            self.wfile.write(f"<html><body style='font-family:Segoe UI'><h3>{msg}</h3></body></html>".encode())

        def log_message(self, *args):   # keep the console quiet
            pass

    try:
        server = http.server.HTTPServer(("localhost", REDIRECT_PORT), Handler)
    except OSError:
        sys.exit(f"Port {REDIRECT_PORT} is already in use. Close whatever is using it and try again.")

    t = threading.Thread(target=server.handle_request, daemon=True)
    t.start()

    auth_url = f"{LOGIN_HOST}/oauth/authorize?" + urllib.parse.urlencode({
        "client_id": client_id,
        "response_type": "code",
        "redirect_uri": REDIRECT_URI,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    })
    print("Opening your browser for Genesys Cloud sign-in...")
    print("(If it does not open, paste this URL into your browser:)\n" + auth_url + "\n")
    webbrowser.open(auth_url)

    t.join(timeout=300)
    server.server_close()

    if not result:
        sys.exit("Timed out waiting for sign-in (5 minutes).")
    if result.get("error"):
        sys.exit(f"Sign-in error from Genesys: {result['error']}")
    if result.get("state") != state:
        sys.exit("Sign-in response did not match this request (state mismatch). Try again.")

    body = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": result["code"],
        "redirect_uri": REDIRECT_URI,
        "client_id": client_id,
        "code_verifier": verifier,
    }).encode()
    req = urllib.request.Request(f"{LOGIN_HOST}/oauth/token", data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            tok = json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"Token request failed (HTTP {e.code}): {e.read().decode(errors='replace')[:300]}")
    return tok["access_token"]


# ---- API helper -------------------------------------------------------------
def api_get(token, path):
    req = urllib.request.Request(API_HOST + path, headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        hints = {
            401: "Not authorised - sign in again; check region (USW2) and organisation.",
            403: "Forbidden - your role or the OAuth client's scopes don't allow this call.",
            404: "Not found - check the ID, region and that the data still exists.",
            429: "Rate limited - wait a minute and retry.",
        }
        raise RuntimeError(f"HTTP {e.code} on GET {path}. {hints.get(e.code, '')}") from None


# ---- Formatting -------------------------------------------------------------
def local(ts):
    """UTC ISO timestamp -> local time string (your PC is on Eastern)."""
    if not ts:
        return "-"
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone()
    return dt.strftime("%Y-%m-%d %I:%M:%S %p %Z")


def summarise(conv, name_of):
    print("=" * 78)
    print(f"Conversation  : {conv.get('conversationId')}")
    print(f"Start         : {local(conv.get('conversationStart'))}")
    print(f"End           : {local(conv.get('conversationEnd'))}")
    cs = conv.get("conferenceStart")
    print(f"conferenceStart: {local(cs) if cs else 'not present (absence alone does not prove no conference)'}")
    print("=" * 78)

    events = []   # (utc_ts, who, text)
    for p in conv.get("participants", []):
        purpose = p.get("purpose", "?")
        who = purpose
        if purpose == "agent" and p.get("userId"):
            who = f"agent: {name_of(p['userId'])}"
        elif purpose in ("customer", "external"):
            who = purpose                         # deliberately no phone numbers / names
        elif p.get("participantName") and purpose not in ("customer", "external"):
            who = f"{purpose}: {p['participantName']}"

        for s in p.get("sessions", []):
            for seg in s.get("segments", []):
                txt = f"segment {seg.get('segmentType', '?')}"
                if seg.get("conference"):
                    txt += "  [conference: true]"
                if seg.get("disconnectType"):
                    txt += f"  (disconnect: {seg['disconnectType']})"
                if seg.get("segmentEnd"):
                    txt += f"  -> ends {local(seg['segmentEnd'])}"
                events.append((seg.get("segmentStart", ""), who, txt))
            for m in s.get("metrics", []):
                if m.get("name") in KEY_METRICS:
                    events.append((m.get("emitDate", ""), who, f"METRIC {m['name']} = {m.get('value')}"))

    events.sort(key=lambda e: e[0])
    print(f"{'Local time':<26} {'Participant':<30} Event")
    print("-" * 78)
    for ts, who, txt in events:
        print(f"{local(ts):<26} {who[:30]:<30} {txt}")
    print("-" * 78)
    print("Reminder: analytics show what Genesys recorded, not which button an agent clicked.")


# ---- Main -------------------------------------------------------------------
def main():
    client_id = os.environ.get("GENESYS_CLIENT_ID") or input("OAuth Client ID: ").strip()
    if not client_id:
        sys.exit("No client ID supplied.")

    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    save = "--save" in sys.argv

    token = sign_in(client_id)

    me = api_get(token, "/api/v2/users/me")
    print(f"\nSigned in as: {me.get('name')} <{me.get('email')}>  (region {REGION})\n")

    if not args:
        print("Sign-in works. Run again with a conversation ID to pull its details.")
        return

    cache = {}
    def name_of(uid):
        if uid not in cache:
            try:
                cache[uid] = api_get(token, f"/api/v2/users/{uid}").get("name", uid)
            except RuntimeError:
                cache[uid] = uid
        return cache[uid]

    for conv_id in args:
        try:
            conv = api_get(token, f"/api/v2/analytics/conversations/{conv_id}/details")
        except RuntimeError as e:
            print(f"{conv_id}: {e}")
            continue
        summarise(conv, name_of)
        if save:
            fn = f"conversation_{conv_id}.json"
            with open(fn, "w", encoding="utf-8") as f:
                json.dump(conv, f, indent=2)
            print(f"Raw JSON saved to {os.path.abspath(fn)} - keep it in an approved secure location.")


if __name__ == "__main__":
    main()
