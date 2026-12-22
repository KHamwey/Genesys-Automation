# Genesys Automation Toolkit (`gx.py`)

Command-line toolkit for investigating Genesys Cloud tickets at Excelsior University.
It calls the Genesys Cloud Platform API **as you** (your own login), so every request
is attributable to you in the Genesys audit log.

- **Org / region:** Excelsior University, Genesys Cloud **US West (Oregon), usw2**
- **Location:** `C:\Users\khamwey\Documents\Genesys Automation`
- **Requirements:** Python 3.12 (standard library only; nothing else to install)
- **Mode:** read-only. No command changes anything in Genesys.

---

## Commands at a glance

### Investigation

| Shortcut | Long form | What it does |
|---|---|---|
| `gcall <id> [<id> ...]` | `py gx.py call` | Call timeline in Eastern time: IVR, queue, agent segments, holds, transfers, conferences and key metrics (`nConsult`, `nConsultTransferred`, `nBlindTransferred`, talk/hold/wrap-up). Several IDs at once. `--save` writes the raw JSON locally. |
| `gagent <alias\|email\|name>` | `py gx.py agent` | Agent health check: account, presence and routing status, station/phone, queues (joined on/off), skills, languages, roles, recent conversations, and flags for common problems. `--days N` widens the recent-calls window (default 1). |
| `gaudit [text]` | `py gx.py audit` | Who changed what: Architect (flows, prompts) and Routing (queues) changes with old -> new values. Options: `--from YYYY-MM-DD`, `--to YYYY-MM-DD`, `--days N` (default 7), `--service Architect,Routing`. Optional text filters on the changed item's name. |
| `gflow "<flow name>"` | `py gx.py flow` | Architect flow version / publish history: who published each version and when. Options: `--from`, `--to`. |
| `gwho` | `py gx.py whoami` | Shows who you are signed in as. |

### Housekeeping

| Command | What it does |
|---|---|
| `py gx.py status` | Shows how long the saved sign-in has left. |
| `py gx.py login` | Forces a fresh browser sign-in (required after OAuth scope changes). |
| `py gx.py logout` | Deletes the saved sign-in. |
| `py gx.py update` | Pulls the newest `gx.py` and `README.md` from the OneDrive Cowork folder. |
| `py gx.py help` | Lists all commands. |

---

## Examples

```powershell
# Was a call conferenced or transferred? (SOP: Genesys Cloud API Explorer Process)
gcall c3e226c1-beca-4aab-bb72-86c9a4736bb4

# "Agent isn't getting calls"
gagent mmoran
gagent mmoran --days 7

# What changed during an incident, and who changed it?
gaudit --from 2026-12-13 --to 2026-12-17
gaudit Attendant --from 2026-12-13 --to 2026-12-17 --service Architect

# Publish history for a call flow
gflow "Main Auto Attendant" --from 2026-12-13 --to 2026-12-17
```

### Reading the output

- **`gcall`**: `ivr ... disconnect=system` with no `acd`/`agent` rows means the caller never reached a queue. `[conference]` marks conference segments. Rows marked `<<<` are the transfer metrics from the SOP. Analytics show what Genesys *recorded*, not which button an agent clicked.
- **`gagent`**: Presence *Available* is not *On Queue*; agents only receive queue (ACD) calls when On Queue. `[off]` queues are memberships the agent has toggled off. Flags list likely causes (no station, all queues off, NOT_RESPONDING).
- **`gaudit`**: A change goes live at **Publish**. Checkout/Save/Checkin are drafting steps; Revert discards a draft. "Unknown user" means the account's name is not visible to you (deleted, another division, or a vendor account); the full ID is printed at the end.

---

## First-time setup (already done on Kyle's PC)

1. **Python**: `winget install Python.Python.3.12`, then open a new PowerShell window.
2. **Files**: put `gx.py` (and this README) in `C:\Users\khamwey\Documents\Genesys Automation`.
3. **Shortcuts**: add to your PowerShell profile (`notepad $PROFILE`), then open a new window:

   ```powershell
   $GxPath = "C:\Users\khamwey\Documents\Genesys Automation\gx.py"
   $env:GENESYS_CLIENT_ID = "<OAuth client ID>"
   function gwho   { py $GxPath whoami }
   function gcall  { py $GxPath call  @args }
   function gagent { py $GxPath agent @args }
   function gaudit { py $GxPath audit @args }
   function gflow  { py $GxPath flow  @args }
   ```

   If PowerShell says running scripts is disabled: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

4. **Sign in**: run any command; the browser opens once for the normal Genesys login.

---

## Sign-in and security

- **Grant type:** OAuth **Code Authorization with PKCE**. No client secret exists or is stored.
- **Identity:** calls run as the signed-in user, with that user's permissions. Changes and lookups are attributed to you.
- **Saved sign-in:** encrypted with Windows DPAPI (readable only by your Windows account) at
  `%LOCALAPPDATA%\GenesysAutomation\token.bin`. Valid for the OAuth client's **Token Duration** (set to 86400 s = 24 h). When it expires the browser opens once.
- **Redirect URI** on the OAuth client must be exactly `http://localhost:8080/callback`.
- **Personal data:** caller phone numbers, ANI and DNIS are never printed. `--save` writes full raw JSON; keep it only in an approved secure location and use redacted excerpts in Helix.

### OAuth client scopes

The client's scopes cap what the tool can do; Genesys still enforces your own role permissions.

| Scope | Used by |
|---|---|
| `analytics:readonly` | `gcall`, recent calls in `gagent` |
| `users:readonly` | user lookups and names |
| `routing:readonly` | queues, members, skills |
| `audits:readonly` | `gaudit` |
| `architect:readonly` | `gflow` |
| `authorization:readonly` | Roles section in `gagent` |
| `telephony:readonly` / `stations:readonly` | station / phone names |
| `presence:readonly`, `groups:readonly`, `oauth:readonly`, `organization:readonly`, `integrations:readonly`, `conversations:readonly`, `notifications` | supporting lookups and future features |

Not granted on purpose: recording scopes (student data) and any write scope (no `:readonly` suffix). Add write scopes one at a time only when a specific update command is built.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `py` not recognised | Close and reopen PowerShell after installing Python. |
| `gagent` etc. not recognised | Run `. $PROFILE` or open a new PowerShell window. |
| Browser opens every time | Run `py gx.py status`; check the `[sign-in]` message; confirm Token Duration on the OAuth client. |
| `Port 8080 is already in use` | Close whatever is using port 8080 and retry. |
| `HTTP 401` | Run `py gx.py login`. |
| `HTTP 403` | The OAuth client is missing a scope (see table above) or your role lacks the permission. After adding scopes: `py gx.py logout` then `py gx.py login`. |
| `HTTP 404` | Check the ID/name, region (usw2) and that the data still exists. |
| `HTTP 429` | Rate limited; wait a minute and retry. |
| `No Genesys user found` | Use the full email address. |

---

## Updating

New versions are delivered to the OneDrive Cowork folder. Pull them with:

```powershell
py gx.py update
```

---

## Roadmap

- `gqueue <name>`: live queue snapshot (who's on queue, waiting calls, longest wait)
- `gphone <user|station>`: phone, station and edge health
- `gx` interactive mode: sign in once and type commands at a prompt
- Endpoint inventory mapped to common ticket types
- Write commands (with dry-run and change log) once read-only coverage is complete

---

## Reference

- SOP: *Genesys Cloud API Explorer Process* (Infrastructure SharePoint, Process Documentation - KH)
- Genesys API Explorer: https://developer.genesys.cloud/devapps/api-explorer
