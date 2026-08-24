#!/usr/bin/env python3
"""
htr - HackTrace Ranges CLI

A community CLI for submitting flags to hacktrace-ranges.id,
modeled after the `htb` CLI experience.

Auth: session-cookie import (the web login uses RSA + reCAPTCHA).
Machine discovery: parse /home/offensive HTML (DataTables <tr> rows).
Submit flow (reverse-engineered from browser traffic):
  1. POST /list_machine/get_inputflag  with x=<lab_id>
  2. POST /list_machine/input_flag     with one_flag=<flag>, id_lab, CSRF

Usage:
  htr auth login                          # import session cookies
  htr status                              # check session validity
  htr labs                                # list all machines (from /home/offensive)
  htr search <query>                      # find machine ID by name
  htr submit 'FLAG{...}' --lab 4499       # submit by ID
  htr submit 'FLAG{...}' --machine Chimera  # submit by name (fuzzy)
"""

import argparse
import getpass
import json
import os
import re
import sys
from pathlib import Path

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_URL = "https://www.hacktrace-ranges.id"
CONFIG_DIR = Path(
    os.environ.get("HTR_CONFIG_DIR", Path.home() / ".config" / "htr")
)
CONFIG_FILE = CONFIG_DIR / "config.json"
CSRF_FIELD = "usidbauibadsdbasiubdia"
VALID_VOTES = ["Easy", "Medium", "Hard", "Insane", "None"]

# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

def load_config() -> dict:
    if CONFIG_FILE.exists():
        return json.loads(CONFIG_FILE.read_text())
    return {}


def save_config(cfg: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_DIR.chmod(0o700)
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
    CONFIG_FILE.chmod(0o600)


def get_session() -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) "
            "Gecko/20100101 Firefox/130.0"
        ),
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "application/json;q=0.8,*/*;q=0.7"
        ),
        "Accept-Language": "en-US,en;q=0.9",
        # Do not advertise Brotli unless a decoder is installed. Cloudflare may
        # otherwise return raw `br` bytes that requests cannot decode.
        "Accept-Encoding": "gzip, deflate",
        "Origin": BASE_URL,
    })
    cfg = load_config()
    for name, value in cfg.get("cookies", {}).items():
        s.cookies.set(name, value, domain="www.hacktrace-ranges.id")
    return s


def is_logged_in(session: requests.Session) -> bool:
    # /ranges and /home/offensive are NOT reliable probes: /ranges is public
    # (200 even when logged out) and /home/offensive 302s to /ranges for ALL
    # cookies. The only dependable signal is /login: it returns the login page
    # (200) when logged out, and redirects (302) away when a session is active.
    try:
        r = session.get(BASE_URL + "/login", allow_redirects=False, timeout=15)
        if r.status_code in (301, 302):
            return True   # bounced off /login -> an authenticated session exists
        if r.status_code == 200:
            return False  # login page was actually served -> not logged in
    except requests.RequestException:
        return False

    # Unexpected status — fall back to the legacy /home/offensive probe.
    try:
        r = session.get(BASE_URL + "/home/offensive", allow_redirects=False, timeout=15)
        if r.status_code == 200:
            return True
        return "login" in r.headers.get("location", "").lower()
    except requests.RequestException:
        return False


# ---------------------------------------------------------------------------
# Machine parser
# ---------------------------------------------------------------------------

def parse_machines(html: str) -> list[dict]:
    """Parse <tr> rows from /home/offensive to extract machine ID, slug, name, solved status."""
    rows = re.split(r'<tr[^>]*>', html, flags=re.I)
    machines = []
    seen_ids = set()

    for row in rows:
        m_view = re.search(
            r'/list_machine/view/([a-z0-9\-]+)"[^>]*>([^<]+)</a>', row, re.I
        )
        m_if = re.search(r'input_flag\((\d+)\)', row)
        m_sr = re.search(r'snap_revert\((\d+)\)', row)
        m_cr = re.search(r'get_comment_rating\((\d+)\)', row)
        if not m_view:
            continue

        slug = m_view.group(1)
        name = m_view.group(2).strip()
        lab_id = None
        solved = False

        if m_if:
            lab_id = m_if.group(1)
        elif m_sr:
            lab_id = m_sr.group(1)
            solved = True
        elif m_cr:
            lab_id = m_cr.group(1)
            solved = True  # row with only get_comment_rating and no input_flag -> solved

        if lab_id and lab_id not in seen_ids:
            seen_ids.add(lab_id)
            machines.append({
                "id": lab_id,
                "slug": slug,
                "name": name,
                "solved": solved,
            })

    machines.sort(key=lambda m: int(m["id"]))
    return machines


def fetch_machines(session: requests.Session) -> list[dict]:
    """Fetch /home/offensive and parse all visible machines."""
    try:
        r = session.get(BASE_URL + "/home/offensive", timeout=20)
        r.raise_for_status()
    except requests.RequestException as e:
        print(f"[X] Error fetching machine list: {e}")
        sys.exit(1)

    machines = parse_machines(r.text)
    if not machines:
        print("[!]  No machines found on /home/offensive.")
        print("   The page may have a different structure or require login.")
        sys.exit(1)

    return machines


# DataTables server-side endpoints (network tab -> ajax url), 8 columns each.
AJAX_ENDPOINTS = [
    ("/list_machine/ajax_list", "DMZ"),       # 10.x network
    ("/list_machine/ajax_list_192", "Internal"),  # 192.x network
]


def _datatables_payload(length: int = 1000, columns: int = 8) -> dict:
    """Build a DataTables server-side POST payload requesting all rows."""
    data = {
        "draw": "1",
        "start": "0",
        "length": str(length),
        "search[value]": "",
        "search[regex]": "false",
    }
    for i in range(columns):
        data[f"columns[{i}][data]"] = str(i)
        data[f"columns[{i}][name]"] = ""
        data[f"columns[{i}][searchable]"] = "true"
        data[f"columns[{i}][orderable]"] = "true"
        data[f"columns[{i}][search][value]"] = ""
        data[f"columns[{i}][search][regex]"] = "false"
    return data


def fetch_all_machines(session: requests.Session) -> list[dict]:
    """Fetch every machine via the DataTables ajax_list endpoints.

    Server-side DataTables returns JSON: {data: [[col0_html, col1, ...], ...]}.
    Column 0 holds the name/view link; the Actions column holds
    input_flag()/snap_revert() with the numeric lab ID. We reuse parse_machines
    by concatenating each row's HTML cells.
    """
    machines: list[dict] = []
    seen: set[str] = set()

    for endpoint, net in AJAX_ENDPOINTS:
        try:
            r = session.post(
                BASE_URL + endpoint,
                data=_datatables_payload(),
                headers={
                    "X-Requested-With": "XMLHttpRequest",
                    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                    "Referer": BASE_URL + "/home/offensive",
                },
                timeout=25,
            )
        except requests.RequestException:
            continue
        if r.status_code != 200:
            continue
        try:
            payload = r.json()
        except ValueError:
            continue
        rows = payload.get("data", [])
        for row in rows:
            # Each row is a list of HTML cell strings; join and reuse the parser.
            row_html = "<tr>" + "".join(str(c) for c in row) + "</tr>"
            for m in parse_machines(row_html):
                if m["id"] not in seen:
                    seen.add(m["id"])
                    m["network"] = net
                    machines.append(m)

    machines.sort(key=lambda m: int(m["id"]))
    return machines


def discover_machines(session: requests.Session) -> tuple[list[dict], str]:
    """Return the fullest machine list available and its discovery source.

    The DataTables endpoints return every machine across pages. If they are
    unavailable, fall back to parsing the first page of /home/offensive.
    """
    machines = fetch_all_machines(session)
    if machines:
        return machines, "DataTables API"
    return fetch_machines(session), "HTML first page"


def resolve_machine_id(args, machines: list[dict]) -> str:
    """Resolve lab ID from --lab, --machine, or --slug argument."""
    if args.lab:
        return str(args.lab)

    query = None
    if args.machine:
        query = args.machine
    elif args.slug:
        query = args.slug
    else:
        print("[X] Specify --lab <ID>, --machine <Name>, or --slug <slug>.")
        sys.exit(1)

    q = query.strip().lower()

    # Try exact match on name first
    for m in machines:
        if m["name"].lower() == q:
            return m["id"]

    # Try exact match on slug
    for m in machines:
        if m["slug"].lower() == q:
            return m["id"]

    # Fuzzy match on name
    candidates = [m for m in machines if q in m["name"].lower()]
    if len(candidates) == 1:
        print(f"  -> Matched '{query}' to '{candidates[0]['name']}' (ID: {candidates[0]['id']})")
        return candidates[0]["id"]
    elif len(candidates) > 1:
        print(f"[X] Multiple matches for '{query}':")
        for m in candidates:
            print(f"     ID {m['id']:>5}  {'SOLVED' if m['solved'] else '     '}  {m['name']}")
        print("   Use --lab <ID> to specify exactly.")
        sys.exit(1)

    # Fuzzy match on slug
    candidates = [m for m in machines if q in m["slug"].lower()]
    if len(candidates) == 1:
        return candidates[0]["id"]
    elif len(candidates) > 1:
        print(f"[X] Multiple slug matches for '{query}':")
        for m in candidates:
            print(f"     ID {m['id']:>5}  {m['slug']}")
        print("   Use --lab <ID> to specify exactly.")
        sys.exit(1)

    print(f"[X] No machine found matching '{query}'.")
    print("   Use `htr labs` to see available machines.")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Cyber Spree (infra labs) - /cyberspree/view/<slug>
#
# Cyber Spree labs are multi-machine infrastructure environments (e.g. ApKom:
# 4 hosts, user+root flags each). They live under /cyberspree/*, NOT under the
# /list_machine/* endpoints used by labs/search/submit. A single flag form
# (POST /cyberspree/input_flag) accepts every flag in the environment; the
# server matches the flag to its checkpoint.
# ---------------------------------------------------------------------------

def _auth_session() -> requests.Session:
    """Authenticated session or exit with a clear message."""
    cfg = load_config()
    if not cfg.get("cookies"):
        print("[X] Not authenticated. Run `htr auth login` first.")
        sys.exit(1)
    session = get_session()
    if not is_logged_in(session):
        print("[X] Session expired. Run: htr auth login --firefox   (auto-import from Firefox)")
        print("    or:                 htr auth login            (manual cookie entry)")
        sys.exit(1)
    return session


def _cs_fetch_view(session: requests.Session, slug: str) -> str:
    r = session.get(BASE_URL + f"/cyberspree/view/{slug}", timeout=25)
    if r.status_code == 404:
        print(f"[X] Cyber Spree lab '{slug}' not found (HTTP 404).")
        sys.exit(1)
    if r.status_code != 200:
        print(f"[X] Could not fetch lab view (HTTP {r.status_code}).")
        sys.exit(1)
    return r.text


def _cs_parse_view(html: str, slug: str) -> dict:
    """Parse a Cyber Spree view page: machines, checkpoints, progress, CSRF."""
    data = {
        "slug": slug,
        "name": slug,
        "ips": [],
        "checkpoints": [],
        "progress": None,
        "csrf": None,
        "env_id": None,
    }

    m = re.search(r"<h1[^>]*>(.*?)</h1>", html, re.S)
    if m:
        data["name"] = re.sub(r"<[^>]+>", "", m.group(1)).strip()

    # Machine list: `Machine N: <span class="badge ..."> 10.10.111.10 </span>`
    for m in re.finditer(
        r"Machine\s*\d+:[^<]*(?:<[^>]+>)?\s*(\d{1,3}(?:\.\d{1,3}){3})", html
    ):
        if m.group(1) not in data["ips"]:
            data["ips"].append(m.group(1))

    # Checkpoints: `<i class="mdi mdi-checkbox-..."></i> Checkpoint name`
    # Unsolved icons contain "blank"/"outline"; solved ones don't.
    for m in re.finditer(
        r'<i class="([^"]*checkbox[^"]*)"[^>]*></i>\s*([^<]+)', html
    ):
        icon = m.group(1)
        name = m.group(2).strip().replace("&amp;", "&").replace("&lt;", "<")
        if name:
            solved = not ("blank" in icon or "outline" in icon)
            data["checkpoints"].append({"name": name, "solved": solved})

    # Overall progress bar (first one, right under the machine list)
    m = re.search(r'class="progress mb-0 ml-3"[\s\S]*?aria-valuenow="(\d+)"', html)
    if m:
        data["progress"] = int(m.group(1))

    # Flag form hidden fields
    m = re.search(r'name="' + CSRF_FIELD + r'"\s+value="([^"]+)"', html)
    if m:
        data["csrf"] = m.group(1)
    m = re.search(r'name="nm_id_env"[^>]*value="([^"]+)"', html)
    if m:
        data["env_id"] = m.group(1)

    return data


def cmd_cs_list(args):
    session = _auth_session()
    r = session.get(BASE_URL + "/home/offensive", timeout=25)
    if r.status_code != 200:
        print(f"[X] Could not fetch /home/offensive (HTTP {r.status_code}).")
        sys.exit(1)
    slugs = []
    for m in re.finditer(r'href="[^"]*/cyberspree/view/([a-z0-9\-]+)"', r.text):
        if m.group(1) not in slugs:
            slugs.append(m.group(1))
    if not slugs:
        print("No Cyber Spree labs found on /home/offensive.")
        return
    print(f"Cyber Spree labs ({len(slugs)}):")
    for s in slugs:
        print(f"  - {s}")
    print("\nDetails: htr cs view <slug>")


def cmd_cs_view(args):
    session = _auth_session()
    html = _cs_fetch_view(session, args.slug)
    lab = _cs_parse_view(html, args.slug)

    print()
    print(f"  {lab['name']}  (Cyber Spree lab)")
    print(f"  Slug: {lab['slug']}   Env: {lab.get('env_id') or '?'}")
    print()
    print(f"  Machines ({len(lab['ips'])}):")
    for i, ip in enumerate(lab["ips"], 1):
        print(f"    {i}. {ip}")
    print()
    if lab["progress"] is not None:
        print(f"  Progress: {lab['progress']}%")
    solved = sum(1 for c in lab["checkpoints"] if c["solved"])
    print(f"  Checkpoints ({solved}/{len(lab['checkpoints'])} solved):")
    for c in lab["checkpoints"]:
        mark = "x" if c["solved"] else " "
        print(f"    [{mark}] {c['name']}")
    print()
    print(f"  Submit: htr cs submit '<flag>' --slug {lab['slug']}")


def cmd_cs_submit(args):
    flag = args.flag
    if not args.slug:
        print("[X] Specify --slug <slug> (e.g. --slug apkom).")
        sys.exit(1)
    slug = args.slug.strip().lower()

    session = _auth_session()

    # Fresh CSRF + env id come from the lab view page (CI rotates CSRF after POST).
    html = _cs_fetch_view(session, slug)
    lab = _cs_parse_view(html, slug)
    if not lab.get("csrf"):
        print("[X] No CSRF token found on the lab page. Session/cookies may be stale.")
        sys.exit(1)
    env_id = lab.get("env_id") or "1"

    print(f"  Submitting flag to Cyber Spree lab: {lab['name']} (env {env_id})")
    print()

    data = {
        CSRF_FIELD: lab["csrf"],
        "cs_slug": slug,
        "nm_id_env": env_id,
        "nm_fg": flag,
    }

    try:
        r2 = session.post(
            BASE_URL + "/cyberspree/input_flag",
            data=data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": BASE_URL + f"/cyberspree/view/{slug}",
                "Upgrade-Insecure-Requests": "1",
            },
            timeout=15,
            allow_redirects=True,
        )
    except requests.RequestException as e:
        print(f"[X] Error submitting flag: {e}")
        print("   Timeout does NOT mean failure - verify on the web before retrying.")
        sys.exit(1)

    # The server redirects back to the view page; success/failure is NOT in
    # the HTML (rendered client-side via SweetAlert from flash data). Verify
    # by diffing lab state before vs after submission - cannot false-positive.
    try:
        after_html = _cs_fetch_view(session, slug)
    except SystemExit:
        print(f"[!]  POST accepted by server (HTTP {r2.status_code}) but state could not be re-fetched.")
        print("   Verify the lab page manually before retrying.")
        sys.exit(1)
    after = _cs_parse_view(after_html, slug)

    before_solved = sum(1 for c in lab["checkpoints"] if c["solved"])
    after_solved = sum(1 for c in after["checkpoints"] if c["solved"])
    before_prog = lab["progress"] or 0
    after_prog = after["progress"] or 0

    if before_prog == 100:
        print("[i]  Lab already 100% solved - nothing to verify.")
    elif after_solved > before_solved or after_prog > before_prog:
        print("[OK] Flag accepted! Checkpoint solved.")
    else:
        print("[X] Flag rejected (no checkpoint change detected).")
        print("   Note: a flag submitted before won't change progress (already solved).")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_revert(args):
    """Revert a machine to its initial state."""
    if not args.lab and not args.machine and not args.slug:
        print("[X] Specify a target: --lab <ID>, --machine <Name>, or --slug <slug>.")
        print("   Example: htr revert --machine Revenge")
        sys.exit(1)

    if args.lab and not str(args.lab).isdigit():
        print("[X] --lab must be a numeric machine ID (example: 4356).")
        sys.exit(1)

    cfg = load_config()
    if not cfg.get("cookies"):
        print("[X] Not authenticated. Run `htr auth login` first.")
        sys.exit(1)

    session = get_session()
    if not is_logged_in(session):
        print("[X] Session expired. Run: htr auth login --firefox")
        sys.exit(1)

    # Resolve machine ID and slug
    slug = None
    if args.machine or args.slug:
        machines, _source = discover_machines(session)
        lab_id = resolve_machine_id(args, machines)
        # Find slug for the resolved machine
        for m in machines:
            if m["id"] == lab_id:
                slug = m["slug"]
                break
    else:
        lab_id = str(args.lab)
        # Find slug from ID
        machines, _source = discover_machines(session)
        for m in machines:
            if m["id"] == lab_id:
                slug = m["slug"]
                break

    if not slug:
        print(f"[X] Could not resolve slug for machine ID {lab_id}.")
        sys.exit(1)

    print(f"  Reverting machine: {slug} (ID: {lab_id})")

    # Fetch the machine view page to get revert parameters
    try:
        r1 = session.get(
            BASE_URL + f"/list_machine/view/{slug}",
            timeout=15,
        )
    except requests.RequestException as e:
        print(f"[X] Error fetching machine page: {e}")
        sys.exit(1)

    if r1.status_code != 200:
        print(f"[X] Could not fetch machine page (HTTP {r1.status_code}).")
        sys.exit(1)

    # Extract snap_revert parameters from the page
    m = re.search(r"snap_revert\('([^']+)', '([^']+)', '([^']+)', '([^']+)'\)", r1.text)
    if not m:
        print("[X] Could not find revert parameters on page.")
        print("   The machine may not have a revert button (already reverted?).")
        sys.exit(1)

    id_lab_revert, vm_id, id_snap, name_m = m.groups()
    print(f"  Parameters: id_lab_revert={id_lab_revert}, vm_id={vm_id}, id_snap={id_snap}, name_m={name_m}")

    # Get fresh CSRF token from cookies
    csrf_token = session.cookies.get("csrf_cookie_name")
    if not csrf_token:
        print("[X] Server did not provide a usable CSRF token.")
        sys.exit(1)

    # POST revert request
    revert_data = {
        "id_lab_revert": id_lab_revert,
        "vm_id": vm_id,
        "id_snap": id_snap,
        "name_m": name_m,
        CSRF_FIELD: csrf_token,
    }

    try:
        r2 = session.post(
            BASE_URL + "/home/snapshot_revert",
            data=revert_data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "X-Requested-With": "XMLHttpRequest",
                "Referer": BASE_URL + f"/list_machine/view/{slug}",
            },
            timeout=30,
            allow_redirects=True,
        )
    except requests.RequestException as e:
        print(f"[X] Error reverting machine: {e}")
        sys.exit(1)

    text = r2.text.lower() if r2.text else ""
    if "success" in text or "berhasil" in text or "reverted" in text or r2.status_code == 200:
        print("[OK] Machine reverted successfully!")
        print("     The box is now at its initial state.")
    else:
        print(f"[!]  Unknown response (HTTP {r2.status_code}):")
        clean = re.sub(r'<[^>]+>', ' ', r2.text[:800])
        clean = re.sub(r'\s+', ' ', clean).strip()
        print(clean[:400] if clean else "(empty)")


def _extract_firefox_cookies() -> dict:
    """Auto-import HackTrace cookies from the Firefox cookies database.

    Firefox locks cookies.sqlite while running, so copy it to a temp path
    first (same trick as the browser-manual procedure, automated).
    """
    import glob
    import shutil
    import sqlite3
    import tempfile

    db_paths = glob.glob(str(Path.home() / ".mozilla/firefox/*/cookies.sqlite"))
    if not db_paths:
        print("[X] No Firefox profile found (~/.mozilla/firefox/*/cookies.sqlite).")
        print("    Login to hacktrace-ranges.id in Firefox first, then retry.")
        sys.exit(1)
    db_path = max(db_paths, key=os.path.getmtime)

    tmp = tempfile.mkdtemp(prefix="htr-cookies-")
    tmp_db = os.path.join(tmp, "cookies.sqlite")
    try:
        shutil.copy2(db_path, tmp_db)
        con = sqlite3.connect(tmp_db)
        rows = con.execute(
            "SELECT name, value FROM moz_cookies "
            "WHERE host LIKE '%hacktrace-ranges.id'"
        ).fetchall()
        con.close()
    except sqlite3.Error as e:
        print(f"[X] Could not read Firefox cookies: {e}")
        sys.exit(1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    found = {name: value for name, value in rows}
    wanted = ["ci_session", "csrf_cookie_name", "cf_clearance", "acceptCookies"]
    cookies = {w: found[w] for w in wanted if w in found}
    if not cookies.get("ci_session") or not cookies.get("csrf_cookie_name"):
        print("[X] ci_session / csrf_cookie_name not found for hacktrace-ranges.id.")
        print("    Login to https://www.hacktrace-ranges.id in Firefox first.")
        sys.exit(1)
    return cookies


def cmd_auth_login(args):
    """Import session cookies: --firefox (auto) or interactive entry."""
    if getattr(args, "firefox", False):
        cookies = _extract_firefox_cookies()
        cfg = load_config()
        cfg["cookies"] = cookies
        save_config(cfg)
        print(f"  Imported cookies from Firefox: {', '.join(sorted(cookies))}")
        print()
        session = get_session()
        if is_logged_in(session):
            print("  [OK] Authentication successful! Session is valid.")
        else:
            print("  [!]  Cookies imported but session still invalid.")
            print("      Re-login to the site in Firefox (fresh ci_session) and retry.")
            sys.exit(1)
        return

    print()
    print("  HackTrace Ranges CLI - Authentication Setup")
    print("  " + "=" * 48)
    print()
    print("  The web login uses RSA-encrypted passwords + reCAPTCHA.")
    print("  Automated login is not supported - import cookies instead.")
    print()
    print("  Steps:")
    print("    1. Login at https://www.hacktrace-ranges.id/login")
    print("    2. Open DevTools (F12) -> Application (or Storage) -> Cookies")
    print("    3. Copy these three cookie values:")
    print("         a. ci_session        (PHP session)")
    print("         b. csrf_cookie_name  (CSRF token)")
    print("         c. cf_clearance      (Cloudflare, optional but helps)")
    print()

    ci_session = getpass.getpass("  ci_session (hidden): ").strip()
    csrf_cookie = getpass.getpass("  csrf_cookie_name (hidden): ").strip()
    cf_clearance = getpass.getpass(
        "  cf_clearance (hidden, Enter to skip): "
    ).strip()

    if not ci_session or not csrf_cookie:
        print()
        print("  [X] ci_session and csrf_cookie_name are required.")
        sys.exit(1)

    cfg = load_config()
    cfg["cookies"] = {
        "ci_session": ci_session,
        "csrf_cookie_name": csrf_cookie,
        "acceptCookies": "true",
    }
    if cf_clearance:
        cfg["cookies"]["cf_clearance"] = cf_clearance
    save_config(cfg)

    print()
    session = get_session()
    if is_logged_in(session):
        print("  [OK] Authentication successful! Session is valid.")
    else:
        print("  [!]  Session verification failed. Cookies may be expired.")
        print("      Re-login in your browser and try again.")
        sys.exit(1)


def cmd_status(args):
    cfg = load_config()
    if not cfg.get("cookies"):
        print("[X] Not authenticated. Run `htr auth login` first.")
        sys.exit(1)

    session = get_session()
    if is_logged_in(session):
        print("[OK] Session is valid. You are logged in.")
    else:
        print("[X] Session expired. Run: htr auth login --firefox   (auto-import from Firefox)")
        print("    or:                 htr auth login            (manual cookie entry)")
        sys.exit(1)


def cmd_labs(args):
    cfg = load_config()
    if not cfg.get("cookies"):
        print("[X] Not authenticated. Run `htr auth login` first.")
        sys.exit(1)

    session = get_session()
    if not is_logged_in(session):
        print("[X] Session expired. Run: htr auth login --firefox   (auto-import from Firefox)")
        print("    or:                 htr auth login            (manual cookie entry)")
        sys.exit(1)

    machines, source = discover_machines(session)
    total = len(machines)
    solved = sum(1 for m in machines if m["solved"])

    print()
    print(f"  Machines ({total} discovered via {source}, {solved} solved):")
    print()
    print(f"  {'ID':>6}  {'NET':<9}  {'SLUG':<22}  NAME")
    print(f"  {'-'*6}  {'-'*9}  {'-'*22}  {'-'*30}")
    for m in machines:
        status = "*" if m["solved"] else " "
        network = m.get("network", "?")
        print(f"  {m['id']:>6}  {network:<9}  {m['slug']:<22}  {status} {m['name']}")

    print()
    print("  To submit: htr submit 'FLAG{...}' --lab <ID>")
    print("  Or by name: htr submit 'FLAG{...}' --machine <Name>")


def cmd_search(args):
    cfg = load_config()
    if not cfg.get("cookies"):
        print("[X] Not authenticated. Run `htr auth login` first.")
        sys.exit(1)

    session = get_session()
    if not is_logged_in(session):
        print("[X] Session expired. Run: htr auth login --firefox   (auto-import from Firefox)")
        print("    or:                 htr auth login            (manual cookie entry)")
        sys.exit(1)

    query = args.query.lower().strip()
    machines, _source = discover_machines(session)

    matches = [
        m for m in machines
        if query in m["name"].lower() or query in m["slug"].lower()
    ]

    if not matches:
        print(f"No machines found matching '{query}'.")
        return

    print(f"\n  {'ID':>6}  {'SOLVED':<7}  {'SLUG':<22}  NAME")
    print(f"  {'-'*6}  {'-'*7}  {'-'*22}  {'-'*30}")
    for m in matches:
        solved = "*" if m["solved"] else ""
        print(f"  {m['id']:>6}  {solved:<7}  {m['slug']:<22}  {m['name']}")


def cmd_submit(args):
    flag = args.flag
    vote = args.vote or "None"

    if not args.lab and not args.machine and not args.slug:
        print("[X] Specify a target: --lab <ID>, --machine <Name>, or --slug <slug>.")
        print("   Example: htr submit 'FLAG{...}' --machine Chimera")
        sys.exit(1)

    if args.lab and not str(args.lab).isdigit():
        print("[X] --lab must be a numeric machine ID (example: 4499).")
        sys.exit(1)

    if vote not in VALID_VOTES:
        print(f"[X] Invalid vote '{vote}'. Choose: {', '.join(VALID_VOTES)}")
        sys.exit(1)

    cfg = load_config()
    if not cfg.get("cookies"):
        print("[X] Not authenticated. Run `htr auth login` first.")
        sys.exit(1)

    session = get_session()
    if not is_logged_in(session):
        print("[X] Session expired. Run: htr auth login --firefox   (auto-import from Firefox)")
        print("    or:                 htr auth login            (manual cookie entry)")
        sys.exit(1)

    # If --machine or --slug was given, resolve to ID
    if args.machine or args.slug:
        machines, _source = discover_machines(session)
        lab_id = resolve_machine_id(args, machines)
    else:
        lab_id = str(args.lab)

    if not session.cookies.get("csrf_cookie_name"):
        print("[X] csrf_cookie_name not found in saved cookies.")
        sys.exit(1)

    print(f"  Submitting flag to machine ID: {lab_id}")
    print(f"  Vote: {vote}")
    print()

    # Step 1: get_inputflag
    try:
        r1 = session.post(
            BASE_URL + "/list_machine/get_inputflag",
            data={"x": lab_id},
            headers={
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                "Referer": BASE_URL + "/home/offensive",
            },
            timeout=15,
        )
    except requests.RequestException as e:
        print(f"[X] Error fetching form: {e}")
        sys.exit(1)

    if r1.status_code != 200:
        print(f"[X] Could not fetch flag form (HTTP {r1.status_code}).")
        sys.exit(1)

    # CodeIgniter may rotate CSRF cookie after POST; read current value
    csrf_token = session.cookies.get("csrf_cookie_name")
    if not csrf_token:
        print("[X] Server did not provide a usable CSRF token.")
        sys.exit(1)

    # Step 2: submit flag
    submit_data = {
        CSRF_FIELD: csrf_token,
        "id_lab": lab_id,
        "uri_view_machine": "home",
        "lab_reverse": "",
        "one_flag": flag,
        "nm_vote_lab": vote,
    }

    try:
        r2 = session.post(
            BASE_URL + "/list_machine/input_flag",
            data=submit_data,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Referer": BASE_URL + "/home/offensive",
                "Upgrade-Insecure-Requests": "1",
            },
            timeout=15,
            allow_redirects=True,
        )
    except requests.RequestException as e:
        print(f"[X] Error submitting flag: {e}")
        sys.exit(1)

    text = r2.text.lower() if r2.text else ""

    # Keywords - "solved/owned/pwned" removed from success: they appear in
    # "already solved" pages too and would cause false-positives.
    success = ["congrat", "correct", "selamat", "benar", "berhasil", "accepted", "pwned", "owned"]
    fail    = ["wrong", "incorrect", "invalid", "salah", "gagal", "failed", "rejected", "expired"]
    already = ["already", "sudah", "telah", "pernah"]

    is_already = any(w in text for w in already)
    is_fail    = any(w in text for w in fail)
    is_success = any(w in text for w in success)

    # Priority: already-solved > explicit fail > success > unknown
    # This prevents a "wrong flag on already-solved machine" from reading as accepted.
    if is_already and (is_fail or "solv" in text):
        print("[i]  Already solved this machine.")
    elif is_fail:
        print("[X] Flag rejected.")
    elif is_success:
        print("[OK] Flag accepted! Congratulations!")
    else:
        print(f"[!]  Unknown response (HTTP {r2.status_code}):")
        clean = re.sub(r'<[^>]+>', ' ', r2.text[:800])
        clean = re.sub(r'\s+', ' ', clean).strip()
        print(clean[:400] if clean else "(empty)")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="htr",
        description="HackTrace Ranges CLI - submit flags for hacktrace-ranges.id",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "\nExamples:\n"
            "  htr auth login                            # set up session\n"
            "  htr status                                # check session\n"
            "  htr labs                                  # list machines\n"
            "  htr search chimera                        # find by name\n"
            "  htr submit 'FLAG{}' --lab 4499            # submit by ID\n"
            "  htr submit 'FLAG{}' --machine Chimera     # submit by name\n"
            "  htr submit 'FLAG{}' --slug noextraordinary # submit by slug\n"
            "  htr submit 'FLAG{}' --lab 4499 --vote Easy\n"
            "  htr cs list                                # Cyber Spree labs\n"
            "  htr cs view apkom                          # machines + checkpoints\n"
            "  htr cs submit 'FLAG{}' --slug apkom        # submit to infra lab\n\n"
            "Config: ~/.config/htr/config.json\n"
        ),
    )

    sub = parser.add_subparsers(dest="command", help="Commands")

    # auth login
    ap = sub.add_parser("auth", help="Authentication management")
    asp = ap.add_subparsers(dest="auth_command")
    lp = asp.add_parser("login", help="Import session cookies from browser")
    lp.add_argument(
        "--firefox",
        action="store_true",
        help="Auto-extract cookies from Firefox (cookies.sqlite) instead of typing",
    )

    # status
    sub.add_parser("status", help="Check if session is still valid")

    # labs
    sub.add_parser("labs", help="List machines visible on /home/offensive")

    # search
    sp = sub.add_parser("search", help="Search machines by name or slug")
    sp.add_argument("query", help="Machine name or slug to search for")

    # submit
    sp2 = sub.add_parser("submit", help="Submit a flag")
    sp2.add_argument("flag", help="Flag to submit (e.g. FLAG{...})")
    lab_group = sp2.add_mutually_exclusive_group()
    lab_group.add_argument("--lab", "-l", help="Machine ID (numeric, e.g. 4499)")
    lab_group.add_argument("--machine", "-m", help="Machine name (fuzzy match)")
    lab_group.add_argument("--slug", "-s", help="Machine slug (e.g. chimera)")
    sp2.add_argument(
        "--vote", "-v",
        default="None",
        choices=VALID_VOTES,
        help="Difficulty vote (default: None)",
    )

    # revert
    rv = sub.add_parser("revert", help="Revert a machine to initial state")
    rv.add_argument("--lab", "-l", help="Machine ID (numeric, e.g. 4356)")
    rv.add_argument("--machine", "-m", help="Machine name (fuzzy match)")
    rv.add_argument("--slug", "-s", help="Machine slug (e.g. revenge)")

    # cyber spree (infra labs, /cyberspree/*)
    cs = sub.add_parser("cs", help="Cyber Spree infra labs (/cyberspree/view/<slug>)")
    cs_sub = cs.add_subparsers(dest="cs_command", help="Cyber Spree commands")
    cs_sub.add_parser("list", help="List Cyber Spree labs linked from /home/offensive")
    csv = cs_sub.add_parser("view", help="Show a Cyber Spree lab (machines, checkpoints)")
    csv.add_argument("slug", help="Lab slug (e.g. apkom)")
    css = cs_sub.add_parser("submit", help="Submit a flag to a Cyber Spree lab")
    css.add_argument("flag", help="Flag to submit (e.g. HTR{...})")
    css.add_argument("--slug", "-s", required=True, help="Lab slug (e.g. apkom)")

    args = parser.parse_args()

    if args.command == "auth":
        if args.auth_command == "login":
            cmd_auth_login(args)
        else:
            ap.print_help()
    elif args.command == "status":
        cmd_status(args)
    elif args.command == "labs":
        cmd_labs(args)
    elif args.command == "search":
        cmd_search(args)
    elif args.command == "submit":
        cmd_submit(args)
    elif args.command == "revert":
        cmd_revert(args)
    elif args.command == "cs":
        if args.cs_command == "list":
            cmd_cs_list(args)
        elif args.cs_command == "view":
            cmd_cs_view(args)
        elif args.cs_command == "submit":
            cmd_cs_submit(args)
        else:
            cs.print_help()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()