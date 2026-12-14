"""
MSP KEV Device Watcher
Matches CISA's Known Exploited Vulnerabilities (KEV) catalog against a Google Sheets
inventory of client edge devices / software and posts Slack alerts. An "Alert Log" tab in
the same sheet stops repeat alerts and doubles as a remediation tracker.
"""
import functions_framework
import requests
import os
import re
from datetime import datetime, timezone, timedelta, date
import google.auth
from googleapiclient.discovery import build

# ---- Configuration (Cloud Run environment variables) -------------------------------------
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL")
GOOGLE_SHEET_ID = os.environ.get("GOOGLE_SHEET_ID")
DEVICES_RANGE = os.environ.get("DEVICES_RANGE", "Devices!A2:F")
ALERT_LOG_TAB = os.environ.get("ALERT_LOG_TAB", "Alert Log")
LOOKBACK_DAYS = int(os.environ.get("LOOKBACK_DAYS", "30"))
MAX_ALERTS_PER_RUN = int(os.environ.get("MAX_ALERTS_PER_RUN", "20"))
SEND_HEARTBEAT = os.environ.get("SEND_HEARTBEAT", "false").lower() == "true"
KEV_URL = os.environ.get(
    "KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
KEV_FALLBACK_URL = os.environ.get(
    "KEV_FALLBACK_URL", "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")

ALERT_LOG_HEADERS = ["Alerted (UTC)", "CVE", "Client", "Vendor", "Product", "Version",
                     "KEV Date Added", "CISA Due Date", "Ransomware Use", "Status", "Tech Notes"]
HTTP_HEADERS = {"User-Agent": "MSP-KEV-Device-Watcher/1.0"}

# ---- Matching dictionaries --------------------------------------------------------------
# Words ignored when comparing vendor names ("Palo Alto Networks" == "Palo Alto")
STOPWORDS = {"inc", "corp", "corporation", "llc", "ltd", "co", "company", "networks", "network",
             "technologies", "technology", "software", "systems", "the", "plc", "gmbh"}

# Vendor names that CISA and your techs may write differently
VENDOR_EQUIVALENTS = [
    {"ivanti", "pulse secure", "pulsesecure"},
    {"citrix", "netscaler"},
    {"vmware", "broadcom"},
    {"hp", "hpe", "hewlett packard", "hewlett packard enterprise"},
    {"connectwise", "screenconnect"},
    {"progress", "moveit"},
    {"solarwinds", "serv u"},
    {"cisco", "meraki"},
]

# Per-vendor product nicknames -> how CISA names the product in KEV.
# Keys and values are normalized (lowercase, punctuation -> spaces). Extend freely.
PRODUCT_ALIASES = {
    "fortinet": {"fortigate": ["fortios"], "firewall": ["fortios"], "ssl vpn": ["fortios", "fortiproxy"],
                 "vpn": ["fortios", "fortiproxy"], "ems": ["forticlient ems", "forticlientems"]},
    "sonicwall": {"firewall": ["sonicos"], "tz": ["sonicos"], "nsa": ["sonicos"], "nsv": ["sonicos"],
                  "ssl vpn": ["sonicos", "sma100", "sma 100"], "sma": ["sma100", "sma 100", "sma1000", "sma 1000", "secure mobile access"]},
    "palo alto": {"firewall": ["pan os"], "globalprotect": ["pan os"], "pa": ["pan os"], "panorama": ["pan os"]},
    "cisco": {"asa": ["adaptive security appliance", "asa"], "ftd": ["firepower threat defense"],
              "firepower": ["firepower threat defense", "adaptive security appliance"],
              "anyconnect": ["adaptive security appliance"], "router": ["ios xe", "ios"], "switch": ["ios xe", "ios"]},
    "ivanti": {"vpn": ["connect secure", "pulse connect secure", "policy secure"], "ics": ["connect secure"],
               "pulse": ["pulse connect secure", "connect secure"], "epmm": ["endpoint manager mobile"],
               "mobileiron": ["endpoint manager mobile", "mobileiron"], "epm": ["endpoint manager"]},
    "citrix": {"netscaler": ["netscaler", "adc", "gateway"], "adc": ["adc", "netscaler"], "gateway": ["gateway", "netscaler"],
               "sharefile": ["sharefile"]},
    "connectwise": {"control": ["screenconnect"], "screenconnect": ["screenconnect"], "automate": ["automate"]},
    "veeam": {"vbr": ["backup and replication"], "b and r": ["backup and replication"], "backup": ["backup and replication"]},
    "microsoft": {"exchange": ["exchange server"], "sharepoint": ["sharepoint"], "windows server": ["windows", "win32k"]},
    "vmware": {"esxi": ["esxi"], "vcenter": ["vcenter server"], "vsphere": ["vcenter server", "esxi"]},
    "f5": {"big ip": ["big ip"], "bigip": ["big ip"]},
    "watchguard": {"firebox": ["fireware", "firebox"], "firewall": ["fireware", "firebox"]},
    "zyxel": {"firewall": ["multiple firewalls", "firewalls", "usg"], "usg": ["multiple firewalls", "usg"]},
    "kaseya": {"vsa": ["vsa", "virtual system administrator"]},
    "progress": {"moveit": ["moveit transfer", "moveit"]},
    "sophos": {"xg": ["firewall", "sfos"], "xgs": ["firewall", "sfos"]},
}


# ---- Helpers ---------------------------------------------------------------------------
def norm(s):
    """Lowercase, '&'->'and', punctuation->spaces, drop corporate stopwords."""
    s = (s or "").lower().replace("&", " and ")
    s = re.sub(r"[^a-z0-9]+", " ", s)
    return " ".join(w for w in s.split() if w not in STOPWORDS)


def compact(s):
    return s.replace(" ", "")


def phrase_in(needle, hay):
    """Whole-word / whole-phrase containment."""
    if not needle or not hay:
        return False
    return re.search(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])", hay) is not None


def get_sheets_service():
    creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/spreadsheets"])
    return build("sheets", "v4", credentials=creds, cache_discovery=False)


def fetch_devices(service):
    """Devices tab: Client | Vendor | Product | Version | Internet-Facing | Notes"""
    rows = service.spreadsheets().values().get(
        spreadsheetId=GOOGLE_SHEET_ID, range=DEVICES_RANGE).execute().get("values", [])
    devices = []
    for row in rows:
        p = row + [""] * (6 - len(row))
        client, vendor, product, version, exposed, notes = (c.strip() for c in p[:6])
        if not vendor:
            continue
        raw_terms = [t.strip() for t in product.split(",") if t.strip()]
        all_products = not raw_terms or any(t in ("*", "all", "any") for t in raw_terms)
        devices.append({
            "client": client or "Unassigned",
            "vendor": vendor,
            "product": product or "*",
            "terms": [] if all_products else [norm(t) for t in raw_terms if norm(t)],
            "all_products": all_products,
            "version": version,
            "internet_facing": exposed.lower() in ("yes", "y", "true", "1", "x"),
            "notes": notes,
        })
    return devices


def ensure_alert_log(service):
    """Creates the Alert Log tab (with headers) if missing. Requires Editor access."""
    meta = service.spreadsheets().get(spreadsheetId=GOOGLE_SHEET_ID, fields="sheets.properties.title").execute()
    titles = [s["properties"]["title"] for s in meta.get("sheets", [])]
    if ALERT_LOG_TAB not in titles:
        service.spreadsheets().batchUpdate(spreadsheetId=GOOGLE_SHEET_ID, body={
            "requests": [{"addSheet": {"properties": {"title": ALERT_LOG_TAB, "gridProperties": {"frozenRowCount": 1}}}}]
        }).execute()
        service.spreadsheets().values().update(
            spreadsheetId=GOOGLE_SHEET_ID, range=f"'{ALERT_LOG_TAB}'!A1",
            valueInputOption="RAW", body={"values": [ALERT_LOG_HEADERS]}).execute()


def fetch_alerted_keys(service):
    rows = service.spreadsheets().values().get(
        spreadsheetId=GOOGLE_SHEET_ID, range=f"'{ALERT_LOG_TAB}'!A2:E").execute().get("values", [])
    keys = set()
    for r in rows:
        r = r + [""] * (5 - len(r))
        keys.add(alert_key(r[1], r[2], r[4]))
    return keys


def alert_key(cve, client, product):
    return f"{cve.strip().upper()}|{client.strip().lower()}|{product.strip().lower()}"


def append_alert_log(service, rows):
    service.spreadsheets().values().append(
        spreadsheetId=GOOGLE_SHEET_ID, range=f"'{ALERT_LOG_TAB}'!A1",
        valueInputOption="RAW", insertDataOption="INSERT_ROWS", body={"values": rows}).execute()


def fetch_kev():
    last_err = None
    for url in (KEV_URL, KEV_FALLBACK_URL):
        try:
            r = requests.get(url, headers=HTTP_HEADERS, timeout=45)
            if r.status_code == 200:
                data = r.json()
                if data.get("vulnerabilities"):
                    return data
            last_err = f"{url} -> HTTP {r.status_code}"
        except Exception as e:
            last_err = f"{url} -> {e}"
    raise RuntimeError(f"Could not download CISA KEV catalog ({last_err})")


# ---- Matching --------------------------------------------------------------------------
def vendor_match(device_vendor, kev_vendor):
    a, b = norm(device_vendor), norm(kev_vendor)
    if not a or not b:
        return False
    if a == b or compact(a) == compact(b) or phrase_in(a, b) or phrase_in(b, a):
        return True
    for group in VENDOR_EQUIVALENTS:
        in_a = any(g == a or phrase_in(g, a) or compact(g) == compact(a) for g in group)
        in_b = any(g == b or phrase_in(g, b) or compact(g) == compact(b) for g in group)
        if in_a and in_b:
            return True
    return False


def product_match(device, kev_product):
    """Returns (matched, note)."""
    kp = norm(kev_product)
    if device["all_products"]:
        return True, "vendor-wide watch"
    if kp in ("multiple products", "multiple", "multiple devices"):
        return True, "KEV lists 'Multiple Products'. Confirm this device is affected"
    expanded = set(device["terms"])
    for vkey, amap in PRODUCT_ALIASES.items():
        if vendor_match(device["vendor"], vkey):
            for t in device["terms"]:
                for nick, real in amap.items():
                    # "tz" matches "tz370", "nsa" matches "nsa 2700" (model prefix + number)
                    model_prefix = re.search(r"(?<![a-z0-9])" + re.escape(nick) + r"\s?\d", t)
                    if phrase_in(nick, t) or compact(nick) == compact(t) or model_prefix:
                        expanded.update(real)
    for t in expanded:
        if t == kp or compact(t) == compact(kp) or phrase_in(t, kp) or phrase_in(kp, t):
            return True, ""
    return False, ""


# ---- Slack -----------------------------------------------------------------------------
def truncate(s, n):
    s = s or ""
    return s if len(s) <= n else s[: n - 1] + "…"


def extract_links(notes):
    urls = [u.strip() for u in re.findall(r"https?://[^\s;]+", notes or "") if "nvd.nist.gov" not in u]
    return list(dict.fromkeys(urls))[:3]


def send_to_slack(vuln, hits):
    cve = vuln.get("cveID", "Unknown CVE")
    vendor = vuln.get("vendorProject", "")
    product = vuln.get("product", "")
    ransomware = (vuln.get("knownRansomwareCampaignUse") or "Unknown").strip()
    exposed = any(h["device"]["internet_facing"] for h in hits)
    clients = sorted({h["device"]["client"] for h in hits})

    if ransomware.lower() == "known" or exposed:
        color = "#FF0000"
        header = f"🚨 *ACTIVELY EXPLOITED: {cve} ({vendor} {product}) affects {len(clients)} client(s)* 🚨"
    else:
        color = "#FFA500"
        header = f"⚠️ *Actively Exploited: {cve} ({vendor} {product}) affects {len(clients)} client(s)* ⚠️"
    if ransomware.lower() == "known":
        header += "\n🔥 *CISA reports this vulnerability is used in ransomware campaigns.*"

    lines = []
    for h in hits:
        d = h["device"]
        parts = [f"• *{d['client']}*: {d['vendor']} {d['product'] if d['product'] != '*' else '(all products)'}"]
        if d["version"]:
            parts.append(f"v{d['version']}")
        if d["internet_facing"]:
            parts.append("🌐 internet-facing")
        if d["notes"]:
            parts.append(f"_{truncate(d['notes'], 80)}_")
        if h["note"]:
            parts.append(f"({h['note']})")
        lines.append(" | ".join(parts))
    affected_text = truncate("\n".join(lines), 1800)

    links = [f"<https://nvd.nist.gov/vuln/detail/{cve}|NVD {cve}>"]
    links += [f"<{u}|Vendor advisory>" for u in extract_links(vuln.get("notes"))]

    steps = (
        "1. Check each device's version against the vendor advisory (CISA KEV does not list affected versions).\n"
        "2. Patch or apply the vendor's fix. If it can't be patched today, restrict internet access to its management and VPN interfaces.\n"
        "3. Hunt for compromise using the vendor's indicators of compromise (IoCs), especially on internet-facing devices that were exposed before patching.\n"
        f"4. Update the Status in the '{ALERT_LOG_TAB}' tab (Open → Patched / Not Affected)."
    )

    fields = [
        {"title": "Vulnerability", "value": vuln.get("vulnerabilityName", ""), "short": False},
        {"title": "Added to KEV", "value": vuln.get("dateAdded", ""), "short": True},
        {"title": "CISA Remediation Due", "value": vuln.get("dueDate", ""), "short": True},
        {"title": "Known Ransomware Use", "value": ransomware, "short": True},
        {"title": "Internet-Facing Devices", "value": "Yes" if exposed else "No / unknown", "short": True},
        {"title": f"Affected Client Devices ({len(hits)})", "value": affected_text, "short": False},
        {"title": "Description", "value": truncate(vuln.get("shortDescription", ""), 900), "short": False},
        {"title": "CISA Required Action", "value": truncate(vuln.get("requiredAction", ""), 500), "short": False},
        {"title": "Required MSP Follow-Up", "value": steps, "short": False},
        {"title": "Links", "value": " • ".join(links), "short": False},
    ]
    payload = {"text": header, "attachments": [{
        "color": color, "fields": fields,
        "footer": "MSP KEV Device Watcher • CISA KEV + Google Sheets"}]}
    try:
        r = requests.post(SLACK_WEBHOOK_URL, json=payload, timeout=20)
        return r.status_code == 200
    except Exception as e:
        print(f"Error notifying Slack: {e}")
        return False


def send_simple_slack(text):
    try:
        requests.post(SLACK_WEBHOOK_URL, json={"text": text}, timeout=20)
    except Exception as e:
        print(f"Error notifying Slack: {e}")


# ---- Entry point -----------------------------------------------------------------------
@functions_framework.http
def check_kev(request):
    """HTTP Cloud Run function entry point."""
    if not SLACK_WEBHOOK_URL or not GOOGLE_SHEET_ID:
        return "Missing configuration settings (check Slack URL or Sheet ID).", 500

    try:
        service = get_sheets_service()
        devices = fetch_devices(service)
        ensure_alert_log(service)
        alerted = fetch_alerted_keys(service)
    except Exception as e:
        return (f"Google Sheet error: {e}. The service account needs EDITOR access so it can keep "
                f"the '{ALERT_LOG_TAB}' tab.", 500)

    try:
        kev = fetch_kev()
    except Exception as e:
        return str(e), 502

    cutoff = datetime.now(timezone.utc).date() - timedelta(days=LOOKBACK_DAYS)
    recent = []
    for v in kev.get("vulnerabilities", []):
        try:
            if date.fromisoformat(v.get("dateAdded", "")) >= cutoff:
                recent.append(v)
        except ValueError:
            continue

    # Group new matches by CVE
    pending = {}
    for v in recent:
        for d in devices:
            if not vendor_match(d["vendor"], v.get("vendorProject", "")):
                continue
            ok, note = product_match(d, v.get("product", ""))
            if not ok:
                continue
            key = alert_key(v["cveID"], d["client"], d["product"])
            if key in alerted:
                continue
            pending.setdefault(v["cveID"], {"vuln": v, "hits": []})["hits"].append({"device": d, "note": note, "key": key})

    # Ransomware-linked and internet-facing first, then newest
    ordered = sorted(pending.values(), key=lambda p: p["vuln"].get("dateAdded", ""), reverse=True)
    ordered.sort(key=lambda p: (  # stable sort keeps newest-first within each priority tier
        p["vuln"].get("knownRansomwareCampaignUse", "").lower() != "known",
        not any(h["device"]["internet_facing"] for h in p["hits"])))

    sent, failed = 0, 0
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    for p in ordered[:MAX_ALERTS_PER_RUN]:
        v = p["vuln"]
        if send_to_slack(v, p["hits"]):
            rows = [[now, v["cveID"], h["device"]["client"], h["device"]["vendor"], h["device"]["product"],
                     h["device"]["version"], v.get("dateAdded", ""), v.get("dueDate", ""),
                     v.get("knownRansomwareCampaignUse", ""), "Open", ""] for h in p["hits"]]
            try:
                append_alert_log(service, rows)
            except Exception as e:
                print(f"Alert sent but could not write to Alert Log: {e}")
            sent += 1
        else:
            failed += 1  # not logged -> retried next run

    remaining = max(len(ordered) - MAX_ALERTS_PER_RUN, 0)
    if remaining:
        send_simple_slack(f"ℹ️ KEV Device Watcher: {remaining} more matching vulnerabilit(ies) are queued and will be posted next run.")
    if SEND_HEARTBEAT and not ordered:
        send_simple_slack(f"✅ KEV Device Watcher: no new actively exploited vulnerabilities affect the "
                          f"{len(devices)} tracked device(s). (KEV catalog {kev.get('catalogVersion', '')}, "
                          f"{len(recent)} entries in the last {LOOKBACK_DAYS} days)")

    return (f"KEV check complete: {len(devices)} devices, {len(recent)} KEV entries in last {LOOKBACK_DAYS} days, "
            f"{sent} alert(s) sent, {failed} failed, {remaining} queued."), 200
