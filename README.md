# kev-device-watcher
Matches CISA's Known Exploited Vulnerabilities (KEV) catalog against a Google Sheets inventory of your clients' firewalls, VPNs, RMM and backup software, and posts actionable alerts to Slack.

# MSP KEV Device Watcher

An automated, serverless vulnerability-intelligence pipeline for Managed Service Providers (MSPs). It's the companion to the **Ransomware & Supply-Chain Threat Monitor**: that one tells you when a client **has been** breached, and this one tells you when a client **is about to be**.

It downloads the **CISA Known Exploited Vulnerabilities (KEV)** catalog, cross-references it against a **Google Sheets** inventory of the edge devices and software each client runs, and sends **Slack** alerts that list which clients and devices are exposed. Edge devices (Fortinet, SonicWall, Ivanti, Citrix, Palo Alto, Cisco ASA) and remote/backup tools (ScreenConnect, SimpleHelp, Veeam) are some of the most common ways ransomware gangs get in, and KEV is the list of vulnerabilities attackers are **actively exploiting right now**.

## Architecture & Workflow

```text
Google Cloud Scheduler (every 4 hours: 15 */4 * * *)
│  (Authenticated OIDC Token)
▼
Google Cloud Run Function (Python 3.12+)
├──► Google Sheets API ── "Devices" tab (client inventory)
├──► CISA KEV JSON feed (falls back to the cisagov GitHub mirror)
│      └── Filters KEV entries added in the last 30 days
│      └── Matches vendor + product (with nickname aliases, e.g. FortiGate → FortiOS)
│      └── Skips anything already in the "Alert Log" tab
▼
Slack Incoming Webhook
├──► 🔴 Red alert: used in ransomware campaigns, or an internet-facing device is affected
└──► 🟠 Amber alert: actively exploited, internal device
▼
Google Sheets API ── appends a row per client/device to "Alert Log" (Status = Open)
```

## Key Features

* **Zero-Code Inventory Management:** Account managers and techs add, edit or remove client devices directly in Google Sheets. No code changes or redeployments.
* **One Alert per CVE, Every Affected Client:** If 6 clients run FortiGate, you get **one** Slack message listing all 6 with their versions, exposure and notes, not 6 separate pings.
* **Ransomware & Exposure-Aware Severity:** CVEs that CISA marks as *Known ransomware campaign use*, or that hit a device marked *Internet-Facing*, are flagged red and sent first.
* **No Duplicate Alerts, with Remediation Tracking:** Every alert is written to an **Alert Log** tab. That log is how the watcher remembers what it already sent, so you get one alert per CVE per client device, ever. Techs update the **Status** column (Open → Patched / Not Affected / Mitigated), which turns the tab into a remediation tracker you can show clients or auditors.
* **New Devices Are Checked Against Recent KEVs:** Add a device today and the next run alerts on any matching KEV from the last `LOOKBACK_DAYS` (default 30). For a one-time backfill of older exposure, see [First run](#first-run--backfill).
* **Forgiving Matching:** Vendor names are normalized ("Palo Alto" = "Palo Alto Networks", "Pulse Secure" = "Ivanti", "VMware" = "Broadcom"). Product nicknames map to CISA's names (`FortiGate` → `FortiOS`, `TZ370` → `SonicOS`, `ASA 5506` → `Adaptive Security Appliance`, `NetScaler` → `NetScaler ADC and NetScaler Gateway`). Whole-word matching keeps "Exchange" from matching "Windows".
* **Vendor-Wide Watches:** Put `*` in the Product column to be alerted on **every** KEV for that vendor. Useful for vendors you resell or manage everywhere.
* **Actionable Slack Messages:** Each alert includes the CISA required action and remediation due date, links to NVD and the vendor advisory, and a 4-step MSP follow-up checklist.
* **Burst Protection:** At most `MAX_ALERTS_PER_RUN` alerts per run (default 20). Anything over that is queued for the next run instead of flooding the channel.

> **Note on versions:** The CISA KEV catalog lists *vendor and product* but **not affected version ranges**. The Version column is shown in the alert so the tech can compare it with the vendor advisory in seconds, but it isn't used to filter alerts. Expect some alerts for devices that turn out to be already patched. Mark those **Not Affected** in the Alert Log.

---

## Prerequisites

1. **Slack Incoming Webhook URL** for your SOC / security alerts channel. You can reuse the ransomware monitor's webhook or use a separate `#vuln-alerts` channel.
2. **Google Cloud Platform (GCP) project** with billing enabled (runs comfortably within the Always Free tier). You can use the same project as the ransomware monitor.
3. No API key is needed. The CISA KEV feed is public.

---

## Setup Guide

### 1. Prepare the Google Sheet

1. Create a new Google Sheet. Rename the first tab to **`Devices`**.
2. Add these headers in **Row 1** (or import `devices_template.csv` from this repo with **File → Import**):

| Column A | Column B | Column C | Column D | Column E | Column F |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Client** | **Vendor** | **Product** | **Version** | **Internet-Facing** | **Notes** |
| Acme Corp | Fortinet | FortiGate 60F | 7.2.8 | Yes | Main office firewall + SSL VPN |
| Acme Corp | Veeam | Backup & Replication | 12.1 | No | BDR server |
| Beta LLC | SonicWall | TZ370 | 7.0.1 | Yes | |
| Gamma Dental | Ivanti | Connect Secure | 22.7 | Yes | Remote access VPN |
| ALL CLIENTS | Fortinet | * | | Yes | Vendor-wide watch |

   **Column tips:**
   * **Vendor** (required): use the manufacturer name as it appears on CISA's site where you can (e.g., `Fortinet`, `SonicWall`, `Palo Alto Networks`, `Ivanti`, `Citrix`, `Cisco`, `ConnectWise`, `Veeam`, `Microsoft`, `VMware`). Common variants are handled automatically.
   * **Product:** a model or product name. Separate several with commas (`FortiGate, FortiClient EMS`). Use `*` (or leave it blank) to watch **all** products from that vendor.
   * **Internet-Facing:** `Yes` for anything reachable from the internet (firewall/VPN/management portals). These alerts are flagged red.
   * **Notes:** location, serial, contract, anything the tech should see in the alert.

3. **You don't need to create the `Alert Log` tab.** The function creates it with headers on its first run.
4. Copy the **Spreadsheet ID** from the URL (`https://docs.google.com/spreadsheets/d/<SPREADSHEET_ID>/edit`).
5. Click **Share** and give **Editor** access to your GCP service account (`<PROJECT_NUMBER>-compute@developer.gserviceaccount.com`).
   > ⚠️ Unlike the ransomware monitor (Viewer), this one needs **Editor** so it can write the Alert Log. For least privilege, give this function its own dedicated service account and share only this sheet with it.

### 2. Enable Required GCP APIs

If you already deployed the ransomware monitor in this project, these are already on:
* **Cloud Run Admin API**
* **Cloud Build API**
* **Cloud Scheduler API**
* **Google Sheets API**

### 3. Deploy the Cloud Run Function

1. Go to **Cloud Run** → **Write a function** (or **Create Service**).
2. Configure:
   * **Service name:** `kev-device-watcher`
   * **Runtime:** Python 3.12+
   * **Function entry point:** `check_kev`
   * **Authentication:** **Require authentication**
   * **Scaling:** Minimum instances `0`, Maximum instances `1` (prevents two runs racing on the Alert Log)
   * **Request timeout:** `120` seconds
3. Under **Containers, Networking, Security → Variables & Secrets**, add:

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `SLACK_WEBHOOK_URL` | ✅ | | Slack Incoming Webhook URL (store it in **Secret Manager** if you can) |
| `GOOGLE_SHEET_ID` | ✅ | | The Spreadsheet ID |
| `DEVICES_RANGE` | | `Devices!A2:F` | Tab and range of the inventory |
| `ALERT_LOG_TAB` | | `Alert Log` | Name of the log/tracker tab |
| `LOOKBACK_DAYS` | | `30` | Only KEV entries added within this many days are considered |
| `MAX_ALERTS_PER_RUN` | | `20` | Cap on Slack alerts per run (the rest are queued) |
| `SEND_HEARTBEAT` | | `false` | `true` posts a short "all clear" when nothing new matches |

4. Upload `main.py` and `requirements.txt` from this repository and click **Deploy**.
5. Copy the generated **Service URL**.

### 4. Configure Cloud Scheduler

1. Go to **Cloud Scheduler** → **Create Job**.
2. **Schedule:**
   * **Frequency:** `15 */4 * * *` (every 4 hours at :15). CISA usually adds KEV entries during US business hours, so checking several times a day gets alerts out the same day. Because of the Alert Log, extra runs never cause duplicates.
   * **Timezone:** your local timezone
3. **Execution target:**
   * **Target type:** `HTTP`
   * **URL:** your Cloud Run Service URL
   * **HTTP method:** `POST`
   * **Auth header:** **Add OIDC token**
   * **Service account:** `<PROJECT_NUMBER>-compute@developer.gserviceaccount.com` *(it must have the `Cloud Run Invoker` role)*
   * **Audience:** your Cloud Run Service URL
4. Click **Create**, then **Force Run** and confirm a `200` status. Check that the **Alert Log** tab was created in your sheet.

---

## First Run & Backfill

Each new client device is only checked against KEV entries from the last `LOOKBACK_DAYS`. To find **existing** exposure to older actively exploited bugs when you first deploy, or after onboarding a new client:

1. Temporarily set `LOOKBACK_DAYS` to `365` (or more) and `MAX_ALERTS_PER_RUN` to `10`.
2. **Force Run** the scheduler job a few times. Alerts go out in priority order (ransomware-linked and internet-facing first) and are logged, so each one is sent only once.
3. Set `LOOKBACK_DAYS` back to `30`.

> Tip: For a quieter backfill, send it to a separate Slack channel by temporarily changing `SLACK_WEBHOOK_URL`.

---

## The Alert Log (Remediation Tracker)

| Alerted (UTC) | CVE | Client | Vendor | Product | Version | KEV Date Added | CISA Due Date | Ransomware Use | Status | Tech Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-14 15:15 | CVE-2026-XXXXX | Acme Corp | Fortinet | FortiGate 60F | 7.2.8 | 2026-12-14 | 2027-01-04 | Known | **Open** | |

* Techs update **Status** (`Open`, `Patched`, `Mitigated`, `Not Affected`) and **Tech Notes**. The function only reads columns B, C and E to dedupe, so you can add your own columns to the right.
* **Delete a row** to have that alert sent again on the next run (if it's still within `LOOKBACK_DAYS`).
* Filter on `Status = Open` and sort by `CISA Due Date` for a ready-made remediation queue or a QBR slide.

---

## Customizing the Matching

The aliases live at the top of `main.py`:

* `VENDOR_EQUIVALENTS`: groups of names for the same vendor (e.g., `{"ivanti", "pulse secure"}`)
* `PRODUCT_ALIASES`: per-vendor nickname → CISA product name (e.g., `"fortinet": {"fortigate": ["fortios"]}`). Model prefixes also work: `"tz"` matches `TZ370`, and `"nsa"` matches `NSA 2700`.

If a device isn't matching, look up the exact **Vendor** and **Product** CISA uses on [cisa.gov/known-exploited-vulnerabilities-catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), then use those words in the sheet or add an alias.

---

## Security Notes

* The function runs with **Require authentication**. Only Cloud Scheduler's OIDC token can invoke it.
* The client inventory is sensitive. It's effectively a map of which client runs which exposed device. Keep the sheet shared only with your team and the service account, and avoid public links.
* Store the Slack webhook in **Secret Manager** and expose it as an environment variable instead of pasting it in plain text.

---

## Repository Structure

```text
├── main.py               # Cloud Run entry point (check_kev): Sheets loader, KEV matcher, Slack formatter, Alert Log
├── requirements.txt      # Python dependencies (functions-framework, requests, google-api-python-client, google-auth)
├── devices_template.csv  # Example Devices tab to import into Google Sheets
└── README.md             # Setup and architecture documentation
```
