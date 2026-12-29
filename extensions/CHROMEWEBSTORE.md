# OmaBlock Shield Bridge — Chrome Web Store Listing & Metadata

## 1. Extension Information
- **Title / Name**: OmaBlock Shield Bridge
- **Version**: 2.0.0
- **Short Description**: Local ad, tracker, query-parameter and annoyance blocking bridge for OmaBlock on Omarchy Linux.
- **Detailed Description**:
OmaBlock Shield Bridge provides fast, local browser-level ad, tracker, and annoyance filtering alongside the OmaBlock desktop privacy shield on Omarchy Linux.

Key Features:
- Ad and Tracker Filtering: Blocks thousands of known advertising and tracking domains directly inside the browser before requests are sent.
- Query-Parameter Cleaning: Removes common cross-site tracking parameters (such as `utm_*`, `fbclid`, `gclid`, and similar click IDs) while leaving sign-in and callback flows intact.
- Beacon and Annoyance Shield: Stops tracking ping beacons and intrusive third-party popup, push, and session-replay widgets.
- Site Allowlist and 15-Minute Pause: Toggle filtering per website or pause protection temporarily from the popup.
- Desktop Allowlist Sync: Export or import allowlists using the shared `omablock-sync-v2` JSON format without any network calls or cloud accounts.
- Private by Design: Operates completely locally. Zero telemetry, browsing history, or personal data is collected or transmitted.

- **Category**: Productivity / Privacy
- **Languages**: English, Turkish

---

## 2. Permissions Justifications (Store Review Team)

| Permission | Reason for Review Team |
| :--- | :--- |
| `declarativeNetRequest` | Required to apply static and user-managed allow/block/query-cleaning network rules inside the browser without inspecting traffic bodies. |
| `storage` | Stores the user's local allowlist, pause deadline, and feature toggle preferences on-device. No external transmission occurs. |
| `alarms` | Schedules automatic resumption when the user turns on the 15-minute temporary pause, even after the background service worker goes idle. |
| `tabs` | Reads the active tab's URL in the popup and updates per-tab status badges (`ON`, `OFF`, `II`), and reloads the active tab after a site allowlist toggle. |
| `<all_urls>` (Host Permission) | Needed to apply declarative network filtering, query-parameter cleaning, and cosmetic ad-slot cleanup across visited HTTP/HTTPS websites. |

---

## 3. Privacy & Data Use Disclosures
- **Single Purpose**: Ad blocking, tracker/query-parameter removal, and cosmetic ad-slot cleanup.
- **Data Collection**: None. No personal data, cookies, authentication credentials, or browsing history are collected.
- **Third-Party Data Sharing**: None.
- **Website/Support**: https://github.com/ozdil/omarchy-omablock

---

## 4. Changelog (v2.0.0)
- Expanded static rulesets into three toggleable packs: `ads_trackers.json` (3,000 rules), `privacy_params.json` (20 tracking parameters with OAuth callback exemptions), and `annoyances.json` (ping/CSP beacon blocks and third-party popup/widget filters).
- Added 15-minute global pause backed by `storage.local` and `alarms` so pause expiry survives service worker suspension.
- Added `omablock-sync-v2` JSON export/import in the popup.
- Expanded Turkish portal cosmetic cleanup (10 portals) with pause-state awareness.
- Modernized popup styling with native light/dark `color-scheme` support and accessible switch controls.

---

## 5. Package File
- **Ready Upload File**: run `extensions/build-chrome-zip.sh`; it writes `extensions/dist/omablock-chrome-bridge-v<version>.zip` (store images and the `key` field left out).
