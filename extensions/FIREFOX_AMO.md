# OmaBlock Shield Bridge — Firefox Add-ons (AMO) Listing & Metadata

## 1. Extension Information
- **Name**: OmaBlock Shield Bridge
- **Add-on ID**: `omablock-bridge@ozanozdil.com`
- **Version**: 2.0.0
- **Minimum Firefox Version**: 128.0 (also compatible with Zen Browser and LibreWolf)
- **Data Collection Declaration**: `data_collection_permissions.required: ["none"]`
- **Summary**: Local ad, tracker, query-parameter and annoyance blocking bridge for OmaBlock on Omarchy Linux.

## 2. Permissions Justifications (AMO Review Team)

| Permission | Justification |
| :--- | :--- |
| `declarativeNetRequest` | Applies the three bundled static rulesets (`ads_trackers`, `privacy_params`, `annoyances`) and user-controlled allow/pause rules locally. |
| `storage` | Saves the user's allowlist, pause timestamp, and toggle settings locally using `storage.local`. |
| `alarms` | Restores filtering automatically after a 15-minute temporary pause, even after the MV3 event page unloads. |
| `tabs` | Reads the active tab's URL to display its hostname and protection badge (`ON`, `OFF`, `II`), and reloads the tab after toggling its allowlist state. |
| `<all_urls>` | Enables declarative network filtering, query-parameter cleaning, and cosmetic ad-slot cleanup across HTTP/HTTPS pages. |

## 3. Source Verification & Reproducible Build
Run:
```bash
python3 extensions/build-extensions.py --check
node --test extensions/tests/*.test.mjs
bash extensions/build-firefox-xpi.sh
```
The upload archive is written to `extensions/dist/omablock-firefox-bridge-v2.0.0.zip`.

No obfuscation, minification, remote code loading, or external analytics are used.
