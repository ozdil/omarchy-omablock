#!/usr/bin/env python3
"""Deterministic generator for OmaBlock Shield Bridge v2.0 (Chrome & Firefox MV3).

Usage:
  python3 extensions/build-extensions.py          # Generate chrome/ and firefox/ trees
  python3 extensions/build-extensions.py --check  # Verify zero drift against generated output
"""

import json
import os
import re
import sys

EXT_VERSION = "2.0.0"
ADS_RULE_LIMIT = 3000

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(REPO_ROOT, "extensions", "src")
CHROME_DIR = os.path.join(REPO_ROOT, "extensions", "chrome")
FIREFOX_DIR = os.path.join(REPO_ROOT, "extensions", "firefox")
BUILTIN_RULES_PATH = os.path.join(REPO_ROOT, "assets", "rules_builtin.txt")

DOMAIN_RE = re.compile(
    r"^(?!-)(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)
RESERVED_TLDS = {
    "local", "localhost", "localdomain", "lan", "internal", "arpa", "test", "invalid"
}
RESERVED_NAMES = {
    "localhost", "broadcasthost", "local", "ip6-localhost", "ip6-loopback",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0", "255.255.255.255"
}

# Endpoints needed for Google account sign-in and consoles (matches src/rules.rs).
ESSENTIAL_DOMAINS = {
    "accounts.google.com",
    "apis.google.com",
    "ogs.google.com",
    "play.google.com",
    "www.google.com",
    "ogads-pa.clients6.google.com",
    "ogads-pa.googleapis.com",
    "peoplestackwebexperiments-pa.clients6.google.com",
    "playconsole-pa.clients6.google.com",
    "playconsole-pa.googleapis.com",
    "play-fe.googleapis.com",
    "androidpublisher.googleapis.com",
    "content.googleapis.com",
    "www.googleapis.com",
    "oauth2.googleapis.com",
    "firebase.googleapis.com",
    "firebaseinstallations.googleapis.com",
    "firebaseremoteconfig.googleapis.com",
    "console.firebase.google.com",
    "console.cloud.google.com",
    "www.gstatic.com",
    "ssl.gstatic.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
}

CURATED_PRIORITY_ADS = [
    # Turkish ad & analytics networks
    "ad.donanimhaber.com",
    "adserve.donanimhaber.com",
    "dha-counter.donanimhaber.com",
    "virgul.com",
    "ad.virgul.com",
    "medyanet.net",
    "ad.medyanet.net",
    "yenimedya.com.tr",
    "ad.mynet.com",
    "reklam.mynet.com",
    "ads.hurriyet.com.tr",
    "ad.hurriyet.com.tr",
    "ads.milliyet.com.tr",
    "ad.milliyet.com.tr",
    "ad.sozcu.com.tr",
    "ads.sozcu.com.tr",
    "ad.sabah.com.tr",
    "ad.haberler.com",
    "reklam.haberler.com",
    "ad.sondakika.com",
    "reklam.sondakika.com",
    "ad.shiftdelete.net",
    "reklam.shiftdelete.net",
    "ad.webtekno.com",
    "reklam.webtekno.com",
    "ad.technopat.net",
    "reklam.technopat.net",
    "ad.eksisozluk.com",
    "reklam.eksisozluk.com",
    "ad.ntv.com.tr",
    "ad.haberturk.com",
    "ad.cnnturk.com",
    "ad.ensonhaber.com",
    "ad.tgrthaber.com.tr",
    "ad.fanatik.com.tr",
    "ad.fotomac.com.tr",
    "reklam.turkuvaz.com.tr",
    "admost.com",
    "medya.admost.com",
    "reklamstore.com",
    "ad.reklamstore.com",
    "reklamz.com",
    "ad.reklamz.com",
    "banner.reklamz.com",
    "admatik.com.tr",
    "cdn.admatik.com.tr",
    "ads.admatik.com.tr",
    "nativead.com.tr",
    "adnboost.com",
    "visilabs.net",
    "euromsg.com",
    "relateddigital.com",
    "netmera.com",
    "gemius.pl",
    "hit.gemius.pl",
    "gatr.hit.gemius.pl",
    "tr.hit.gemius.pl",
    "analytics.trendyol.com",
    "collect.trendyol.com",
    "events.hepsiburada.com",
    "ad.hepsiburada.com",
    "ad.n11.com",
    "ad.sahibinden.com",
    "ad.onedio.com",
    "ads.onedio.com",
    "ad.webrazzi.com",
    "ad.chip.com.tr",
    # Major global ad & telemetry networks
    "doubleclick.net",
    "googlesyndication.com",
    "pagead2.googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "googletagmanager.com",
    "adservice.google.com",
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "mgid.com",
    "revcontent.com",
    "adnxs.com",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "smartadserver.com",
    "amazon-adsystem.com",
    "scorecardresearch.com",
    "quantserve.com",
    "demdex.net",
    "omtrdc.net",
    "adsrvr.org",
    "adform.net",
    "mediamath.com",
    "moatads.com",
    "doubleverify.com",
    "adsafeprotected.com",
    "yandexadexchange.net",
    "an.yandex.ru",
    "mc.yandex.ru",
    "telemetry.microsoft.com",
    "browser.events.data.msn.com",
    "bat.bing.com",
    "connect.facebook.net",
    "analytics.tiktok.com",
    "ads-twitter.com",
    "advertising.com",
    "serving-sys.com",
    "adroll.com",
    "bidswitch.net",
    "sharethrough.com",
    "triplelift.com",
    "gumgum.com",
    "inmobi.com",
    "smaato.net",
    "unityads.unity3d.com",
    "applovin.com",
    "ironsrc.com",
    "vungle.com",
    "chartboost.com",
]

TRACKING_PARAMS = [
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "mc_eid",
    "igshid",
    "twclid",
    "ttclid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
]

OAUTH_EXCLUDED_DOMAINS = [
    "accounts.google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "auth0.com",
    "okta.com",
    "appleid.apple.com",
    "github.com",
    "gitlab.com",
    "id.twitch.tv",
    "discord.com",
    "giris.turkiye.gov.tr",
]

ANNOYANCE_DOMAINS = [
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adcash.com",
    "clickadu.com",
    "hilltopads.net",
    "adsterra.com",
    "adsterra.net",
    "exoclick.com",
    "trafficjunky.com",
    "juicyads.com",
    "tsyndicate.com",
    "pushwoosh.com",
    "onesignal.com",
    "pushalert.co",
    "notix.co",
    "izooto.com",
    "webpushs.com",
    "truepush.com",
    "pushassist.com",
    "richpush.com",
    "evadav.com",
    "rollerads.com",
    "mondiad.com",
    "clickadilla.com",
    "daopush.com",
    "pushground.com",
    "pushwelcome.com",
    "propush.me",
    "pushmonetization.com",
    "hotjar.com",
    "crazyegg.com",
    "mouseflow.com",
    "fullstory.com",
    "luckyorange.com",
    "inspectlet.com",
    "sessioncam.com",
    "clicktale.net",
    "clarity.ms",
    "taboola.com",
    "outbrain.com",
    "mgid.com",
    "revcontent.com",
    "idealmedia.io",
    "membrana.media",
    "adsby.io",
    "ad-maven.com",
    "adoperator.com",
    "popmyads.com",
    "popvertising.com",
    "adf.ly",
    "shorte.st",
    "ouo.io",
    "linkvertise.com",
    "bc.vc",
]

SHARED_TEXT_FILES = [
    "whitelist.js",
    "background.js",
    "content.js",
    "cosmetic.css",
    "popup.html",
    "popup.js",
    "_locales/en/messages.json",
    "_locales/tr/messages.json",
]

ICON_FILES = [
    "icons/icon-16.png",
    "icons/icon-48.png",
    "icons/icon-128.png",
]

CHROME_STORE_ASSETS = {
    "promo-440x280.png",
    "screenshot-1280x800.png",
    "icons/store-icon-128.png",
}

BLOCK_RESOURCE_TYPES = [
    "sub_frame",
    "script",
    "image",
    "xmlhttprequest",
    "media",
    "font",
    "other",
]

RULE_RESOURCES = [
    {
        "id": "ruleset_ads_trackers",
        "enabled": True,
        "path": "rules/ads_trackers.json",
    },
    {
        "id": "ruleset_privacy_params",
        "enabled": True,
        "path": "rules/privacy_params.json",
    },
    {
        "id": "ruleset_annoyances",
        "enabled": True,
        "path": "rules/annoyances.json",
    },
]


def is_valid_domain(raw: str) -> str:
    d = raw.strip().lower().rstrip(".")
    if not d or len(d) > 253 or d in RESERVED_NAMES or d in ESSENTIAL_DOMAINS:
        return ""
    if "." not in d:
        return ""
    if d.rsplit(".", 1)[1] in RESERVED_TLDS:
        return ""
    if not DOMAIN_RE.match(d):
        return ""
    return d


def build_ads_trackers_rules() -> list:
    chosen = []
    seen = set()

    for raw in CURATED_PRIORITY_ADS:
        d = is_valid_domain(raw)
        if d and d not in seen:
            seen.add(d)
            chosen.append(d)

    builtin_candidates = []
    with open(BUILTIN_RULES_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            raw = parts[1] if len(parts) >= 2 else parts[0]
            d = is_valid_domain(raw)
            if d and d not in seen:
                builtin_candidates.append(d)

    for d in sorted(set(builtin_candidates)):
        if len(chosen) >= ADS_RULE_LIMIT:
            break
        if d not in seen:
            seen.add(d)
            chosen.append(d)

    if len(chosen) < 2500:
        raise RuntimeError(f"Expected >= 2500 ads/tracker rules, got {len(chosen)}")

    return [
        {
            "id": idx,
            "priority": 1,
            "action": {"type": "block"},
            "condition": {
                "urlFilter": f"||{domain}^",
                "resourceTypes": BLOCK_RESOURCE_TYPES,
            },
        }
        for idx, domain in enumerate(chosen, start=1)
    ]


def build_privacy_params_rules() -> list:
    return [
        {
            "id": 1,
            "priority": 2,
            "action": {
                "type": "redirect",
                "redirect": {
                    "transform": {
                        "queryTransform": {
                            "removeParams": TRACKING_PARAMS,
                        }
                    }
                },
            },
            "condition": {
                "urlFilter": "*",
                "resourceTypes": ["main_frame", "sub_frame"],
                "excludedRequestDomains": OAUTH_EXCLUDED_DOMAINS,
            },
        },
        {
            "id": 2,
            "priority": 50,
            "action": {"type": "allow"},
            "condition": {
                "regexFilter": r"^https?://[^/]+/(?:.*/)?(?:oauth2?|authorize|token|callback|sso|signin|login)(?:[/?#]|$)",
                "resourceTypes": ["main_frame", "sub_frame"],
            },
        },
    ]


def build_annoyances_rules() -> list:
    rules = [
        {
            "id": 1,
            "priority": 2,
            "action": {"type": "block"},
            "condition": {
                "urlFilter": "*",
                "resourceTypes": ["ping", "csp_report"],
            },
        }
    ]
    seen = set()
    next_id = 2
    for raw in ANNOYANCE_DOMAINS:
        d = is_valid_domain(raw)
        if not d or d in seen:
            continue
        seen.add(d)
        rules.append(
            {
                "id": next_id,
                "priority": 1,
                "action": {"type": "block"},
                "condition": {
                    "urlFilter": f"||{d}^",
                    "domainType": "thirdParty",
                    "resourceTypes": BLOCK_RESOURCE_TYPES,
                },
            }
        )
        next_id += 1
    return rules


def read_chrome_key() -> str:
    manifest_path = os.path.join(CHROME_DIR, "manifest.json")
    if not os.path.isfile(manifest_path):
        return ""
    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("key", "")


def build_chrome_manifest(key: str) -> dict:
    manifest = {
        "manifest_version": 3,
        "name": "__MSG_extName__",
        "version": EXT_VERSION,
        "default_locale": "en",
        "description": "__MSG_extDescription__",
    }
    if key:
        manifest["key"] = key
    manifest.update(
        {
            "permissions": ["declarativeNetRequest", "storage", "alarms", "tabs"],
            "host_permissions": ["<all_urls>"],
            "declarative_net_request": {"rule_resources": RULE_RESOURCES},
            "content_scripts": [
                {
                    "matches": ["<all_urls>"],
                    "js": ["whitelist.js", "content.js"],
                    "run_at": "document_start",
                }
            ],
            "background": {"service_worker": "background.js"},
            "action": {
                "default_popup": "popup.html",
                "default_icon": {
                    "16": "icons/icon-16.png",
                    "48": "icons/icon-48.png",
                    "128": "icons/icon-128.png",
                },
            },
            "icons": {
                "16": "icons/icon-16.png",
                "48": "icons/icon-48.png",
                "128": "icons/icon-128.png",
            },
        }
    )
    return manifest


def build_firefox_manifest() -> dict:
    return {
        "manifest_version": 3,
        "name": "__MSG_extName__",
        "version": EXT_VERSION,
        "default_locale": "en",
        "description": "__MSG_extDescription__",
        "permissions": ["declarativeNetRequest", "storage", "alarms", "tabs"],
        "host_permissions": ["<all_urls>"],
        "declarative_net_request": {"rule_resources": RULE_RESOURCES},
        "content_scripts": [
            {
                "matches": ["<all_urls>"],
                "js": ["whitelist.js", "content.js"],
                "run_at": "document_start",
            }
        ],
        "background": {"scripts": ["whitelist.js", "background.js"]},
        "browser_specific_settings": {
            "gecko": {
                "id": "omablock-bridge@ozanozdil.com",
                "strict_min_version": "128.0",
                "data_collection_permissions": {
                    "required": ["none"],
                },
            }
        },
        "action": {
            "default_popup": "popup.html",
            "default_icon": {
                "16": "icons/icon-16.png",
                "48": "icons/icon-48.png",
                "128": "icons/icon-128.png",
            },
        },
        "icons": {
            "16": "icons/icon-16.png",
            "48": "icons/icon-48.png",
            "128": "icons/icon-128.png",
        },
    }


def render_json_bytes(obj) -> bytes:
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def collect_expected_trees() -> tuple[dict[str, bytes], dict[str, bytes]]:
    ads_bytes = render_json_bytes(build_ads_trackers_rules())
    privacy_bytes = render_json_bytes(build_privacy_params_rules())
    annoy_bytes = render_json_bytes(build_annoyances_rules())

    shared = {}
    for rel in SHARED_TEXT_FILES:
        with open(os.path.join(SRC_DIR, rel), "rb") as f:
            shared[rel] = f.read()

    icons = {}
    for rel in ICON_FILES:
        with open(os.path.join(CHROME_DIR, rel), "rb") as f:
            icons[rel] = f.read()

    chrome_files = dict(shared)
    chrome_files["manifest.json"] = render_json_bytes(build_chrome_manifest(read_chrome_key()))
    chrome_files["rules/ads_trackers.json"] = ads_bytes
    chrome_files["rules/privacy_params.json"] = privacy_bytes
    chrome_files["rules/annoyances.json"] = annoy_bytes

    firefox_files = dict(shared)
    firefox_files.update(icons)
    firefox_files["manifest.json"] = render_json_bytes(build_firefox_manifest())
    firefox_files["rules/ads_trackers.json"] = ads_bytes
    firefox_files["rules/privacy_params.json"] = privacy_bytes
    firefox_files["rules/annoyances.json"] = annoy_bytes

    return chrome_files, firefox_files


def list_files(root: str, excluded: set[str]) -> set[str]:
    found = set()
    if not os.path.isdir(root):
        return found
    for dirpath, _dirs, filenames in os.walk(root):
        for name in filenames:
            rel = os.path.relpath(os.path.join(dirpath, name), root).replace(os.sep, "/")
            if rel in excluded:
                continue
            found.add(rel)
    return found


def write_tree(root: str, files: dict[str, bytes], preserved: set[str]):
    os.makedirs(root, exist_ok=True)
    for rel, content in files.items():
        dest = os.path.join(root, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as f:
            f.write(content)
    existing = list_files(root, preserved)
    for stale in sorted(existing - set(files.keys())):
        os.unlink(os.path.join(root, stale))


def check_tree(label: str, root: str, files: dict[str, bytes], preserved: set[str]) -> list[str]:
    errors = []
    existing = list_files(root, preserved)
    expected = set(files.keys())
    for missing in sorted(expected - existing):
        errors.append(f"{label}: missing generated file {missing}")
    for extra in sorted(existing - expected):
        errors.append(f"{label}: stale extra file {extra}")
    for rel in sorted(expected & existing):
        with open(os.path.join(root, rel), "rb") as f:
            actual = f.read()
        if actual != files[rel]:
            errors.append(f"{label}: drifted file {rel}")
    return errors


def main() -> int:
    check_mode = "--check" in sys.argv[1:]
    chrome_files, firefox_files = collect_expected_trees()
    chrome_preserved = CHROME_STORE_ASSETS | set(ICON_FILES)

    if check_mode:
        errors = []
        errors.extend(check_tree("chrome", CHROME_DIR, chrome_files, chrome_preserved))
        errors.extend(check_tree("firefox", FIREFOX_DIR, firefox_files, set()))
        if errors:
            for err in errors:
                print(err, file=sys.stderr)
            return 1
        ads_len = len(json.loads(chrome_files["rules/ads_trackers.json"].decode("utf-8")))
        priv_len = len(json.loads(chrome_files["rules/privacy_params.json"].decode("utf-8")))
        ann_len = len(json.loads(chrome_files["rules/annoyances.json"].decode("utf-8")))
        print(
            f"extensions up to date (v{EXT_VERSION}): "
            f"ads_trackers={ads_len}, privacy_params={priv_len}, annoyances={ann_len}"
        )
        return 0

    write_tree(CHROME_DIR, chrome_files, chrome_preserved)
    write_tree(FIREFOX_DIR, firefox_files, set())
    ads_len = len(json.loads(chrome_files["rules/ads_trackers.json"].decode("utf-8")))
    priv_len = len(json.loads(chrome_files["rules/privacy_params.json"].decode("utf-8")))
    ann_len = len(json.loads(chrome_files["rules/annoyances.json"].decode("utf-8")))
    print(
        f"built chrome & firefox v{EXT_VERSION}: "
        f"ads_trackers={ads_len}, privacy_params={priv_len}, annoyances={ann_len}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
