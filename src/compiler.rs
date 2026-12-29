//! Rule compilation packs (Developer exemptions, Turkish ad networks, phishing pack)
//! and bounded concurrent HTTPS blocklist updater with ETag/If-Modified-Since caching.
//! Contains zero `unsafe` code.

use crate::secure_fs;
use crate::self_defense::sha256_hex;
use crate::subproc;
use crate::validation::validate_domain;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MIN_ONLINE_RULES: usize = 10_000;
pub const MAX_ONLINE_RULES: usize = 500_000;
pub const MAX_CONCURRENT_FEEDS: usize = 4;
pub const FEEDS_META_FILENAME: &str = "feeds_meta.json";

/// Domains exempted when `BlockingLevel::Developer` is selected so crash reporting,
/// package registries, and local developer workflows keep working uninterrupted.
pub const DEVELOPER_EXEMPT_DOMAINS: &[&str] = &[
    "sentry.io",
    "firebaseio.com",
    "npmjs.org",
    "registry.npmjs.org",
    "crates.io",
    "static.crates.io",
    "github.com",
    "api.github.com",
    "githubusercontent.com",
    "gitlab.com",
    "pypi.org",
    "files.pythonhosted.org",
    "rubygems.org",
    "docker.io",
    "ghcr.io",
    "vercel.com",
    "netlify.com",
    "supabase.co",
    "auth0.com",
    "stripe.com",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
];

/// Returns true for `localhost` or any domain matching/under `DEVELOPER_EXEMPT_DOMAINS`.
pub fn is_developer_exempt(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d == "localhost" || d.ends_with(".localhost") {
        return true;
    }
    DEVELOPER_EXEMPT_DOMAINS.iter().any(|exempt| {
        d == *exempt
            || (d.len() > exempt.len()
                && d.ends_with(exempt)
                && d.as_bytes()[d.len() - exempt.len() - 1] == b'.')
    })
}

/// Curated Turkish publisher ad servers and regional tracking networks.
pub const BUILTIN_TURKISH_RULES: &[&str] = &[
    "ad.donanimhaber.com",
    "adserve.donanimhaber.com",
    "dha-counter.donanimhaber.com",
    "ad.virgul.com",
    "virgul.com",
    "ad.medyanet.net",
    "medyanet.net",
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
    "ad.dunya.com",
    "ad.fanatik.com.tr",
    "ad.fotomac.com.tr",
    "ad.aspor.com.tr",
    "reklam.turkuvaz.com.tr",
    "medya.admost.com",
    "admost.com",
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
    "ad.hepsiburada.com",
    "analytics.trendyol.com",
    "collect.trendyol.com",
    "events.hepsiburada.com",
    "ad.n11.com",
    "ad.sahibinden.com",
    "stat.letgo.com",
    "ad.bundlehaber.com",
    "ad.t24.com.tr",
    "ad.gazeteduvar.com.tr",
    "ad.cumhuriyet.com.tr",
    "ad.birgun.net",
    "ad.karar.com",
    "ad.yenisafak.com",
    "ad.star.com.tr",
    "ad.aksam.com.tr",
    "ad.takvim.com.tr",
    "ad.yenicaggazetesi.com.tr",
    "reklam.memurlar.net",
    "ad.memurlar.net",
    "ad.kizlarsoruyor.com",
    "ad.onedio.com",
    "ads.onedio.com",
    "ad.webrazzi.com",
    "ad.donanimarsivi.com",
    "ad.chip.com.tr",
    "ad.tamindir.com",
    "ad.indir.com",
    "ad.yemek.com",
    "ad.biletix.com",
    "ad.enuygun.com",
    "ad.arabam.com",
    "ad.kariyer.net",
    "ad.ekonomim.com",
];

/// Curated anti-phishing signatures targeting common global and Turkish impersonation lures.
pub const BUILTIN_PHISHING_RULES: &[&str] = &[
    "e-devlet-giris-destek.xyz",
    "edevlet-iade-sorgula.top",
    "turkiye-gov-yardim.click",
    "ptt-kargo-ucret-odeme.top",
    "ptt-teslimat-onay.xyz",
    "garanti-bbva-giris-onay.xyz",
    "isbank-guvenlik-dogrula.top",
    "ziraat-kart-iade.click",
    "akbank-hesap-dogrulama.xyz",
    "yapikredi-limit-artir.top",
    "qnb-aidat-iade.xyz",
    "halkbank-destek-onay.top",
    "vakifbank-puan-bozum.click",
    "paypal-account-verify-alert.xyz",
    "paypal-security-update-check.top",
    "apple-id-locked-verify.xyz",
    "microsoft-365-login-alert.top",
    "github-token-security-check.xyz",
    "binance-kyc-verify-now.top",
    "metamask-seed-recovery.xyz",
    "coinbase-wallet-validate.click",
    "discord-nitro-free-gift.xyz",
    "steam-trade-verify-bot.top",
    "instagram-verified-badge-apply.xyz",
    "whatsapp-security-code-check.top",
    "telegram-account-suspend.xyz",
    "netflix-billing-update-now.click",
    "amazon-prime-refund-claim.top",
    "dhl-parcel-customs-fee.xyz",
    "fedex-delivery-reschedule.top",
    "ups-address-confirm-fee.click",
    "google-drive-secure-login.xyz",
    "accounts-google-verify-session.top",
    "cloudflare-ddos-verify-browser.xyz",
    "adobe-doc-sign-preview.top",
    "docusign-invoice-review.click",
    "dropbox-shared-payroll-pdf.xyz",
    "chase-online-unlock-account.top",
    "wells-fargo-alert-verify.xyz",
    "hsbc-secure-key-reset.click",
    "revolut-card-freeze-alert.top",
    "wise-transfer-hold-verify.xyz",
    "ledger-live-firmware-sync.top",
    "trezor-suite-update-fix.xyz",
    "trustwallet-restore-phrase.click",
    "okx-withdrawal-cancel-alert.top",
    "bybit-account-freeze-check.xyz",
    "kucoin-security-patch-now.click",
    "turkcell-fatura-iade.xyz",
    "vodafone-hediye-gb-talep.top",
    "turktelekom-borc-sorgu.click",
    "mhrs-randevu-ceza-ode.xyz",
    "gib-vergi-iadesi-talep.top",
    "sgk-prim-iade-sorgula.click",
    "toki-basvuru-iade-onay.xyz",
    "sahibinden-param-guvende-odeme.top",
    "dolap-kargo-odeme-onay.xyz",
    "letgo-cuzdan-guvende.click",
    "trendyol-hediye-cek-kazan.top",
    "hepsiburada-cekilis-onay.xyz",
];

#[derive(Debug, Clone, Copy)]
pub struct FeedSource {
    pub url: &'static str,
    pub category: &'static str,
}

pub const ONLINE_FEED_SOURCES: &[FeedSource] = &[
    FeedSource {
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/popupads-onlydomains.txt",
        category: "popups",
    },
    FeedSource {
        url: "https://v.firebog.net/hosts/Admiral.txt",
        category: "popups",
    },
    FeedSource {
        url: "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Spam/hosts",
        category: "popups",
    },
    FeedSource {
        url: "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Risk/hosts",
        category: "malware",
    },
    FeedSource {
        url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate-onlydomains.txt",
        category: "telemetry",
    },
    FeedSource {
        url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        category: "ads",
    },
    FeedSource {
        url: "https://v.firebog.net/hosts/Easyprivacy.txt",
        category: "telemetry",
    },
    FeedSource {
        url: "https://v.firebog.net/hosts/AdguardDNS.txt",
        category: "ads",
    },
    FeedSource {
        url: "https://raw.githubusercontent.com/symbuzzer/Turkish-Ad-Hosts/main/hosts",
        category: "turkish",
    },
    FeedSource {
        url: "https://phishing.army/download/phishing_army_blocklist_extended.txt",
        category: "phishing",
    },
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FeedMeta {
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub updated_at: u64,
}

#[derive(Debug)]
pub struct OnlineUpdateResult {
    pub domains: HashMap<String, String>,
    pub metadata: HashMap<String, FeedMeta>,
    pub fetched_count: usize,
    pub not_modified_count: usize,
    pub failed_count: usize,
    pub should_replace_cache: bool,
}

/// Strips CR/LF/control chars and rejects overly long HTTP conditional headers.
pub fn sanitize_http_header_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Extracts `ETag` and `Last-Modified` from the final HTTP response header block.
pub fn parse_feed_headers(headers: &str) -> (Option<String>, Option<String>) {
    let mut etag = None;
    let mut last_modified = None;
    for line in headers.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("HTTP/") {
            // Reset on redirect hops so we only retain the final response's headers
            etag = None;
            last_modified = None;
            continue;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            match key.as_str() {
                "etag" => etag = sanitize_http_header_value(val),
                "last-modified" => last_modified = sanitize_http_header_value(val),
                _ => {}
            }
        }
    }
    (etag, last_modified)
}

/// Parses hosts-file or plain-domain blocklist text into validated `(domain, category)` entries.
pub fn parse_blocklist_lines(content: &str, default_cat: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('!')
            || line.starts_with('/')
        {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let candidate = if parts.len() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1") {
            parts[1]
        } else if parts.len() == 1 {
            parts[0]
        } else {
            continue;
        };
        let lower = candidate.to_ascii_lowercase();
        if lower == "0.0.0.0" || lower == "localhost" || lower.is_empty() {
            continue;
        }
        if let Ok(valid) = validate_domain(&lower) {
            out.push((valid, default_cat.to_string()));
        }
    }
    out
}

/// Minimum-rule sanity guard so truncated/partial downloads never wipe a good cache.
pub fn should_replace_cache(new_count: usize, all_not_modified: bool) -> bool {
    !all_not_modified && new_count >= MIN_ONLINE_RULES
}

pub fn load_feeds_meta(state_dir: &Path) -> HashMap<String, FeedMeta> {
    let path = state_dir.join(FEEDS_META_FILENAME);
    let Ok(raw) = secure_fs::read_secure_file_bounded(&path, 256 * 1024) else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_feeds_meta(state_dir: &Path, meta: &HashMap<String, FeedMeta>) -> Result<(), String> {
    let path = state_dir.join(FEEDS_META_FILENAME);
    let json = serde_json::to_vec_pretty(meta)
        .map_err(|e| format!("Failed to serialize feeds_meta.json: {}", e))?;
    secure_fs::atomic_write_secure(&path, &json)
}

enum FeedOutcome {
    NotModified(String),
    Updated {
        url: String,
        entries: Vec<(String, String)>,
        meta: FeedMeta,
    },
    Failed(String),
}

fn fetch_single_feed(
    idx: usize,
    source: FeedSource,
    prev: Option<&FeedMeta>,
    state_dir: &Path,
    now_unix: u64,
) -> FeedOutcome {
    let tmp_body = state_dir.join(format!("download_feed_{}.tmp", idx));
    let tmp_hdr = state_dir.join(format!("download_feed_{}.hdr", idx));
    let _ = fs::remove_file(&tmp_body);
    let _ = fs::remove_file(&tmp_hdr);

    let (Some(body_str), Some(hdr_str)) = (tmp_body.to_str(), tmp_hdr.to_str()) else {
        return FeedOutcome::Failed(source.url.to_string());
    };

    let mut owned_headers: Vec<String> = Vec::new();
    if let Some(m) = prev {
        if let Some(etag) = m.etag.as_deref().and_then(sanitize_http_header_value) {
            owned_headers.push(format!("If-None-Match: {}", etag));
        }
        if let Some(lm) = m
            .last_modified
            .as_deref()
            .and_then(sanitize_http_header_value)
        {
            owned_headers.push(format!("If-Modified-Since: {}", lm));
        }
    }

    let mut args: Vec<&str> = vec![
        "-sSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "18",
        "--max-filesize",
        "52428800",
        "-D",
        hdr_str,
        "-o",
        body_str,
        "-w",
        "%{http_code}",
    ];
    for hdr in &owned_headers {
        args.push("-H");
        args.push(hdr.as_str());
    }
    args.push(source.url);

    let deadline = Instant::now() + Duration::from_secs(20);
    let status_out = subproc::run_cmd_bounded("curl", &args, &[], deadline, 4096);
    let http_code = status_out
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).trim().to_string())
        .unwrap_or_default();

    let result = if status_out.is_none() {
        FeedOutcome::Failed(source.url.to_string())
    } else if http_code == "304" {
        FeedOutcome::NotModified(source.url.to_string())
    } else if http_code == "200" {
        let headers_raw = read_temp_regular_bounded(&tmp_hdr, 64 * 1024).unwrap_or_default();
        let (etag, last_modified) = parse_feed_headers(&headers_raw);
        match read_temp_bytes_sha256_and_parse(&tmp_body, source.category) {
            Ok((sha256, entries)) => {
                let rule_count = entries.len();
                FeedOutcome::Updated {
                    url: source.url.to_string(),
                    entries,
                    meta: FeedMeta {
                        etag,
                        last_modified,
                        sha256,
                        rule_count,
                        updated_at: now_unix,
                    },
                }
            }
            Err(_) => FeedOutcome::Failed(source.url.to_string()),
        }
    } else {
        FeedOutcome::Failed(source.url.to_string())
    };

    let _ = fs::remove_file(&tmp_body);
    let _ = fs::remove_file(&tmp_hdr);
    result
}

fn read_temp_regular_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    secure_fs::read_secure_file_bounded(path, max_bytes)
}

fn read_temp_bytes_sha256_and_parse(
    path: &Path,
    category: &str,
) -> Result<(String, Vec<(String, String)>), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("open failed: {}", e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("metadata failed: {}", e))?;
    if !meta.is_file() || meta.len() > 50 * 1024 * 1024 {
        return Err("downloaded file is not regular or exceeds 50 MiB".to_string());
    }
    let mut raw = Vec::new();
    file.take(50 * 1024 * 1024 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read failed: {}", e))?;
    if raw.len() > 50 * 1024 * 1024 {
        return Err("downloaded body exceeded 50 MiB".to_string());
    }
    let digest = sha256_hex(&raw);
    let mut entries = Vec::new();
    for line in BufReader::new(raw.as_slice()).lines().map_while(Result::ok) {
        for pair in parse_blocklist_lines(&line, category) {
            entries.push(pair);
        }
    }
    Ok((digest, entries))
}

/// Fetches all online blocklists with a bounded 4-thread worker pool, honoring
/// `ETag`/`If-Modified-Since` metadata from `feeds_meta.json` and enforcing the
/// minimum-rule sanity guard before replacing the cached bundle.
pub fn fetch_online_feeds(state_dir: &Path, sources: &[FeedSource]) -> OnlineUpdateResult {
    let existing_meta = load_feeds_meta(state_dir);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<FeedOutcome>> = Mutex::new(Vec::with_capacity(sources.len()));
    let workers = MAX_CONCURRENT_FEEDS.min(sources.len().max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= sources.len() {
                    break;
                }
                let src = sources[idx];
                let outcome =
                    fetch_single_feed(idx, src, existing_meta.get(src.url), state_dir, now_unix);
                if let Ok(mut guard) = results.lock() {
                    guard.push(outcome);
                }
            });
        }
    });

    let mut domains: HashMap<String, String> = HashMap::new();
    let mut metadata = existing_meta;
    let mut fetched_count = 0usize;
    let mut not_modified_count = 0usize;
    let mut failed_count = 0usize;

    if let Ok(outcomes) = results.into_inner() {
        for outcome in outcomes {
            match outcome {
                FeedOutcome::NotModified(_url) => {
                    not_modified_count += 1;
                }
                FeedOutcome::Updated { url, entries, meta } => {
                    fetched_count += 1;
                    metadata.insert(url, meta);
                    for (d, c) in entries {
                        if domains.len() < MAX_ONLINE_RULES {
                            domains.insert(d, c);
                        }
                    }
                }
                FeedOutcome::Failed(_url) => {
                    failed_count += 1;
                }
            }
        }
    }

    let all_not_modified =
        fetched_count == 0 && failed_count == 0 && not_modified_count == sources.len();
    let replace = should_replace_cache(domains.len(), all_not_modified);

    OnlineUpdateResult {
        domains,
        metadata,
        fetched_count,
        not_modified_count,
        failed_count,
        should_replace_cache: replace,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn developer_exemptions_respect_label_boundaries() {
        assert!(is_developer_exempt("sentry.io"));
        assert!(is_developer_exempt("o123.ingest.sentry.io"));
        assert!(is_developer_exempt("registry.npmjs.org"));
        assert!(is_developer_exempt("crates.io"));
        assert!(is_developer_exempt("firebaseio.com"));
        assert!(is_developer_exempt("localhost"));
        assert!(!is_developer_exempt("evilsentry.io"));
        assert!(!is_developer_exempt("doubleclick.net"));
    }

    #[test]
    fn builtin_turkish_and_phishing_packs_are_valid() {
        assert!(BUILTIN_TURKISH_RULES.len() >= 50);
        for d in BUILTIN_TURKISH_RULES {
            assert!(
                validate_domain(d).is_ok(),
                "invalid Turkish rule domain: {d}"
            );
        }
        assert!(BUILTIN_PHISHING_RULES.len() >= 40);
        for d in BUILTIN_PHISHING_RULES {
            assert!(
                validate_domain(d).is_ok(),
                "invalid phishing rule domain: {d}"
            );
        }
    }

    #[test]
    fn header_parsing_uses_final_response_and_sanitizes_crlf() {
        let raw = "HTTP/2 302\r\nETag: \"old\"\r\n\r\nHTTP/2 200\r\nETag: \"abc-123\"\r\nLast-Modified: Tue, 29 Dec 2026 19:00:00 GMT\r\n";
        let (etag, lm) = parse_feed_headers(raw);
        assert_eq!(etag.as_deref(), Some("\"abc-123\""));
        assert_eq!(lm.as_deref(), Some("Tue, 29 Dec 2026 19:00:00 GMT"));
        assert!(sanitize_http_header_value("bad\r\nInjected: 1").is_none());
    }

    #[test]
    fn blocklist_line_parser_and_min_rule_guard() {
        let sample = "# comment\n0.0.0.0 ads.example.com\n127.0.0.1 tracker.example.org\nbare.bad.net\n0.0.0.0 bad;id\n0.0.0.0 localhost\n";
        let parsed = parse_blocklist_lines(sample, "turkish");
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[0],
            ("ads.example.com".to_string(), "turkish".to_string())
        );
        assert!(!should_replace_cache(9_999, false));
        assert!(!should_replace_cache(50_000, true));
        assert!(should_replace_cache(10_000, false));
    }
}
