// The binary uses the library crate instead of compiling its own copy of every
// module, so the code the tests cover is the code that ships.
use omablock_engine::rules::{count_managed_hosts_rules, is_essential_domain, parse_rules_content};
use omablock_engine::{kernel, secure_fs, self_defense, subproc, validate_domain};

pub use omablock_engine::{AiClassification, AiRiskAssessment, DgaClassifier};
pub use omablock_engine::{KernelFilterStatus, KernelNetfilter};

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BUILTIN_RULES: &str = include_str!("../assets/rules_builtin.txt");

fn default_true() -> bool {
    true
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum BlockingLevel {
    Standard,
    #[default]
    Aggressive,
    Ultimate,
}

impl std::str::FromStr for BlockingLevel {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().trim() {
            "standard" | "std" | "standart" => Ok(Self::Standard),
            "aggressive" | "gelismis" | "advanced" => Ok(Self::Aggressive),
            "ultimate" | "maksimum" | "max" | "popup" | "anti-popup" | "no-popup" => Ok(Self::Ultimate),
            _ => Err(()),
        }
    }
}

impl BlockingLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Aggressive => "aggressive",
            Self::Ultimate => "ultimate",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        <Self as std::str::FromStr>::from_str(s).ok()
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Aggressive => "Aggressive",
            Self::Ultimate => "Ultimate (Anti-Popup)",
        }
    }
}

const BUILTIN_POPUP_RULES: &[&str] = &[
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adcash.com",
    "clickadu.com",
    "hilltopads.net",
    "adsterra.com",
    "exoclick.com",
    "trafficjunky.com",
    "juicyads.com",
    "tsyndicate.com",
    "twinred.com",
    "realsrv.com",
    "wigetmedia.com",
    "adtrue.com",
    "adtng.com",
    "directrev.com",
    "popunder.net",
    "ero-advertising.com",
    "adxpansion.com",
    "adxprts.com",
    "plugrush.com",
    "trafficstars.com",
    "bidvertiser.com",
    "yllix.com",
    "coinzilla.com",
    "a-ads.com",
    "clicksor.com",
    "infolinks.com",
    "chitika.com",
    "clickaine.com",
    "ad-maven.com",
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
    "clickunder.ru",
    "popunder.ru",
    "trafficfactory.biz",
    "adrun.com",
    "hubtraffic.com",
    "tubecorporate.com",
    "exosrv.com",
    "exdynsrv.com",
    "rtmark.net",
    "serving-sys.com",
    "zedo.com",
    "adnxs.com",
    "adpushup.com",
    "adrecovery.com",
    "adblade.com",
    "content.ad",
    "revcontent.com",
    "taboola.com",
    "outbrain.com",
    "mgid.com",
    "adkeeper.com",
    "marketgid.com",
    "kadam.net",
    "teasernet.com",
    "bodyclick.net",
    "novadnet.com",
    "adkernel.com",
    "smartadserver.com",
    "openx.net",
    "rubiconproject.com",
    "pubmatic.com",
    "casalemedia.com",
    "exponential.com",
    "conversantmedia.com",
    "sovrn.com",
    "yieldmo.com",
    "sharethrough.com",
    "triplelift.com",
    "gumgum.com",
    "inmobi.com",
    "smaato.net",
    "flurry.com",
    "chartboost.com",
    "vungle.com",
    "applovin.com",
    "ironsrc.com",
    "fyber.com",
    "adcolony.com",
    "tapjoy.com",
    "hyprmx.com",
    "mintegral.com",
    "pangle.io",
    "leadbolt.com",
    "startapp.com",
    "mobvista.com",
    "adfalcon.com",
    "smartfocus.com",
    "siftscience.com",
    "hotjar.com",
    "crazyegg.com",
    "mouseflow.com",
    "fullstory.com",
    "luckyorange.com",
    "inspectlet.com",
    "sessioncam.com",
    "clicktale.net",
    "clarity.ms",
    "pushwelcome.com",
    "pushmaster.info",
    "propush.me",
    "pushmonetization.com",
    "adoperator.com",
    "targeleon.com",
    "clickunder.org",
    "popmyads.com",
    "popvertising.com",
    "propeller-tracking.com",
    "onclickbright.com",
    "onclickperformance.com",
    "onclickalgo.com",
    "onclickpredictiv.com",
    "onclickmega.com",
    "onclicksuper.com",
    "adsterra.net",
    "adsterratools.com",
    "atdmt.com",
    "adform.net",
    "admob.com",
    "adition.com",
    "advertising.com",
    "yandexadexchange.net",
    "an.yandex.ru",
    "offerforge.com",
    "tradedoubler.com",
    "zanox.com",
    "cj.com",
    "linkshare.com",
    "shareasale.com",
    "adtarget.me",
    "adgear.com",
    "adtech.de",
    "yieldlove.com",
    "adscale.de",
    "yieldmanager.com",
    "adtechus.com",
    "admeta.com",
    "adshuffle.com",
    "contextweb.com",
    "dotomi.com",
    "specificclick.net",
    "interclick.com",
    "mediaplex.com",
    "valueclick.com",
    "fastclick.net",
    "burstnet.com",
    "tribalfusion.com",
    "chitika.net",
    "bidvertiser.net",
    "adknowledge.com",
    "revenuehits.com",
    "infolinks.net",
    "buysellads.com",
    "directleads.com",
    "linkbucks.com",
    "adf.ly",
    "shorte.st",
    "ouo.io",
    "linkvertise.com",
    "bc.vc",
    "tinyium.com",
    "q.gs",
    "j.gs",
    "yenimedya.com.tr",
    "www.yenimedya.com.tr",
    "adsby.io",
    "cdn.adsby.io",
    "membrana.media",
    "cdn.membrana.media",
    "idealmedia.io",
    "jsc.idealmedia.io",
    "gemius.pl",
    "hit.gemius.pl",
    "virgul.com",
    "ad.virgul.com",
    "medyanet.net",
    "ad.medyanet.net",
];

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CategoriesConfig {
    pub ads: bool,
    pub telemetry: bool,
    pub malware: bool,
    pub social: bool,
    #[serde(default = "default_true")]
    pub popups: bool,
}

impl Default for CategoriesConfig {
    fn default() -> Self {
        Self {
            ads: true,
            telemetry: true,
            malware: true,
            social: false,
            popups: true,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TestDetail {
    pub domain: String,
    pub expected_blocked: bool,
    pub actual_blocked: bool,
    pub resolved_ip: String,
    pub latency_ms: f64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TestSummary {
    pub success: bool,
    pub message: String,
    pub avg_latency_ms: f64,
    pub blocked_tested: usize,
    pub allowed_tested: usize,
    pub timestamp: String,
    pub details: Vec<TestDetail>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct OmaBlockConfig {
    pub enabled: bool,
    #[serde(default)]
    pub blocking_level: BlockingLevel,
    pub categories: CategoriesConfig,
    pub whitelist: Vec<String>,
    pub blacklist: Vec<String>,
    pub last_updated: Option<String>,
    pub last_test: Option<TestSummary>,
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default)]
    pub paused_until: Option<u64>,
    // Same default as OmaBlockConfig::default(), so old configs without the field
    // behave like fresh installs
    #[serde(default)]
    pub doh_prevention: bool,
    #[serde(default = "default_true")]
    pub ai_protection: bool,
    #[serde(default)]
    pub kernel_enforcement: bool,
}

impl Default for OmaBlockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            blocking_level: BlockingLevel::Aggressive,
            categories: CategoriesConfig::default(),
            whitelist: Vec::new(),
            blacklist: Vec::new(),
            last_updated: Some("Built-in Curated v1.0".to_string()),
            last_test: None,
            auto_update: false,
            paused_until: None,
            doh_prevention: false,
            ai_protection: true,
            kernel_enforcement: false,
        }
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct StatusOutput {
    pub enabled: bool,
    pub blocking_level: String,
    pub active_rules: usize,
    pub total_rules: usize,
    pub categories: CategoriesConfig,
    pub category_counts: HashMap<String, usize>,
    pub whitelist: Vec<String>,
    pub blacklist: Vec<String>,
    pub last_updated: String,
    pub last_test: Option<TestSummary>,
    pub system_hosts_active: bool,
    pub auto_update: bool,
    pub paused_until: Option<u64>,
    pub pause_remaining_secs: Option<u64>,
    pub doh_prevention: bool,
    pub ai_protection: bool,
    pub kernel_enforcement: bool,
    pub kernel_status: KernelFilterStatus,
    pub network_blackout_active: bool,
    pub usb_armor_enabled: bool,
    pub self_integrity_hash: String,
    pub idn_homograph_detected: bool,
}

/// Generates a local timestamp string in pure Rust using POSIX localtime_r
pub fn get_current_timestamp() -> String {
    #[cfg(unix)]
    {
        // SAFETY: time() and localtime_r() are standard POSIX libc calls.
        unsafe {
            let mut t: libc::time_t = 0;
            libc::time(&mut t);
            let mut tm: libc::tm = std::mem::zeroed();
            if !libc::localtime_r(&t, &mut tm).is_null() {
                return format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}",
                    tm.tm_year + 1900,
                    tm.tm_mon + 1,
                    tm.tm_mday,
                    tm.tm_hour,
                    tm.tm_min
                );
            }
        }
    }
    "Recently".to_string()
}

pub fn get_now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pure state transition: re-enables the shield when the pause deadline has passed.
fn expire_pause_if_due(cfg: &mut OmaBlockConfig, now: u64) -> bool {
    match cfg.paused_until {
        Some(until) if now >= until => {
            cfg.paused_until = None;
            cfg.enabled = true;
            true
        }
        _ => false,
    }
}

fn check_pause_expiry(cfg: &mut OmaBlockConfig, rules: &ParsedRules) -> bool {
    if !expire_pause_if_due(cfg, get_now_unix()) {
        return false;
    }
    save_config(cfg);
    let count = sync_system_hosts(cfg, rules);
    send_notification(
        "OmaBlock Shield: REACTIVATED",
        &format!("Pause period ended. {} rules restored.", count),
    );
    true
}

fn get_state_dir() -> PathBuf {
    let dir = secure_fs::state_dir().join("omarchy/omablock");
    let _ = secure_fs::ensure_state_dir(&dir);
    dir
}

fn get_config_path() -> PathBuf {
    get_state_dir().join("config.json")
}

fn get_cached_rules_path() -> PathBuf {
    get_state_dir().join("rules_cached.txt")
}

fn get_active_hosts_path() -> PathBuf {
    get_state_dir().join("active_hosts.txt")
}

fn load_config() -> OmaBlockConfig {
    let path = get_config_path();
    if fs::symlink_metadata(&path).is_ok() {
        match secure_fs::read_secure_file(&path) {
            Ok(data) => match serde_json::from_str::<OmaBlockConfig>(&data) {
                Ok(cfg) => return cfg,
                Err(e) => {
                    // Keep the user's whitelist/blacklist recoverable instead of silently
                    // overwriting the file with defaults.
                    let backup = path.with_file_name(format!("config.json.corrupt-{}", get_now_unix()));
                    eprintln!(
                        "Warning: config.json is invalid ({}); moved to {} and starting from defaults",
                        e,
                        backup.display()
                    );
                    let _ = fs::rename(&path, &backup);
                }
            },
            Err(_) => {
                // Unreadable (wrong owner, symlink, too large): do not overwrite it.
                // The error text (owner UIDs) is not echoed to the log.
                eprintln!(
                    "Warning: cannot read {} securely (wrong owner, symlink, too large or not UTF-8); using defaults without saving",
                    path.display()
                );
                CONFIG_UNREADABLE.store(true, std::sync::atomic::Ordering::Relaxed);
                return OmaBlockConfig::default();
            }
        }
    }
    let default_cfg = OmaBlockConfig::default();
    save_config(&default_cfg);
    default_cfg
}

/// Serialises load-modify-save cycles between concurrent engine invocations
/// (panel polls, queued actions, a long-running --update). Released on drop/exit.
fn acquire_config_lock() -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let dir = get_state_dir();
    let _ = secure_fs::ensure_state_dir(&dir);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join("engine.lock"))
        .ok()?;
    // SAFETY: flock on a valid, owned file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc == 0 {
        Some(file)
    } else {
        None
    }
}

const PAUSE_TIMER_UNIT: &str = "omablock-pause-expiry";

/// Schedules `--expire-pause` with a transient systemd user timer, so the shield comes
/// back on time even when no panel is polling the status.
fn schedule_pause_expiry(secs: u64) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Some(exe) = exe.to_str().map(str::to_string) else {
        return false;
    };
    let pairs = get_gui_env_pairs();
    let envs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    // Replace a timer left from an earlier pause
    let _ = subproc::run_cmd_bounded(
        "/usr/bin/systemctl",
        &["--user", "stop", &format!("{}.timer", PAUSE_TIMER_UNIT)],
        &envs,
        deadline,
        4096,
    );
    let on_active = format!("--on-active={}s", secs.max(1));
    let unit = format!("--unit={}", PAUSE_TIMER_UNIT);
    subproc::run_cmd_bounded(
        "/usr/bin/systemd-run",
        &["--user", "--collect", "--quiet", &unit, &on_active, "--timer-property=AccuracySec=1s", &exe, "--expire-pause"],
        &envs,
        Instant::now() + Duration::from_secs(5),
        4096,
    )
    .is_some()
}

/// SHA-256 that build.sh recorded for the running binary, if it was installed that way.
fn expected_install_hash() -> Option<String> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let manifest = secure_fs::read_secure_file(&get_state_dir().join("install_manifest.json")).ok()?;
    let data: serde_json::Value = serde_json::from_str(&manifest).ok()?;
    let files = data.get("files")?.as_object()?;
    files.iter().find_map(|(path, digest)| {
        let recorded = std::path::Path::new(path).canonicalize().ok()?;
        if recorded == exe {
            digest.as_str().map(str::to_string)
        } else {
            None
        }
    })
}

/// AI protection: before a domain is whitelisted, warn when the classifier rates it as a
/// phishing / homograph look-alike, and remember homograph sightings for the status view.
fn ai_review_whitelist_candidate(cfg: &OmaBlockConfig, domain: &str) {
    if !cfg.ai_protection {
        return;
    }
    let assessment = DgaClassifier::new().assess(domain);
    if assessment.is_suspicious && assessment.classification == AiClassification::PhishingTyposquat {
        eprintln!(
            "Warning: '{}' looks like a phishing/typosquat domain (risk {:.2}): {}",
            domain,
            assessment.risk_score,
            assessment.reasons.join("; ")
        );
        send_notification(
            "OmaBlock AI Warning",
            &format!("{} looks like a phishing look-alike; whitelisted anyway", domain),
        );
    }
}

/// Set when config.json exists but could not be read. The defaults returned in that
/// case must never be saved over the file or applied to /etc/hosts, or the user's
/// whitelist and blacklist would be lost.
static CONFIG_UNREADABLE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn refuse_if_config_unreadable() {
    if CONFIG_UNREADABLE.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "Error: {} could not be read, so no changes were made. Fix its owner or contents, or move it away to start from defaults.",
            get_config_path().display()
        );
        std::process::exit(1);
    }
}

fn save_config(cfg: &OmaBlockConfig) {
    refuse_if_config_unreadable();
    let path = get_config_path();
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        if let Err(e) = secure_fs::atomic_write_secure(&path, json.as_bytes()) {
            eprintln!("Warning: Failed to save config securely: {}", e);
        }
    }
}

fn get_gui_env_pairs() -> Vec<(&'static str, String)> {
    let env_keys = [
        "DBUS_SESSION_BUS_ADDRESS",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XDG_RUNTIME_DIR",
        "XAUTHORITY",
    ];
    let mut pairs = Vec::new();
    for k in env_keys {
        if let Ok(v) = std::env::var(k) {
            pairs.push((k, v));
        }
    }
    pairs
}

fn get_sync_bin_path() -> &'static str {
    if std::path::Path::new("/usr/bin/omablock-hosts-sync").exists() {
        "/usr/bin/omablock-hosts-sync"
    } else {
        "/usr/local/bin/omablock-hosts-sync"
    }
}

/// Runs omablock-hosts-sync as root: non-interactive sudo first, then pkexec (polkit prompt).
/// The sudo deadline leaves room for a large apply (resolvectl + nft can each take
/// up to 10 s in the helper), so a slow but authorised run is not retried through
/// pkexec with a second password prompt.
fn run_privileged_helper(args: &[&str], max_output: usize) -> Option<Vec<u8>> {
    let sync_bin = get_sync_bin_path();
    if !std::path::Path::new(sync_bin).exists() {
        // User-space install without the package: nothing to run, and asking pkexec
        // would show a password prompt only to fail on the missing file
        if !HELPER_MISSING.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!("Notice: omablock-hosts-sync is not installed; settings are saved but not applied system-wide");
        }
        return None;
    }
    let mut sudo_args = vec!["-n", sync_bin];
    sudo_args.extend_from_slice(args);
    let deadline = Instant::now() + Duration::from_secs(30);
    let res = subproc::run_cmd_bounded("sudo", &sudo_args, &[], deadline, max_output);
    if res.is_some() || !std::path::Path::new("/usr/bin/pkexec").exists() {
        return res;
    }

    let pairs = get_gui_env_pairs();
    let gui_envs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let mut pk_args = vec![sync_bin];
    pk_args.extend_from_slice(args);
    // Includes the time the user needs to type a password in the polkit dialog
    let pk_deadline = Instant::now() + Duration::from_secs(90);
    subproc::run_cmd_bounded("/usr/bin/pkexec", &pk_args, &gui_envs, pk_deadline, max_output)
}

fn send_notification(summary: &str, body: &str) {
    let pairs = get_gui_env_pairs();
    let extra_envs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let deadline = Instant::now() + Duration::from_millis(1500);

    let glyph = "󰕓";
    let status = subproc::run_cmd_bounded(
        "omarchy-notification-send",
        &[
            "--app-name",
            "OmaBlock",
            "-g",
            glyph,
            "-u",
            "normal",
            summary,
            body,
        ],
        &extra_envs,
        deadline,
        4096,
    );

    if status.is_none() {
        let _ = subproc::run_cmd_bounded(
            "notify-send",
            &["-a", "OmaBlock", "-i", "dialog-information", "--", summary, body],
            &extra_envs,
            deadline,
            4096,
        );
    }
}

fn flush_dns_cache() {
    let deadline = Instant::now() + Duration::from_secs(3);
    let res = subproc::run_cmd_bounded(
        "resolvectl",
        &["flush-caches"],
        &[],
        deadline,
        4096,
    );
    if res.is_none() {
        let deadline2 = Instant::now() + Duration::from_secs(3);
        let _ = subproc::run_cmd_bounded(
            "sudo",
            &["-n", "resolvectl", "flush-caches"],
            &[],
            deadline2,
            4096,
        );
    }
}

pub struct ParsedRules {
    pub all_rules: HashMap<String, String>, // domain -> category
    pub category_counts: HashMap<String, usize>,
}

fn load_all_rules() -> ParsedRules {
    let mut all_rules = HashMap::new();
    let mut category_counts: HashMap<String, usize> = HashMap::new();
    category_counts.insert("ads".to_string(), 0);
    category_counts.insert("telemetry".to_string(), 0);
    category_counts.insert("malware".to_string(), 0);
    category_counts.insert("social".to_string(), 0);
    category_counts.insert("popups".to_string(), 0);

    // 1. Always load curated builtin rules FIRST (ensures telemetry and ad sinks exist)
    let rejected = parse_rules_content(BUILTIN_RULES, &mut all_rules);
    debug_assert_eq!(rejected, 0, "builtin rules must all be valid domains");

    // 2. Load dedicated built-in popup and redirect shield rules
    for domain in BUILTIN_POPUP_RULES {
        if let Ok(valid) = validate_domain(domain) {
            all_rules.insert(valid, "popups".to_string());
        }
    }

    // 3. Overlay cached upstream rules if available (bounded to 32 MiB)
    let cached_path = get_cached_rules_path();
    if cached_path.exists() {
        if let Ok(content) = secure_fs::read_secure_file_bounded(&cached_path, 32 * 1024 * 1024) {
            let rejected = parse_rules_content(&content, &mut all_rules);
            if rejected > 0 {
                eprintln!("OmaBlock: skipped {} invalid entries in cached rules", rejected);
            }
        }
    }

    for cat in all_rules.values() {
        if let Some(c) = category_counts.get_mut(cat) {
            *c = (*c).saturating_add(1);
        }
    }

    ParsedRules {
        all_rules,
        category_counts,
    }
}

/// Number of IPv4 sinkhole entries OmaBlock currently has in /etc/hosts.
fn count_system_hosts_rules() -> usize {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/etc/hosts")
    {
        Ok(file) if file.metadata().map(|m| m.is_file()).unwrap_or(false) => {
            count_managed_hosts_rules(BufReader::new(file))
        }
        _ => 0,
    }
}

#[cfg(test)]
pub fn is_system_hosts_active_from_reader<R: BufRead>(reader: R) -> bool {
    let mut inside_block = false;
    let mut rule_count = 0;
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.contains("# --- BEGIN OMABLOCK MANAGED RULES ---") {
            inside_block = true;
            continue;
        }
        if trimmed.contains("# --- END OMABLOCK MANAGED RULES ---") {
            break;
        }
        if inside_block && !trimmed.is_empty() && !trimmed.starts_with('#') {
            rule_count += 1;
        }
    }
    inside_block && rule_count > 0
}

/// Set when a privileged hosts sync fails, so the command exits non-zero and the
/// panel can report the failure instead of a success toast.
static SYNC_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Set when the privileged helper is not installed (build.sh-only setup); exit code 4.
static HELPER_MISSING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Exit for a command that needed the privileged helper and did not get it to run.
fn exit_privileged_failure() -> ! {
    let missing = HELPER_MISSING.load(std::sync::atomic::Ordering::Relaxed);
    std::process::exit(if missing { 4 } else { 1 })
}

fn sync_system_hosts(cfg: &OmaBlockConfig, rules: &ParsedRules) -> usize {
    refuse_if_config_unreadable();
    if !cfg.enabled {
        if run_privileged_helper(&["--clear"], 16384).is_none() {
            SYNC_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        return 0;
    }

    let whitelist_set: HashSet<String> = cfg.whitelist.iter().map(|d| d.to_lowercase()).collect();
    // Optimization: precompute suffix patterns once to avoid format! per rule iteration
    let wl_suffixes: Vec<String> = whitelist_set.iter().map(|w| format!(".{}", w)).collect();
    let mut active_domains: HashSet<String> = HashSet::new();

    for (domain, cat) in &rules.all_rules {
        let is_cat_enabled = match cfg.blocking_level {
            BlockingLevel::Standard => match cat.as_str() {
                "ads" => cfg.categories.ads,
                "malware" => cfg.categories.malware,
                _ => false,
            },
            // Ultimate turns every category on when selected (see --set-level), but the
            // per-category toggles still apply afterwards so the UI switches are not inert.
            BlockingLevel::Aggressive | BlockingLevel::Ultimate => match cat.as_str() {
                "ads" => cfg.categories.ads,
                "telemetry" => cfg.categories.telemetry,
                "malware" => cfg.categories.malware,
                "social" => cfg.categories.social,
                "popups" => cfg.categories.popups,
                _ => true,
            },
        };

        if is_cat_enabled && !is_essential_domain(domain) {
            let mut whitelisted = whitelist_set.contains(domain);
            if !whitelisted {
                for suffix in &wl_suffixes {
                    if domain.ends_with(suffix) {
                        whitelisted = true;
                        break;
                    }
                }
            }
            if !whitelisted {
                active_domains.insert(domain.clone());
            }
        }
    }

    // Add blacklist
    for bl in &cfg.blacklist {
        active_domains.insert(bl.to_lowercase());
    }

    // DoH Bypass Prevention: Block encrypted DNS endpoints and canary domains to ensure browsers honor system sinkhole rules
    // Ultimate switches doh_prevention on when selected; the toggle is honoured afterwards
    if cfg.doh_prevention {
        let doh_domains = [
            "use-application-dns.net", // Firefox Canary
            "dns.google",
            "dns.google.com",
            "cloudflare-dns.com",
            "chrome.cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "1dot1dot1dot1.cloudflare-dns.com",
            "dns.quad9.net",
            "doh.opendns.com",
            "dns.adguard-dns.com",
            "doh.cleanbrowsing.org",
            "dns.nextdns.io",
            "doh.applied-privacy.net",
            "dnsforge.de",
            "doh.mullvad.net",
            "doh.controld.com",
            "dns.alidns.com",
            "doh.pub",
            "dns.sb",
        ];
        for d in &doh_domains {
            // A DoH resolver the user explicitly whitelisted stays reachable
            let whitelisted = whitelist_set.contains(*d) || wl_suffixes.iter().any(|s| d.ends_with(s.as_str()));
            if !whitelisted {
                active_domains.insert(d.to_string());
            }
        }
    }

    let active_path = get_active_hosts_path();
    let mut buf = Vec::with_capacity(active_domains.len().saturating_mul(32));
    for d in &active_domains {
        let _ = writeln!(buf, "0.0.0.0 {}", d);
    }

    if let Err(e) = secure_fs::atomic_write_secure(&active_path, &buf) {
        eprintln!("Warning: Failed to write active hosts securely: {}", e);
        return 0;
    }

    let path_str = match active_path.to_str() {
        Some(s) => s,
        None => return 0,
    };

    let mut args = vec!["--apply", path_str];
    if cfg.kernel_enforcement {
        args.push("--with-kernel");
    }
    let res = run_privileged_helper(&args, 32768);

    if res.is_some() {
        active_domains.len()
    } else {
        if !HELPER_MISSING.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!("Warning: omablock-hosts-sync --apply failed or timed out");
            SYNC_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        0
    }
}

fn run_verification_test(cfg: &mut OmaBlockConfig, _rules: &ParsedRules) -> TestSummary {
    let test_domains = vec![
        ("doubleclick.net", cfg.categories.ads),
        ("pagead2.googlesyndication.com", cfg.categories.ads),
        ("telemetry.microsoft.com", cfg.categories.telemetry),
        ("google-analytics.com", cfg.categories.telemetry),
        ("archlinux.org", false),
    ];

    let mut details = Vec::new();
    let mut total_latency = 0.0;
    let mut all_passed = true;
    let mut blocked_count: usize = 0;
    let mut allowed_count: usize = 0;

    for (domain, should_block) in test_domains {
        let start = Instant::now();
        let target = format!("{}:80", domain);
        let mut is_blocked = false;
        let mut resolved_ip = "UNRESOLVED".to_string();

        if let Ok(mut addrs) = target.to_socket_addrs() {
            if let Some(addr) = addrs.next() {
                resolved_ip = addr.ip().to_string();
                if resolved_ip == "0.0.0.0" || resolved_ip == "127.0.0.1" {
                    is_blocked = true;
                }
            }
        }

        let elapsed_ms = (start.elapsed().as_nanos() as f64) / 1_000_000.0;
        total_latency += elapsed_ms;

        let pass = if should_block {
            if cfg.enabled {
                is_blocked
            } else {
                !is_blocked
            }
        } else {
            !is_blocked
        };

        if !pass {
            all_passed = false;
        }

        if is_blocked {
            blocked_count = blocked_count.saturating_add(1);
        } else {
            allowed_count = allowed_count.saturating_add(1);
        }

        details.push(TestDetail {
            domain: domain.to_string(),
            expected_blocked: should_block && cfg.enabled,
            actual_blocked: is_blocked,
            resolved_ip,
            latency_ms: (elapsed_ms * 100.0).round() / 100.0,
        });
    }

    let avg_latency = if !details.is_empty() {
        (total_latency / details.len() as f64 * 100.0).round() / 100.0
    } else {
        0.0
    };

    let summary_msg = if cfg.enabled {
        if all_passed {
            format!(
                "Protection Verified: {}/4 ad & tracker domains blocked (avg {}ms)",
                blocked_count, avg_latency
            )
        } else {
            "Partial: Some domains were not blocked by sinkhole".to_string()
        }
    } else {
        "Shield Disabled: All queries allowed".to_string()
    };

    let now_str = get_current_timestamp();

    let summary = TestSummary {
        success: all_passed,
        message: summary_msg,
        avg_latency_ms: avg_latency,
        blocked_tested: blocked_count,
        allowed_tested: allowed_count,
        timestamp: now_str,
        details,
    };

    cfg.last_test = Some(summary.clone());
    save_config(cfg);
    summary
}

fn update_blocklists_online(cfg: &mut OmaBlockConfig, rules: &mut ParsedRules) -> bool {
    let cached_path = get_cached_rules_path();
    let temp_download = get_state_dir().join("download_hosts.tmp");

    let urls: Vec<(&str, &str)> = vec![
        ("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/popupads-onlydomains.txt", "popups"),
        ("https://v.firebog.net/hosts/Admiral.txt", "popups"),
        ("https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Spam/hosts", "popups"),
        ("https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Risk/hosts", "malware"),
        // HaGeZi Ultimate also covers first-party telemetry that sites rely on, so it is not
        // part of Standard (ads + malware); Aggressive and Ultimate include it via telemetry
        ("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/ultimate-onlydomains.txt", "telemetry"),
        ("https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "ads"),
        ("https://v.firebog.net/hosts/Easyprivacy.txt", "telemetry"),
        ("https://v.firebog.net/hosts/AdguardDNS.txt", "ads"),
    ];

    let mut new_domains = HashMap::new();

    for (url, default_cat) in urls {
        // Ensure no pre-existing file or symlink exists before curl writes to it
        let _ = fs::remove_file(&temp_download);

        let temp_str = match temp_download.to_str() {
            Some(s) => s,
            None => continue,
        };

        let deadline = Instant::now() + Duration::from_secs(20);
        let status = subproc::run_cmd_bounded(
            "curl",
            // Cap each list and restrict to HTTPS (including redirects) so a hostile response cannot fill disk or downgrade protocol
            &[
                "-sSL",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-time",
                "18",
                "--max-filesize",
                "52428800",
                url,
                "-o",
                temp_str,
            ],
            &[],
            deadline,
            4096,
        );

        if status.is_some() {
            use std::os::unix::fs::OpenOptionsExt;
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&temp_download);
            if let Ok(f) = opened {
                if !f.metadata().map(|m| m.is_file()).unwrap_or(false) {
                    let _ = fs::remove_file(&temp_download);
                    continue;
                }
                let reader = BufReader::new(f);
                for line in reader.lines().map_while(Result::ok) {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('/') {
                        continue;
                    }
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    let (domain, cat) = if parts.len() >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1") {
                        (parts[1].to_lowercase(), default_cat)
                    } else if parts.len() == 1 {
                        (parts[0].to_lowercase(), default_cat)
                    } else {
                        continue;
                    };

                    if domain != "0.0.0.0" && domain != "localhost" && !domain.is_empty() {
                        if let Ok(valid_d) = validate_domain(&domain) {
                            new_domains.insert(valid_d, cat.to_string());
                            if new_domains.len() >= 500_000 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        let _ = fs::remove_file(&temp_download);
        if new_domains.len() >= 500_000 {
            break;
        }
    }

    if new_domains.len() > 1000 {
        let mut out_buf = Vec::with_capacity(new_domains.len().saturating_mul(32));
        for (d, c) in &new_domains {
            let _ = writeln!(out_buf, "{} {}", c, d);
        }

        if let Err(e) = secure_fs::atomic_write_secure(&cached_path, &out_buf) {
            eprintln!("Warning: Failed to write cached rules: {}", e);
        }

        // The download can take minutes; reload the config under the lock so changes
        // made meanwhile (e.g. a whitelist entry added from the panel) are not overwritten.
        let _lock = acquire_config_lock();
        *cfg = load_config();
        let now_str = get_current_timestamp();
        cfg.last_updated = Some(now_str);
        save_config(cfg);

        *rules = load_all_rules();
        if cfg.enabled {
            sync_system_hosts(cfg, rules);
        }
        send_notification(
            "OmaBlock Updated",
            &format!("Loaded {} domains from upstream blocklists", new_domains.len()),
        );
        true
    } else {
        send_notification("OmaBlock Update", "Failed to reach blocklist servers");
        false
    }
}

fn main() {
    let _ = self_defense::enforce_anti_tamper();
    
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("--status");
    let is_status = matches!(command, "--status" | "--json");
    // Status polls stay lock-free; long downloads lock only around their final save.
    let _config_lock = if is_status || matches!(command, "--update" | "--startup") {
        None
    } else {
        acquire_config_lock()
    };
    let mut cfg = load_config();
    let mut rules = load_all_rules();
    if is_status && expire_pause_if_due(&mut cfg.clone(), get_now_unix()) {
        // A status poll noticed the pause ended: take the lock and re-check on fresh state
        let _lock = acquire_config_lock();
        cfg = load_config();
        let _ = check_pause_expiry(&mut cfg, &rules);
    } else if matches!(command, "--update" | "--startup") {
        // These run without the command-wide lock (downloads can take minutes), so the
        // pause check and its save happen under a short lock on freshly loaded state
        let _lock = acquire_config_lock();
        cfg = load_config();
        let _ = check_pause_expiry(&mut cfg, &rules);
    } else if !is_status {
        let _ = check_pause_expiry(&mut cfg, &rules);
    }

    if args.len() < 2 || args[1] == "--status" || args[1] == "--json" {
        let enforced = count_system_hosts_rules();
        let system_active = enforced > 0;
        let active_count = if cfg.enabled { enforced } else { 0 };

        let now = get_now_unix();
        let pause_remaining = cfg.paused_until.and_then(|u| {
            if u > now {
                Some(u - now)
            } else {
                None
            }
        });

        // Derived from the whitelist itself, so the alert stays on while any look-alike
        // domain is still whitelisted and clears once the last one is removed
        let idn_detected = cfg.ai_protection && cfg.whitelist.iter().any(|d| DgaClassifier::detect_idn_homograph(d));

        let output = StatusOutput {
            enabled: cfg.enabled,
            blocking_level: cfg.blocking_level.as_str().to_string(),
            active_rules: active_count,
            total_rules: rules.all_rules.len(),
            categories: cfg.categories.clone(),
            category_counts: rules.category_counts.clone(),
            whitelist: cfg.whitelist.clone(),
            blacklist: cfg.blacklist.clone(),
            last_updated: cfg.last_updated.unwrap_or_else(|| "Curated v1.0".to_string()),
            last_test: cfg.last_test.clone(),
            system_hosts_active: system_active,
            auto_update: cfg.auto_update,
            paused_until: cfg.paused_until,
            pause_remaining_secs: pause_remaining,
            doh_prevention: cfg.doh_prevention,
            ai_protection: cfg.ai_protection,
            kernel_enforcement: cfg.kernel_enforcement,
            kernel_status: kernel::KernelNetfilter::query_status(),
            network_blackout_active: kernel::KernelNetfilter::is_network_blackout_active(),
            usb_armor_enabled: kernel::KernelNetfilter::is_usb_armor_enabled(),
            self_integrity_hash: self_defense::calculate_self_exe_sha256().unwrap_or_default(),
            idn_homograph_detected: idn_detected,
        };

        if let Ok(json) = serde_json::to_string_pretty(&output) {
            println!("{}", json);
        }
        return;
    }

    match args[1].as_str() {
        "--enable" => {
            cfg.enabled = true;
            cfg.paused_until = None;
            save_config(&cfg);
            let count = sync_system_hosts(&cfg, &rules);
            send_notification(
                "OmaBlock Shield: ACTIVE",
                &format!("Kernel sinkhole active with {} rules", count),
            );
            println!("OmaBlock enabled: {} rules active.", count);
        }
        "--disable" => {
            cfg.enabled = false;
            cfg.paused_until = None;
            save_config(&cfg);
            sync_system_hosts(&cfg, &rules);
            send_notification(
                "OmaBlock Shield: DISABLED",
                "System DNS restored without filtering",
            );
            println!("OmaBlock disabled.");
        }
        "--toggle" => {
            cfg.enabled = !cfg.enabled;
            cfg.paused_until = None;
            save_config(&cfg);
            let count = sync_system_hosts(&cfg, &rules);
            if cfg.enabled {
                send_notification(
                    "OmaBlock Shield: ACTIVE",
                    &format!("Protection active ({} rules)", count),
                );
            } else {
                send_notification("OmaBlock Shield: DISABLED", "AdBlocker disabled");
            }
            println!("Toggled OmaBlock to: {}", cfg.enabled);
        }
        "--toggle-category" => {
            if args.len() > 2 {
                let cat = args[2].to_lowercase();
                match cat.as_str() {
                    "ads" => cfg.categories.ads = !cfg.categories.ads,
                    "telemetry" => cfg.categories.telemetry = !cfg.categories.telemetry,
                    "malware" => cfg.categories.malware = !cfg.categories.malware,
                    "social" => cfg.categories.social = !cfg.categories.social,
                    "popups" | "popup" => cfg.categories.popups = !cfg.categories.popups,
                    _ => {
                        eprintln!("Unknown category: {}", cat);
                        std::process::exit(2);
                    }
                }
                save_config(&cfg);
                if cfg.enabled {
                    sync_system_hosts(&cfg, &rules);
                }
                println!("Category '{}' toggled.", cat);
            }
        }
        "--whitelist-add" => {
            if args.len() > 2 {
                match validate_domain(&args[2]) {
                    Ok(domain) => {
                        if !cfg.whitelist.contains(&domain) {
                            ai_review_whitelist_candidate(&cfg, &domain);
                            cfg.whitelist.push(domain.clone());
                            save_config(&cfg);
                            if cfg.enabled {
                                sync_system_hosts(&cfg, &rules);
                            }
                            println!("Domain '{}' added to whitelist.", domain);
                        } else {
                            println!("Domain '{}' already in whitelist.", domain);
                        }
                    }
                    Err(e) => {
                        eprintln!("Invalid domain: {}", e);
                        std::process::exit(2);
                    }
                }
            }
        }
        "--whitelist-remove" => {
            if args.len() > 2 {
                // Same normalisation as validate_domain so "Example.com." matches the stored entry
                let domain = args[2].trim().trim_end_matches('.').to_lowercase();
                cfg.whitelist.retain(|d| d != &domain);
                save_config(&cfg);
                // Older versions kept the IDN alert in a state file; it is now derived from the whitelist
                let _ = std::fs::remove_file(get_state_dir().join("idn_detected.state"));
                if cfg.enabled {
                    sync_system_hosts(&cfg, &rules);
                }
                println!("Domain '{}' removed from whitelist.", domain);
            }
        }
        "--blacklist-add" => {
            if args.len() > 2 {
                match validate_domain(&args[2]) {
                    Ok(domain) => {
                        if !cfg.blacklist.contains(&domain) {
                            cfg.blacklist.push(domain.clone());
                            save_config(&cfg);
                            if cfg.enabled {
                                sync_system_hosts(&cfg, &rules);
                            }
                            println!("Domain '{}' added to custom blacklist.", domain);
                        } else {
                            println!("Domain '{}' already in custom blacklist.", domain);
                        }
                    }
                    Err(e) => {
                        eprintln!("Invalid domain: {}", e);
                        std::process::exit(2);
                    }
                }
            }
        }
        "--blacklist-remove" => {
            if args.len() > 2 {
                // Same normalisation as validate_domain so "Example.com." matches the stored entry
                let domain = args[2].trim().trim_end_matches('.').to_lowercase();
                cfg.blacklist.retain(|d| d != &domain);
                save_config(&cfg);
                if cfg.enabled {
                    sync_system_hosts(&cfg, &rules);
                }
                println!("Domain '{}' removed from custom blacklist.", domain);
            }
        }
        "--test" => {
            let res = run_verification_test(&mut cfg, &rules);
            if let Ok(json) = serde_json::to_string_pretty(&res) {
                println!("{}", json);
            }
        }
        "--update" => {
            let ok = update_blocklists_online(&mut cfg, &mut rules);
            println!("Update finished. Success: {}", ok);
            if !ok {
                std::process::exit(1);
            }
        }
        "--flush" => {
            flush_dns_cache();
            println!("Flushed system DNS caches.");
        }
        "--sync" => {
            let count = sync_system_hosts(&cfg, &rules);
            println!("Synced {} rules to /etc/hosts.", count);
        }
        "--toggle-auto-update" => {
            cfg.auto_update = !cfg.auto_update;
            save_config(&cfg);
            println!("Auto-update on startup set to: {}", cfg.auto_update);
        }
        "--set-auto-update" => {
            if args.len() > 2 {
                let val = match args[2].to_lowercase().as_str() {
                    "true" | "1" | "on" => true,
                    "false" | "0" | "off" => false,
                    _ => {
                        eprintln!("Invalid boolean value: {}", args[2]);
                        std::process::exit(2);
                    }
                };
                cfg.auto_update = val;
                save_config(&cfg);
                println!("Auto-update on startup set to: {}", cfg.auto_update);
            }
        }
        "--startup" => {
            println!("OmaBlock startup health check and optimization starting...");
            {
                // Apply the saved state, not the one read at process start: a --disable
                // run while the rules were loading must not be undone here
                let _lock = acquire_config_lock();
                cfg = load_config();
                if cfg.enabled {
                    let synced = sync_system_hosts(&cfg, &rules);
                    println!("System hosts shield verified and synced ({} rules active).", synced);
                }
            }
            if cfg.auto_update {
                println!("Auto-update on startup is active. Fetching latest rules...");
                let ok = update_blocklists_online(&mut cfg, &mut rules);
                println!("Startup update finished. Success: {}", ok);
            } else {
                println!("Auto-update on startup is disabled. Skipping remote fetch.");
            }
            println!("OmaBlock startup optimization completed successfully.");
        }
        "--pause" => {
            let mins: u64 = if args.len() > 2 {
                args[2].parse().unwrap_or(5)
            } else {
                5
            };
            let mins = mins.max(1);
            let now = get_now_unix();
            cfg.paused_until = Some(now.saturating_add(mins.saturating_mul(60)));
            cfg.enabled = false;
            save_config(&cfg);
            sync_system_hosts(&cfg, &rules);
            if !schedule_pause_expiry(mins.saturating_mul(60)) {
                eprintln!("Notice: no systemd user timer; the pause ends on the next panel refresh after it expires");
            }
            send_notification(
                "OmaBlock Shield: PAUSED",
                &format!("AdBlocker paused for {} minutes", mins),
            );
            println!("OmaBlock paused for {} minutes.", mins);
        }
        "--restore-hosts" | "restore-hosts" => {
            // Puts back the /etc/hosts saved before OmaBlock's first apply
            let ok = run_privileged_helper(&["--restore-backup"], 16384).is_some();
            println!("Hosts restored from backup: {}", ok);
            if !ok {
                exit_privileged_failure();
            }
            // The restored file has no OmaBlock block; turn the shield off so the next
            // action does not silently re-apply it and the status matches /etc/hosts
            cfg.enabled = false;
            cfg.paused_until = None;
            save_config(&cfg);
            println!("Protection disabled; run --enable to apply the blocklist again.");
        }
        "--expire-pause" => {
            // Run by the systemd user timer that --pause schedules. A no-op unless a pause
            // is still pending and due, so a manual resume/disable in between is respected.
            if check_pause_expiry(&mut cfg, &rules) {
                println!("Pause expired; protection resumed.");
            } else {
                println!("No expired pause.");
            }
        }
        "--resume" => {
            cfg.paused_until = None;
            cfg.enabled = true;
            save_config(&cfg);
            let count = sync_system_hosts(&cfg, &rules);
            send_notification(
                "OmaBlock Shield: ACTIVE",
                &format!("Protection resumed ({} rules active)", count),
            );
            println!("OmaBlock protection resumed.");
        }
        "--toggle-doh-guard" => {
            cfg.doh_prevention = !cfg.doh_prevention;
            save_config(&cfg);
            if cfg.enabled {
                sync_system_hosts(&cfg, &rules);
            }
            println!("Browser DoH bypass prevention set to: {}", cfg.doh_prevention);
        }
        "--set-level" => {
            if args.len() > 2 {
                if let Some(level) = BlockingLevel::from_str(&args[2]) {
                    let leaving_ultimate =
                        cfg.blocking_level == BlockingLevel::Ultimate && level != BlockingLevel::Ultimate;
                    cfg.blocking_level = level;
                    if leaving_ultimate {
                        // Undo what the Ultimate preset switched on; the user can re-enable them
                        cfg.doh_prevention = false;
                        cfg.kernel_enforcement = false;
                    }
                    match level {
                        BlockingLevel::Standard => {
                            cfg.categories.ads = true;
                            cfg.categories.malware = true;
                            cfg.categories.telemetry = false;
                            cfg.categories.social = false;
                            cfg.categories.popups = false;
                        }
                        BlockingLevel::Aggressive => {
                            cfg.categories.ads = true;
                            cfg.categories.malware = true;
                            cfg.categories.telemetry = true;
                            cfg.categories.social = false;
                            cfg.categories.popups = true;
                        }
                        BlockingLevel::Ultimate => {
                            cfg.categories.ads = true;
                            cfg.categories.malware = true;
                            cfg.categories.telemetry = true;
                            cfg.categories.social = true;
                            cfg.categories.popups = true;
                            cfg.doh_prevention = true;
                            cfg.ai_protection = true;
                            cfg.kernel_enforcement = true;
                        }
                    }
                    save_config(&cfg);
                    let count = if cfg.enabled {
                        sync_system_hosts(&cfg, &rules)
                    } else {
                        0
                    };
                    send_notification(
                        "OmaBlock Shield Level Updated",
                        &format!("Shield level set to {} ({} rules active)", level.display_name(), count),
                    );
                    println!("Blocking level set to: {} ({} active rules)", level.as_str(), count);
                } else {
                    eprintln!("Invalid level: '{}'. Choose from: standard, aggressive, ultimate", args[2]);
                    std::process::exit(2);
                }
            } else {
                eprintln!("Usage: omablock-engine --set-level <standard|aggressive|ultimate>");
            }
        }
        "--level" => {
            println!("{}", cfg.blocking_level.as_str());
        }
        "--toggle-ai" | "toggle-ai" => {
            cfg.ai_protection = !cfg.ai_protection;
            save_config(&cfg);
            println!("AI DGA and Phishing protection set to: {}", cfg.ai_protection);
        }
        "--toggle-kernel" | "toggle-kernel" => {
            cfg.kernel_enforcement = !cfg.kernel_enforcement;
            save_config(&cfg);
            if cfg.enabled {
                sync_system_hosts(&cfg, &rules);
            }
            println!("Kernel Netfilter enforcement set to: {}", cfg.kernel_enforcement);
        }
        "--ai-inspect" | "ai-inspect" => {
            if args.len() > 2 {
                let classifier = DgaClassifier::new();
                let assessment = classifier.assess(&args[2]);
                if let Ok(json) = serde_json::to_string_pretty(&assessment) {
                    println!("{}", json);
                }
            } else {
                eprintln!("Usage: omablock-engine ai-inspect <domain>");
            }
        }
        "--ai-scan" | "ai-scan" => {
            let classifier = DgaClassifier::new();
            let mut suspicious_list = Vec::new();
            // Sorted so the first 20 hits are the same on every run (HashMap order is random)
            let mut domains: Vec<&String> = rules.all_rules.keys().collect();
            domains.sort();
            for domain in domains {
                let assessment = classifier.assess(domain);
                if assessment.is_suspicious {
                    suspicious_list.push(assessment);
                    if suspicious_list.len() >= 20 {
                        break;
                    }
                }
            }
            if let Ok(json) = serde_json::to_string_pretty(&suspicious_list) {
                println!("{}", json);
            }
        }
        "--kernel-status" | "kernel-status" => {
            let st = KernelNetfilter::query_status();
            if let Ok(json) = serde_json::to_string_pretty(&st) {
                println!("{}", json);
            }
        }
        "--kernel-ruleset" | "kernel-ruleset" => {
            let sample_ips: Vec<std::net::IpAddr> = vec![
                "8.8.8.8".parse().unwrap(),
                "1.1.1.1".parse().unwrap(),
                "9.9.9.9".parse().unwrap(),
            ];
            let ruleset = KernelNetfilter::generate_ruleset(&sample_ips);
            println!("{}", ruleset);
        }
        "--verify-integrity" | "verify-integrity" => {
            let hash = match self_defense::calculate_self_exe_sha256() {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("INTEGRITY ERROR: {}", e);
                    std::process::exit(1);
                }
            };
            println!("INTEGRITY_HASH: {}", hash);
            // Compare with the hash build.sh recorded at install time
            match expected_install_hash() {
                Some(expected) if self_defense::constant_time_eq(expected.as_bytes(), hash.as_bytes()) => {
                    println!("STATUS: OK (matches install manifest)");
                }
                Some(_) => {
                    println!("STATUS: MISMATCH (binary differs from install manifest)");
                    std::process::exit(1);
                }
                None => {
                    // Package installs (/usr/bin) are tracked by pacman: `pacman -Qkk omarchy-omablock`
                    println!("STATUS: UNKNOWN (no install manifest entry for this binary)");
                    std::process::exit(3);
                }
            }
        }
        "--panic-blackout" | "panic-blackout" => {
            // nft needs root, so the blackout goes through the privileged helper
            let ok = run_privileged_helper(&["--blackout-on"], 16384).is_some();
            println!("Panic blackout applied: {}", ok);
            if !ok {
                exit_privileged_failure();
            }
        }
        "--resume-network" | "resume-network" => {
            let ok = run_privileged_helper(&["--blackout-off"], 16384).is_some();
            println!("Network resumed: {}", ok);
            if !ok {
                exit_privileged_failure();
            }
        }
        "--toggle-usb-armor" | "toggle-usb-armor" => {
            let status = kernel::KernelNetfilter::toggle_usb_armor();
            println!("USB Armor flag set to: {} (experimental: no USB devices are blocked yet)", status);
        }
        _ => {
            eprintln!("Usage: omablock-engine [--status|--json|--enable|--disable|--toggle|--set-level <standard|aggressive|ultimate>|--level|--toggle-category <cat>|--whitelist-add <d>|--whitelist-remove <d>|--blacklist-add <d>|--blacklist-remove <d>|--toggle-ai|--toggle-kernel|ai-inspect <domain>|ai-scan|kernel-status|kernel-ruleset|verify-integrity|--toggle-auto-update|--set-auto-update <bool>|--pause <mins>|--resume|--expire-pause|--panic-blackout|--resume-network|--restore-hosts|--toggle-usb-armor|--toggle-doh-guard|--startup|--test|--update|--flush]");
            std::process::exit(2);
        }
    }

    if !is_status && HELPER_MISSING.load(std::sync::atomic::Ordering::Relaxed) {
        std::process::exit(4);
    }
    if !is_status && SYNC_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_validation_valid() {
        assert!(validate_domain("doubleclick.net").is_ok());
        assert!(validate_domain("pagead2.googlesyndication.com").is_ok());
        assert!(validate_domain("sub.domain.example.co.uk").is_ok());
        assert!(validate_domain("my-domain-123.org.").is_ok());
        assert_eq!(validate_domain("EXAMPLE.COM.").unwrap(), "example.com");
    }

    #[test]
    fn test_domain_validation_injection_attacks() {
        // Space injection
        assert!(validate_domain("bad.com 0.0.0.0 evil.com").is_err());
        // Newline injection
        assert!(validate_domain("bad.com\n1.2.3.4 evil.com").is_err());
        // Carriage return
        assert!(validate_domain("bad.com\r\nevil.com").is_err());
        // Shell characters
        assert!(validate_domain("bad.com; rm -rf /").is_err());
        assert!(validate_domain("`id`.evil.com").is_err());
        assert!(validate_domain("$evil.com").is_err());
        // Path traversal / slashes
        assert!(validate_domain("../../etc/shadow").is_err());
        // Null byte
        assert!(validate_domain("test\0.com").is_err());
    }

    #[test]
    fn test_domain_validation_syntax_boundaries() {
        assert!(validate_domain("").is_err());
        assert!(validate_domain("   ").is_err());
        assert!(validate_domain(".leadingdot.com").is_err());
        assert!(validate_domain("empty..label.com").is_err());
        assert!(validate_domain("-leadinghyphen.com").is_err());
        assert!(validate_domain("trailinghyphen-.com").is_err());

        let long_label = "a".repeat(64) + ".com";
        assert!(validate_domain(&long_label).is_err());

        let long_domain = "a".repeat(250) + ".com";
        assert!(validate_domain(&long_domain).is_err());

        // Single label domains without dot
        assert!(validate_domain("localhost").is_err());
        assert!(validate_domain("router").is_err());

        // Reserved local / mDNS TLDs
        assert!(validate_domain("nas.local").is_err());
        assert!(validate_domain("gateway.lan").is_err());
        assert!(validate_domain("device.internal").is_err());
        assert!(validate_domain("1.0.0.127.in-addr.arpa").is_err());

        // Reserved system hostnames
        assert!(validate_domain("broadcasthost").is_err());
        assert!(validate_domain("0.0.0.0").is_err());
        assert!(validate_domain("255.255.255.255").is_err());
    }

    #[test]
    fn test_timestamp_pure_rust() {
        let ts = get_current_timestamp();
        assert!(!ts.is_empty());
        assert!(ts.contains('-'));
        assert!(ts.contains(':'));
    }

    #[test]
    fn test_subdomain_whitelist_suffix_matching() {
        let wl = ["google.com".to_string(), "archlinux.org".to_string()];
        let wl_suffixes: Vec<String> = wl.iter().map(|w| format!(".{}", w)).collect();

        let d1 = "mail.google.com";
        let d2 = "evilgoogle.com";
        let d3 = "sub.archlinux.org";

        let matches = |domain: &str| {
            wl.contains(&domain.to_string()) || wl_suffixes.iter().any(|s| domain.ends_with(s))
        };

        assert!(matches(d1));
        assert!(!matches(d2));
        assert!(matches(d3));
    }

    #[test]
    fn test_auto_update_config() {
        let mut cfg = OmaBlockConfig::default();
        assert!(!cfg.auto_update);
        cfg.auto_update = true;
        let json = serde_json::to_string(&cfg).unwrap();
        let loaded: OmaBlockConfig = serde_json::from_str(&json).unwrap();
        assert!(loaded.auto_update);
    }

    #[test]
    fn test_pause_expiry_logic() {
        let mut cfg = OmaBlockConfig::default();
        assert!(cfg.enabled);
        assert!(cfg.paused_until.is_none());

        // Set pause in the future
        let now = get_now_unix();
        cfg.paused_until = Some(now + 300);
        cfg.enabled = false;

        // Uses the pure transition only: check_pause_expiry would write the real
        // config in $HOME and run the privileged hosts sync.
        // Not yet expired
        assert!(!expire_pause_if_due(&mut cfg, now));
        assert!(!cfg.enabled);
        assert!(cfg.paused_until.is_some());

        // Simulate expired
        cfg.paused_until = Some(now.saturating_sub(10));
        assert!(expire_pause_if_due(&mut cfg, now));
        assert!(cfg.enabled);
        assert!(cfg.paused_until.is_none());
    }

    #[test]
    fn test_doh_prevention_config() {
        let mut cfg = OmaBlockConfig::default();
        assert!(!cfg.doh_prevention);
        cfg.doh_prevention = true;
        let json = serde_json::to_string(&cfg).unwrap();
        let loaded: OmaBlockConfig = serde_json::from_str(&json).unwrap();
        assert!(loaded.doh_prevention);
    }

    #[test]
    fn test_count_system_hosts_rules_reader() {
        let hosts = "127.0.0.1 localhost\n# --- BEGIN OMABLOCK MANAGED RULES ---\n# banner\n0.0.0.0 a.com\n0.0.0.0 dns.google\n:: dns.google\n# --- END OMABLOCK MANAGED RULES ---\n0.0.0.0 user-entry.com\n";
        assert_eq!(count_managed_hosts_rules(hosts.as_bytes()), 2);
        assert_eq!(count_managed_hosts_rules("127.0.0.1 localhost\n".as_bytes()), 0);
        // A non-UTF-8 comment before the block must not hide the managed entries
        let mut latin1 = b"# caf\xe9\n".to_vec();
        latin1.extend_from_slice(hosts.as_bytes());
        assert_eq!(count_managed_hosts_rules(&latin1[..]), 2);
    }

    #[test]
    fn test_is_system_hosts_active_reader() {
        let inactive = "127.0.0.1 localhost\n::1 localhost\n";
        assert!(!is_system_hosts_active_from_reader(inactive.as_bytes()));

        let empty_block = "127.0.0.1 localhost\n# --- BEGIN OMABLOCK MANAGED RULES ---\n# --- END OMABLOCK MANAGED RULES ---\n";
        assert!(!is_system_hosts_active_from_reader(empty_block.as_bytes()));

        let active = "127.0.0.1 localhost\n# --- BEGIN OMABLOCK MANAGED RULES ---\n0.0.0.0 ad.com\n# --- END OMABLOCK MANAGED RULES ---\n";
        assert!(is_system_hosts_active_from_reader(active.as_bytes()));
    }

    #[test]
    fn test_blocking_level_parsing_and_defaults() {
        assert_eq!(BlockingLevel::default(), BlockingLevel::Aggressive);
        assert_eq!(BlockingLevel::from_str("standard"), Some(BlockingLevel::Standard));
        assert_eq!(BlockingLevel::from_str("standart"), Some(BlockingLevel::Standard));
        assert_eq!(BlockingLevel::from_str("aggressive"), Some(BlockingLevel::Aggressive));
        assert_eq!(BlockingLevel::from_str("gelismis"), Some(BlockingLevel::Aggressive));
        assert_eq!(BlockingLevel::from_str("ultimate"), Some(BlockingLevel::Ultimate));
        assert_eq!(BlockingLevel::from_str("maksimum"), Some(BlockingLevel::Ultimate));
        assert_eq!(BlockingLevel::from_str("anti-popup"), Some(BlockingLevel::Ultimate));
        assert_eq!(BlockingLevel::from_str("popup"), Some(BlockingLevel::Ultimate));
        assert_eq!(BlockingLevel::from_str("invalid_xyz"), None);

        let cfg = OmaBlockConfig::default();
        assert_eq!(cfg.blocking_level, BlockingLevel::Aggressive);
        assert!(cfg.categories.popups);

        let json = serde_json::to_string(&cfg).unwrap();
        assert!(json.contains("\"blocking_level\":\"aggressive\""));
        let loaded: OmaBlockConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.blocking_level, BlockingLevel::Aggressive);
    }

    #[test]
    fn test_builtin_popup_rules_validation() {
        assert!(!BUILTIN_POPUP_RULES.is_empty());
        for domain in BUILTIN_POPUP_RULES {
            assert!(
                validate_domain(domain).is_ok(),
                "Built-in popup domain failed validation: {}",
                domain
            );
        }
    }
}
