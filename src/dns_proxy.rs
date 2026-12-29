//! RFC 1035 local UDP/TCP DNS sinkhole proxy, CNAME uncloaking engine,
//! live DGA guard, and cross-plugin threat/posture bridge (`$XDG_RUNTIME_DIR/omablock/`).
//! Contains zero `unsafe` code.

use crate::ai::DgaClassifier;
use crate::secure_fs;
use crate::trie::{DomainTrie, RuleCategory};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_DNS_PORT: u16 = 53535;
pub const MAX_DNS_PACKET: usize = 4096;
pub const MAX_COMPRESSION_JUMPS: usize = 16;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

pub const THREAT_EVENTS_FILENAME: &str = "threat_events.jsonl";
pub const POSTURE_FILENAME: &str = "posture.json";
pub const LIVE_FEED_FILENAME: &str = "live_feed.json";
pub const HEARTBEAT_FILENAME: &str = "dns_heartbeat.json";
pub const DNS_LOCK_FILENAME: &str = "dns.lock";

pub const MAX_THREAT_LINES: usize = 500;
pub const MAX_THREAT_BYTES: usize = 256 * 1024;
pub const MAX_LIVE_FEED_ENTRIES: usize = 200;
pub const HEARTBEAT_FRESH_SECS: u64 = 60;
pub const DGA_BLOCK_SCORE: u8 = 75;
const DEDUP_WINDOW_SECS: u64 = 60;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostureSnapshot {
    pub enabled: bool,
    pub version: String,
    pub blocking_level: String,
    pub live_dns_active: bool,
    pub ai_protection: bool,
    pub doh_dot_safe: bool,
    pub active_rules: usize,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatEvent {
    pub event_id: String,
    pub unix_ts: u64,
    pub timestamp: String,
    pub kind: String,
    pub severity: String,
    pub domain: String,
    pub target: String,
    pub score: u8,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LiveFeedEntry {
    pub unix_ts: u64,
    pub timestamp: String,
    pub domain: String,
    pub qtype: String,
    pub action: String,
    pub category: String,
    pub target: String,
    pub reason: String,
    pub score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveFeedSnapshot {
    pub updated_at: u64,
    pub live_dns_active: bool,
    pub entries: Vec<LiveFeedEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsHeartbeat {
    pub pid: u32,
    pub port: u16,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryDecision {
    Allow,
    Block {
        category: RuleCategory,
        reason: String,
    },
    DgaBlock {
        score: u8,
        reason: String,
    },
    DgaFlag {
        score: u8,
        reason: String,
    },
    Forward,
}

#[derive(Debug, Clone)]
pub struct ParsedQuestion {
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

pub struct FilterSnapshot {
    pub block_trie: DomainTrie,
    pub allow_trie: DomainTrie,
    pub ai_protection: bool,
    pub classifier: DgaClassifier,
}

pub struct TelemetryState {
    runtime_dir: PathBuf,
    ring: VecDeque<LiveFeedEntry>,
    dedup: HashMap<(String, String, String), u64>,
    last_feed_flush: u64,
}

impl TelemetryState {
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self {
            runtime_dir,
            ring: VecDeque::with_capacity(MAX_LIVE_FEED_ENTRIES),
            dedup: HashMap::new(),
            last_feed_flush: 0,
        }
    }

    pub fn record_live_entry(&mut self, entry: LiveFeedEntry, force_flush: bool) {
        let ts = entry.unix_ts;
        if self.ring.len() >= MAX_LIVE_FEED_ENTRIES {
            self.ring.pop_back();
        }
        self.ring.push_front(entry);
        if force_flush || ts.saturating_sub(self.last_feed_flush) >= 1 {
            let snap = LiveFeedSnapshot {
                updated_at: ts,
                live_dns_active: true,
                entries: self.ring.iter().cloned().collect(),
            };
            let _ = write_live_feed(&self.runtime_dir, &snap);
            self.last_feed_flush = ts;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit_threat_dedup(
        &mut self,
        kind: &str,
        severity: &str,
        domain: &str,
        target: &str,
        score: u8,
        reason: &str,
        now_unix: u64,
    ) {
        let key = (kind.to_string(), domain.to_string(), target.to_string());
        if let Some(&prev) = self.dedup.get(&key) {
            if now_unix.saturating_sub(prev) < DEDUP_WINDOW_SECS {
                return;
            }
        }
        if self.dedup.len() > 2048 {
            self.dedup
                .retain(|_, &mut ts| now_unix.saturating_sub(ts) < DEDUP_WINDOW_SECS);
        }
        self.dedup.insert(key, now_unix);
        let event = build_threat_event(now_unix, kind, severity, domain, target, score, reason);
        let _ = append_threat_event(&self.runtime_dir, &event);
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Pure UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) using civil-from-days arithmetic.
pub fn format_utc_iso8601(unix_ts: u64) -> String {
    let secs_in_day = unix_ts % 86_400;
    let days = (unix_ts / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    let hour = secs_in_day / 3600;
    let min = (secs_in_day % 3600) / 60;
    let sec = secs_in_day % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d, hour, min, sec
    )
}

pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        QTYPE_A => "A",
        QTYPE_AAAA => "AAAA",
        QTYPE_CNAME => "CNAME",
        QTYPE_HTTPS => "HTTPS",
        QTYPE_SVCB => "SVCB",
        2 => "NS",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        33 => "SRV",
        _ => "OTHER",
    }
}

pub fn build_threat_event(
    unix_ts: u64,
    kind: &str,
    severity: &str,
    domain: &str,
    target: &str,
    score: u8,
    reason: &str,
) -> ThreatEvent {
    let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
    ThreatEvent {
        event_id: format!("ob-{}-{:04}", unix_ts, seq % 10_000),
        unix_ts,
        timestamp: format_utc_iso8601(unix_ts),
        kind: kind.to_string(),
        severity: severity.to_string(),
        domain: domain.to_string(),
        target: target.to_string(),
        score: score.min(100),
        reason: reason.to_string(),
    }
}

/// Appends one `ThreatEvent` JSONL line to `<runtime_dir>/threat_events.jsonl`
/// with mode `0600`, `O_NOFOLLOW`, capped/rotated at 500 lines and 256 KiB.
pub fn append_threat_event(runtime_dir: &Path, event: &ThreatEvent) -> Result<(), String> {
    secure_fs::ensure_runtime_dir(runtime_dir)?;
    let path = runtime_dir.join(THREAT_EVENTS_FILENAME);
    let mut lines: Vec<String> = match secure_fs::read_runtime_file_bounded(&path, MAX_THREAT_BYTES)
    {
        Ok(existing) => existing
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToString::to_string)
            .collect(),
        Err(_) => Vec::new(),
    };

    let new_line = serde_json::to_string(event)
        .map_err(|e| format!("Failed to serialize threat event: {}", e))?;
    lines.push(new_line);

    if lines.len() > MAX_THREAT_LINES {
        let drop_count = lines.len() - MAX_THREAT_LINES;
        lines.drain(0..drop_count);
    }

    let mut byte_len: usize = lines.iter().map(|l| l.len() + 1).sum();
    while byte_len > MAX_THREAT_BYTES && !lines.is_empty() {
        let removed = lines.remove(0);
        byte_len = byte_len.saturating_sub(removed.len() + 1);
    }

    let mut payload = String::with_capacity(byte_len);
    for l in &lines {
        payload.push_str(l);
        payload.push('\n');
    }
    secure_fs::atomic_write_runtime_file(&path, payload.as_bytes())
}

pub fn write_posture(runtime_dir: &Path, posture: &PostureSnapshot) -> Result<(), String> {
    let path = runtime_dir.join(POSTURE_FILENAME);
    let data = serde_json::to_vec(posture)
        .map_err(|e| format!("Failed to serialize posture.json: {}", e))?;
    secure_fs::atomic_write_runtime_file(&path, &data)
}

pub fn write_live_feed(runtime_dir: &Path, feed: &LiveFeedSnapshot) -> Result<(), String> {
    let path = runtime_dir.join(LIVE_FEED_FILENAME);
    let data = serde_json::to_vec(feed)
        .map_err(|e| format!("Failed to serialize live_feed.json: {}", e))?;
    secure_fs::atomic_write_runtime_file(&path, &data)
}

pub fn read_live_feed(runtime_dir: &Path) -> LiveFeedSnapshot {
    let path = runtime_dir.join(LIVE_FEED_FILENAME);
    let active = is_live_dns_active_in(runtime_dir, now_unix_secs());
    match secure_fs::read_runtime_file_bounded(&path, 512 * 1024) {
        Ok(raw) => {
            let mut snap: LiveFeedSnapshot = serde_json::from_str(&raw).unwrap_or_default();
            snap.live_dns_active = active;
            snap
        }
        Err(_) => LiveFeedSnapshot {
            updated_at: 0,
            live_dns_active: active,
            entries: Vec::new(),
        },
    }
}

pub fn write_heartbeat(runtime_dir: &Path, port: u16, updated_at: u64) -> Result<(), String> {
    let path = runtime_dir.join(HEARTBEAT_FILENAME);
    let hb = DnsHeartbeat {
        pid: std::process::id(),
        port,
        updated_at,
    };
    let data = serde_json::to_vec(&hb)
        .map_err(|e| format!("Failed to serialize dns_heartbeat.json: {}", e))?;
    secure_fs::atomic_write_runtime_file(&path, &data)
}

pub fn is_live_dns_active_in(runtime_dir: &Path, now_unix: u64) -> bool {
    let path = runtime_dir.join(HEARTBEAT_FILENAME);
    let Ok(raw) = secure_fs::read_runtime_file_bounded(&path, 4096) else {
        return false;
    };
    let Ok(hb) = serde_json::from_str::<DnsHeartbeat>(&raw) else {
        return false;
    };
    hb.port >= 1024
        && now_unix.saturating_sub(hb.updated_at) <= HEARTBEAT_FRESH_SECS
        && hb.updated_at <= now_unix.saturating_add(5)
}

pub fn is_live_dns_active() -> bool {
    is_live_dns_active_in(&secure_fs::runtime_dir(), now_unix_secs())
}

/// Decodes an RFC 1035 domain name starting at `start_offset` with strict bounds checks
/// and a compression-pointer loop guard (`MAX_COMPRESSION_JUMPS = 16`).
/// Returns `(normalized_domain, offset_after_name_in_stream)`.
pub fn decode_dns_name(packet: &[u8], start_offset: usize) -> Result<(String, usize), String> {
    if packet.len() > MAX_DNS_PACKET {
        return Err("DNS packet exceeds MAX_DNS_PACKET".to_string());
    }
    let mut offset = start_offset;
    let mut end_offset = start_offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;

    loop {
        let len_byte = *packet
            .get(offset)
            .ok_or_else(|| "Truncated DNS name".to_string())?;
        if len_byte == 0 {
            if !jumped {
                end_offset = offset + 1;
            }
            break;
        }
        match len_byte & 0xC0 {
            0xC0 => {
                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return Err("DNS compression pointer loop limit exceeded".to_string());
                }
                let next_byte = *packet
                    .get(offset + 1)
                    .ok_or_else(|| "Truncated DNS compression pointer".to_string())?;
                let ptr = (((len_byte & 0x3F) as usize) << 8) | (next_byte as usize);
                if ptr >= packet.len() || ptr == offset {
                    return Err("Invalid DNS compression pointer target".to_string());
                }
                if !jumped {
                    end_offset = offset + 2;
                    jumped = true;
                }
                offset = ptr;
            }
            0x00 => {
                let label_len = len_byte as usize;
                let label_start = offset + 1;
                let label_end = label_start
                    .checked_add(label_len)
                    .ok_or_else(|| "DNS label length overflow".to_string())?;
                let slice = packet
                    .get(label_start..label_end)
                    .ok_or_else(|| "Truncated DNS label".to_string())?;
                total_len += label_len + 1;
                if total_len > 255 {
                    return Err("DNS name exceeds 255 wire bytes".to_string());
                }
                let label = std::str::from_utf8(slice)
                    .map_err(|_| "Non-UTF-8 DNS label".to_string())?
                    .to_ascii_lowercase();
                labels.push(label);
                offset = label_end;
                if !jumped {
                    end_offset = offset;
                }
            }
            _ => {
                return Err("Reserved DNS label length prefix".to_string());
            }
        }
    }

    Ok((labels.join("."), end_offset))
}

pub fn parse_dns_question(packet: &[u8]) -> Result<ParsedQuestion, String> {
    if packet.len() < 12 || packet.len() > MAX_DNS_PACKET {
        return Err("DNS query packet size out of bounds".to_string());
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount < 1 {
        return Err("DNS query has zero questions".to_string());
    }
    let (domain, after_name) = decode_dns_name(packet, 12)?;
    let qtype_hi = *packet.get(after_name).ok_or("Truncated qtype")?;
    let qtype_lo = *packet.get(after_name + 1).ok_or("Truncated qtype")?;
    let qclass_hi = *packet.get(after_name + 2).ok_or("Truncated qclass")?;
    let qclass_lo = *packet.get(after_name + 3).ok_or("Truncated qclass")?;
    Ok(ParsedQuestion {
        domain,
        qtype: u16::from_be_bytes([qtype_hi, qtype_lo]),
        qclass: u16::from_be_bytes([qclass_hi, qclass_lo]),
        end_offset: after_name + 4,
    })
}

/// Extracts all normalized `CNAME` target domains from the answer section of a DNS reply.
pub fn extract_cname_targets(response: &[u8]) -> Result<Vec<String>, String> {
    if response.len() < 12 || response.len() > MAX_DNS_PACKET {
        return Err("DNS response size out of bounds".to_string());
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut offset = 12usize;

    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(response, offset)?;
        offset = next
            .checked_add(4)
            .ok_or_else(|| "DNS question offset overflow".to_string())?;
        if offset > response.len() {
            return Err("Truncated DNS question section".to_string());
        }
    }

    let mut targets = Vec::new();
    for _ in 0..ancount {
        let (_, after_owner) = decode_dns_name(response, offset)?;
        let header_end = after_owner
            .checked_add(10)
            .ok_or_else(|| "DNS answer header overflow".to_string())?;
        if header_end > response.len() {
            return Err("Truncated DNS answer RR header".to_string());
        }
        let rtype = u16::from_be_bytes([response[after_owner], response[after_owner + 1]]);
        let rdlength =
            u16::from_be_bytes([response[after_owner + 8], response[after_owner + 9]]) as usize;
        let rdata_start = header_end;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or_else(|| "DNS rdata length overflow".to_string())?;
        if rdata_end > response.len() {
            return Err("Truncated DNS answer rdata".to_string());
        }
        if rtype == QTYPE_CNAME {
            let (target, _) = decode_dns_name(response, rdata_start)?;
            if !target.is_empty() {
                targets.push(target);
            }
        }
        offset = rdata_end;
    }

    Ok(targets)
}

/// Synthesizes an immediate sinkhole reply: `0.0.0.0` (A), `::` (AAAA),
/// or empty NOERROR NODATA (HTTPS/SVCB/others).
pub fn synthesize_sinkhole_response(
    query: &[u8],
    question: &ParsedQuestion,
) -> Result<Vec<u8>, String> {
    if query.len() < 12 || question.end_offset > query.len() || question.end_offset > MAX_DNS_PACKET
    {
        return Err("Invalid query bounds for sinkhole synthesis".to_string());
    }
    let rd = query[2] & 0x01;
    let include_addr =
        question.qclass == QCLASS_IN && (question.qtype == QTYPE_A || question.qtype == QTYPE_AAAA);

    let mut resp = Vec::with_capacity(question.end_offset + 28);
    // TX ID
    resp.push(query[0]);
    resp.push(query[1]);
    // QR=1, OPCODE=0, AA=0, TC=0, RD=copied
    resp.push(0x80 | rd);
    // RA=1, Z=0, RCODE=0 (NOERROR)
    resp.push(0x80);
    // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes());
    // ANCOUNT = 1 for A/AAAA, else 0 (NODATA)
    let ancount: u16 = if include_addr { 1 } else { 0 };
    resp.extend_from_slice(&ancount.to_be_bytes());
    // NSCOUNT = 0, ARCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    // Echo question section verbatim
    resp.extend_from_slice(&query[12..question.end_offset]);

    if include_addr {
        // Pointer to question name at byte 12
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&question.qtype.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        if question.qtype == QTYPE_A {
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&[0u8; 16]);
        }
    }

    Ok(resp)
}

pub fn synthesize_servfail(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let rd = query[2] & 0x01;
    let mut resp = Vec::with_capacity(12);
    resp.push(query[0]);
    resp.push(query[1]);
    resp.push(0x80 | rd);
    resp.push(0x82); // RA=1, RCODE=2 (SERVFAIL)
    resp.extend_from_slice(&[0u8; 8]);
    resp
}

/// Builds a minimal single-question DNS query packet (used in tests and probes).
pub fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let norm = domain.trim().trim_end_matches('.');
    if norm.is_empty() || norm.len() > 253 {
        return Err("Invalid query domain".to_string());
    }
    let mut pkt = Vec::with_capacity(norm.len() + 18);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 6]);
    for label in norm.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("Invalid label in DNS query".to_string());
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(pkt)
}

/// Evaluates stages 1-3 of the filtering pipeline:
/// 1. Whitelist trie -> Allow (forward upstream)
/// 2. Block trie -> Block (sinkhole)
/// 3. Live DGA classifier when `ai_protection` is enabled -> DgaBlock (>=75) or DgaFlag (suspicious)
///
/// Otherwise -> Forward upstream (stage 4 inspects CNAME replies).
pub fn evaluate_query(
    domain: &str,
    block_trie: &DomainTrie,
    allow_trie: &DomainTrie,
    ai_protection: bool,
    classifier: &DgaClassifier,
) -> QueryDecision {
    if allow_trie.lookup(domain).is_some() {
        return QueryDecision::Allow;
    }
    if let Some(m) = block_trie.lookup(domain) {
        return QueryDecision::Block {
            category: m.category,
            reason: format!("Matched {} block rule", m.category.as_str()),
        };
    }
    if ai_protection {
        let assessment = classifier.assess(domain);
        let score = (assessment.risk_score * 100.0).round().clamp(0.0, 100.0) as u8;
        let reason = assessment
            .reasons
            .first()
            .cloned()
            .unwrap_or_else(|| "Heuristic anomaly detected".to_string());
        if score >= DGA_BLOCK_SCORE {
            return QueryDecision::DgaBlock { score, reason };
        }
        if assessment.is_suspicious {
            return QueryDecision::DgaFlag { score, reason };
        }
    }
    QueryDecision::Forward
}

/// Full 4-stage DNS packet pipeline with injectable upstream forwarder for deterministic tests.
pub fn handle_dns_packet_with_upstream<F>(
    query: &[u8],
    filter: &FilterSnapshot,
    telemetry: &mut TelemetryState,
    now_unix: u64,
    forward: F,
) -> Result<Vec<u8>, String>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, String>,
{
    let question = parse_dns_question(query)?;
    let qtype_str = qtype_name(question.qtype).to_string();
    let ts_iso = format_utc_iso8601(now_unix);

    match evaluate_query(
        &question.domain,
        &filter.block_trie,
        &filter.allow_trie,
        filter.ai_protection,
        &filter.classifier,
    ) {
        QueryDecision::Block { category, reason } => {
            match category {
                RuleCategory::Malware => {
                    telemetry.emit_threat_dedup(
                        "malware_domain",
                        "CRITICAL",
                        &question.domain,
                        "",
                        95,
                        &reason,
                        now_unix,
                    );
                }
                RuleCategory::Phishing => {
                    telemetry.emit_threat_dedup(
                        "phishing_domain",
                        "CRITICAL",
                        &question.domain,
                        "",
                        92,
                        &reason,
                        now_unix,
                    );
                }
                _ => {}
            }
            telemetry.record_live_entry(
                LiveFeedEntry {
                    unix_ts: now_unix,
                    timestamp: ts_iso,
                    domain: question.domain.clone(),
                    qtype: qtype_str,
                    action: "blocked".to_string(),
                    category: category.as_str().to_string(),
                    target: String::new(),
                    reason,
                    score: 0,
                },
                false,
            );
            synthesize_sinkhole_response(query, &question)
        }
        QueryDecision::DgaBlock { score, reason } => {
            telemetry.emit_threat_dedup(
                "dga_blocked",
                "CRITICAL",
                &question.domain,
                "",
                score,
                &reason,
                now_unix,
            );
            telemetry.record_live_entry(
                LiveFeedEntry {
                    unix_ts: now_unix,
                    timestamp: ts_iso,
                    domain: question.domain.clone(),
                    qtype: qtype_str,
                    action: "dga_blocked".to_string(),
                    category: "ai_dga".to_string(),
                    target: String::new(),
                    reason,
                    score,
                },
                true,
            );
            synthesize_sinkhole_response(query, &question)
        }
        decision @ (QueryDecision::Allow
        | QueryDecision::DgaFlag { .. }
        | QueryDecision::Forward) => {
            let reply = forward(query).unwrap_or_else(|_| synthesize_servfail(query));
            if reply.len() > MAX_DNS_PACKET {
                return Ok(synthesize_servfail(query));
            }

            if !matches!(decision, QueryDecision::Allow) {
                if let Ok(cnames) = extract_cname_targets(&reply) {
                    for target in cnames {
                        if let Some(m) = filter
                            .block_trie
                            .lookup_with_allow(&target, &filter.allow_trie)
                        {
                            let reason = format!(
                                "CNAME cloaking target matched {} block rule",
                                m.category.as_str()
                            );
                            telemetry.emit_threat_dedup(
                                "cname_cloaking",
                                "ALERT",
                                &question.domain,
                                &target,
                                85,
                                &reason,
                                now_unix,
                            );
                            telemetry.record_live_entry(
                                LiveFeedEntry {
                                    unix_ts: now_unix,
                                    timestamp: ts_iso,
                                    domain: question.domain.clone(),
                                    qtype: qtype_str,
                                    action: "cname_cloaked".to_string(),
                                    category: m.category.as_str().to_string(),
                                    target,
                                    reason,
                                    score: 85,
                                },
                                true,
                            );
                            return synthesize_sinkhole_response(query, &question);
                        }
                    }
                }
            }

            match decision {
                QueryDecision::DgaFlag { score, reason } => {
                    let sev = if score >= 65 { "ALERT" } else { "WARNING" };
                    telemetry.emit_threat_dedup(
                        "dga_flagged",
                        sev,
                        &question.domain,
                        "",
                        score,
                        &reason,
                        now_unix,
                    );
                    telemetry.record_live_entry(
                        LiveFeedEntry {
                            unix_ts: now_unix,
                            timestamp: ts_iso,
                            domain: question.domain.clone(),
                            qtype: qtype_str,
                            action: "dga_flagged".to_string(),
                            category: "ai_dga".to_string(),
                            target: String::new(),
                            reason,
                            score,
                        },
                        false,
                    );
                }
                QueryDecision::Allow => {
                    telemetry.record_live_entry(
                        LiveFeedEntry {
                            unix_ts: now_unix,
                            timestamp: ts_iso,
                            domain: question.domain.clone(),
                            qtype: qtype_str,
                            action: "allowed".to_string(),
                            category: "whitelist".to_string(),
                            target: String::new(),
                            reason: "Matched whitelist override".to_string(),
                            score: 0,
                        },
                        false,
                    );
                }
                QueryDecision::Forward => {
                    telemetry.record_live_entry(
                        LiveFeedEntry {
                            unix_ts: now_unix,
                            timestamp: ts_iso,
                            domain: question.domain.clone(),
                            qtype: qtype_str,
                            action: "allowed".to_string(),
                            category: "clean".to_string(),
                            target: String::new(),
                            reason: "Forwarded upstream".to_string(),
                            score: 0,
                        },
                        false,
                    );
                }
                _ => {}
            }

            Ok(reply)
        }
    }
}

/// Parses non-loopback upstream DNS nameservers from a resolv.conf file body.
pub fn parse_resolv_conf(content: &str) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        let ip_str = rest.trim();
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            addrs.push(SocketAddr::new(ip, 53));
        }
    }
    addrs
}

pub fn discover_upstreams() -> Vec<SocketAddr> {
    for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let found = parse_resolv_conf(&raw);
            if !found.is_empty() {
                return found;
            }
        }
    }
    vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)]
}

fn forward_udp_upstream(query: &[u8], upstreams: &[SocketAddr]) -> Result<Vec<u8>, String> {
    for addr in upstreams {
        let bind_addr = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let Ok(sock) = UdpSocket::bind(bind_addr) else {
            continue;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(2500)));
        let _ = sock.set_write_timeout(Some(Duration::from_millis(1000)));
        if sock.send_to(query, addr).is_err() {
            continue;
        }
        let mut buf = [0u8; MAX_DNS_PACKET];
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n >= 12 {
                return Ok(buf[..n].to_vec());
            }
        }
    }
    Err("All upstream DNS resolvers timed out".to_string())
}

fn handle_tcp_client(
    mut stream: TcpStream,
    filter: &FilterSnapshot,
    telemetry: &Arc<Mutex<TelemetryState>>,
    upstreams: &[SocketAddr],
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut len_buf = [0u8; 2];
    if stream.read_exact(&mut len_buf).is_err() {
        return;
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=MAX_DNS_PACKET).contains(&msg_len) {
        return;
    }
    let mut query = vec![0u8; msg_len];
    if stream.read_exact(&mut query).is_err() {
        return;
    }
    let now = now_unix_secs();
    let resp = {
        let Ok(mut tel) = telemetry.lock() else {
            return;
        };
        handle_dns_packet_with_upstream(&query, filter, &mut tel, now, |q| {
            forward_udp_upstream(q, upstreams)
        })
    };
    if let Ok(bytes) = resp {
        if bytes.len() <= u16::MAX as usize {
            let prefix = (bytes.len() as u16).to_be_bytes();
            let _ = stream.write_all(&prefix);
            let _ = stream.write_all(&bytes);
        }
    }
}

pub struct DnsDaemonConfig {
    pub port: u16,
    pub runtime_dir: PathBuf,
    pub filter: Arc<FilterSnapshot>,
    pub initial_posture: PostureSnapshot,
    pub upstreams: Vec<SocketAddr>,
}

/// Runs the single-instance loopback DNS sinkhole proxy (UDP + TCP) with `dns.lock`
/// and `PR_SET_PDEATHSIG` lifecycle safety.
pub fn run_dns_daemon(cfg: DnsDaemonConfig, stop_flag: Arc<AtomicBool>) -> Result<(), String> {
    if cfg.port < 1024 {
        return Err("DNS daemon port must be in 1024..=65535".to_string());
    }
    let _ = secure_fs::set_parent_death_signal();
    let lock_path = cfg.runtime_dir.join(DNS_LOCK_FILENAME);
    let _lock = secure_fs::acquire_runtime_lock(&lock_path)?;

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), cfg.port);
    let udp = UdpSocket::bind(bind_addr)
        .map_err(|e| format!("Failed to bind UDP {}: {}", bind_addr, e))?;
    let _ = udp.set_read_timeout(Some(Duration::from_millis(250)));

    let tcp = TcpListener::bind(bind_addr)
        .map_err(|e| format!("Failed to bind TCP {}: {}", bind_addr, e))?;
    let _ = tcp.set_nonblocking(true);

    let now = now_unix_secs();
    write_heartbeat(&cfg.runtime_dir, cfg.port, now)?;
    let mut posture = cfg.initial_posture;
    posture.live_dns_active = true;
    posture.updated_at = now;
    let _ = write_posture(&cfg.runtime_dir, &posture);

    let telemetry = Arc::new(Mutex::new(TelemetryState::new(cfg.runtime_dir.clone())));
    let upstreams = Arc::new(cfg.upstreams);

    let tcp_stop = Arc::clone(&stop_flag);
    let tcp_filter = Arc::clone(&cfg.filter);
    let tcp_tel = Arc::clone(&telemetry);
    let tcp_upstreams = Arc::clone(&upstreams);
    let tcp_handle = std::thread::spawn(move || {
        while !tcp_stop.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((stream, _)) => {
                    let f = Arc::clone(&tcp_filter);
                    let t = Arc::clone(&tcp_tel);
                    let u = Arc::clone(&tcp_upstreams);
                    std::thread::spawn(move || handle_tcp_client(stream, &f, &t, &u));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    let mut last_hb = now;
    let mut buf = [0u8; MAX_DNS_PACKET];
    while !stop_flag.load(Ordering::Relaxed) {
        let now_loop = now_unix_secs();
        if now_loop.saturating_sub(last_hb) >= 15 {
            let _ = write_heartbeat(&cfg.runtime_dir, cfg.port, now_loop);
            posture.updated_at = now_loop;
            let _ = write_posture(&cfg.runtime_dir, &posture);
            last_hb = now_loop;
        }
        match udp.recv_from(&mut buf) {
            Ok((len, peer)) => {
                let query = &buf[..len];
                let resp = {
                    let Ok(mut tel) = telemetry.lock() else {
                        continue;
                    };
                    handle_dns_packet_with_upstream(query, &cfg.filter, &mut tel, now_loop, |q| {
                        forward_udp_upstream(q, &upstreams)
                    })
                };
                if let Ok(reply) = resp {
                    let _ = udp.send_to(&reply, peer);
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    let _ = tcp_handle.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_rt(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "omablock_dns_rt_{}_{}_{}",
            prefix,
            std::process::id(),
            EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        secure_fs::ensure_runtime_dir(&dir).unwrap();
        dir
    }

    fn build_cname_reply(tx_id: u16, query_domain: &str, cname_target: &str) -> Vec<u8> {
        let q = build_dns_query(tx_id, query_domain, QTYPE_A).unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, NOERROR
        resp[6] = 0;
        resp[7] = 1; // ANCOUNT=1

        // Owner pointer to question name at offset 12
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());

        let mut rdata = Vec::new();
        for label in cname_target.split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);
        resp
    }

    #[test]
    fn utc_iso8601_matches_known_epoch() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(1798572000), "2026-12-29T19:20:00Z");
    }

    #[test]
    fn rejects_dns_compression_pointer_loops() {
        let mut pkt = vec![0u8; 20];
        pkt[4] = 0;
        pkt[5] = 1; // qdcount = 1
                    // Offset 12 points to offset 14; offset 14 points back to 12
        pkt[12] = 0xC0;
        pkt[13] = 14;
        pkt[14] = 0xC0;
        pkt[15] = 12;
        let err = parse_dns_question(&pkt).unwrap_err();
        assert!(err.contains("compression pointer loop"));
    }

    #[test]
    fn rejects_oversized_packet_and_bad_label_prefix() {
        let huge = vec![0u8; MAX_DNS_PACKET + 1];
        assert!(parse_dns_question(&huge).is_err());

        let mut bad = vec![0u8; 16];
        bad[5] = 1;
        bad[12] = 0x40; // reserved label prefix
        assert!(parse_dns_question(&bad).is_err());
    }

    #[test]
    fn cname_uncloaking_rewrites_and_emits_threat_event() {
        let rt = temp_rt("cname");
        let mut block = DomainTrie::new();
        block.insert_wildcard("trk.badtracker.example", RuleCategory::Telemetry);
        let filter = FilterSnapshot {
            block_trie: block,
            allow_trie: DomainTrie::new(),
            ai_protection: false,
            classifier: DgaClassifier::new(),
        };
        let mut tel = TelemetryState::new(rt.clone());
        let query = build_dns_query(0x4242, "metrics.innocent.example", QTYPE_A).unwrap();
        let reply = handle_dns_packet_with_upstream(&query, &filter, &mut tel, 1798572000, |_| {
            Ok(build_cname_reply(
                0x4242,
                "metrics.innocent.example",
                "trk.badtracker.example",
            ))
        })
        .unwrap();

        // Response rewritten to 0.0.0.0 A sinkhole
        assert_eq!(&reply[0..2], &[0x42, 0x42]);
        assert_eq!(&reply[6..8], &[0x00, 0x01]);
        assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);

        let events = std::fs::read_to_string(rt.join(THREAT_EVENTS_FILENAME)).unwrap();
        let ev: ThreatEvent = serde_json::from_str(events.lines().next().unwrap()).unwrap();
        assert_eq!(ev.kind, "cname_cloaking");
        assert_eq!(ev.severity, "ALERT");
        assert_eq!(ev.domain, "metrics.innocent.example");
        assert_eq!(ev.target, "trk.badtracker.example");
        let mode = std::fs::metadata(rt.join(THREAT_EVENTS_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn dga_critical_domain_blocks_and_logs_threat() {
        let rt = temp_rt("dga");
        let filter = FilterSnapshot {
            block_trie: DomainTrie::new(),
            allow_trie: DomainTrie::new(),
            ai_protection: true,
            classifier: DgaClassifier::new(),
        };
        let mut tel = TelemetryState::new(rt.clone());
        let query = build_dns_query(0x1234, "xkjqwpznvmcrtybg.top", QTYPE_AAAA).unwrap();
        let reply = handle_dns_packet_with_upstream(&query, &filter, &mut tel, 1798572000, |_| {
            panic!("DGA block must not hit upstream");
        })
        .unwrap();

        // Synthesized :: (16 zero bytes) for AAAA
        assert_eq!(&reply[reply.len() - 16..], &[0u8; 16]);
        let events = std::fs::read_to_string(rt.join(THREAT_EVENTS_FILENAME)).unwrap();
        let ev: ThreatEvent = serde_json::from_str(events.lines().next().unwrap()).unwrap();
        assert_eq!(ev.kind, "dga_blocked");
        assert_eq!(ev.severity, "CRITICAL");
        assert!(ev.score >= 75);
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn https_query_returns_empty_noerror_nodata() {
        let rt = temp_rt("https");
        let mut block = DomainTrie::new();
        block.insert_wildcard("ads.example.net", RuleCategory::Ads);
        let filter = FilterSnapshot {
            block_trie: block,
            allow_trie: DomainTrie::new(),
            ai_protection: false,
            classifier: DgaClassifier::new(),
        };
        let mut tel = TelemetryState::new(rt.clone());
        let query = build_dns_query(0xBEEF, "ads.example.net", QTYPE_HTTPS).unwrap();
        let reply = handle_dns_packet_with_upstream(&query, &filter, &mut tel, 1798572000, |_| {
            panic!("blocked HTTPS query must not hit upstream");
        })
        .unwrap();
        assert_eq!(reply[3] & 0x0F, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0); // ANCOUNT=0
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn resolv_conf_skips_loopback_stubs() {
        let raw = "# generated\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n";
        let up = parse_resolv_conf(raw);
        assert_eq!(
            up,
            vec!["9.9.9.9:53".parse().unwrap(), "1.1.1.1:53".parse().unwrap()]
        );
    }

    #[test]
    fn threat_events_jsonl_caps_at_500_lines() {
        let rt = temp_rt("cap");
        for i in 0..520u64 {
            let ev = build_threat_event(
                1798572000 + i,
                "dga_flagged",
                "WARNING",
                &format!("d{}.top", i),
                "",
                60,
                "test cap",
            );
            append_threat_event(&rt, &ev).unwrap();
        }
        let raw = std::fs::read_to_string(rt.join(THREAT_EVENTS_FILENAME)).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), MAX_THREAT_LINES);
        assert!(raw.len() <= MAX_THREAT_BYTES);
        assert!(lines.last().unwrap().contains("d519.top"));
        let _ = std::fs::remove_dir_all(&rt);
    }

    #[test]
    fn udp_loopback_roundtrip_with_mock_upstream() {
        let rt = temp_rt("udp");
        let mock_up = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock_up.local_addr().unwrap();
        let mock_stop = Arc::new(AtomicBool::new(false));
        let ms = Arc::clone(&mock_stop);
        let _ = mock_up.set_read_timeout(Some(Duration::from_millis(100)));
        let mock_thread = std::thread::spawn(move || {
            let mut b = [0u8; MAX_DNS_PACKET];
            while !ms.load(Ordering::Relaxed) {
                if let Ok((n, peer)) = mock_up.recv_from(&mut b) {
                    if n >= 12 {
                        let tx = u16::from_be_bytes([b[0], b[1]]);
                        let r = build_cname_reply(tx, "alias.site.example", "cdn.badad.example");
                        let _ = mock_up.send_to(&r, peer);
                    }
                }
            }
        });

        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut block = DomainTrie::new();
        block.insert_wildcard("badad.example", RuleCategory::Ads);
        let filter = Arc::new(FilterSnapshot {
            block_trie: block,
            allow_trie: DomainTrie::new(),
            ai_protection: true,
            classifier: DgaClassifier::new(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let ds = Arc::clone(&stop);
        let rt_clone = rt.clone();
        let daemon = std::thread::spawn(move || {
            run_dns_daemon(
                DnsDaemonConfig {
                    port,
                    runtime_dir: rt_clone,
                    filter,
                    initial_posture: PostureSnapshot {
                        enabled: true,
                        version: "2.0.0".to_string(),
                        blocking_level: "aggressive".to_string(),
                        live_dns_active: true,
                        ai_protection: true,
                        doh_dot_safe: true,
                        active_rules: 1,
                        updated_at: 1798572000,
                    },
                    upstreams: vec![mock_addr],
                },
                ds,
            )
            .unwrap();
        });

        // Wait briefly for socket bind
        std::thread::sleep(Duration::from_millis(120));
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
        let q = build_dns_query(0x7777, "alias.site.example", QTYPE_A).unwrap();
        client
            .send_to(&q, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .unwrap();
        let mut out = [0u8; MAX_DNS_PACKET];
        let (n, _) = client.recv_from(&mut out).unwrap();
        assert_eq!(&out[0..2], &[0x77, 0x77]);
        assert_eq!(&out[n - 4..n], &[0, 0, 0, 0]);

        stop.store(true, Ordering::Relaxed);
        mock_stop.store(true, Ordering::Relaxed);
        daemon.join().unwrap();
        mock_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&rt);
    }
}
