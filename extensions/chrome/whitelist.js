// OmaBlock Shield Bridge v2.0 shared helpers (Chrome & Firefox MV3)
// Also exportable in Node.js (`node --test`) for automated verification.

const OMABLOCK_ALLOW_RULE_BASE_ID = 10000;
const OMABLOCK_PAUSE_RULE_ID = 10000;
const OMABLOCK_SITE_RULE_BASE_ID = 10001;
const OMABLOCK_PAUSE_ALARM = 'omablock-pause-expiry';
const OMABLOCK_SYNC_SCHEMA = 'omablock-sync-v2';
const OMABLOCK_VERSION = '2.0.0';

const OMABLOCK_HOST_RE = /^(?!-)(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const OMABLOCK_RESERVED_TLDS = new Set([
  'local', 'localhost', 'localdomain', 'lan', 'internal', 'arpa', 'test', 'invalid'
]);
const OMABLOCK_RESERVED_NAMES = new Set([
  'localhost', 'broadcasthost', 'local', 'ip6-localhost', 'ip6-loopback',
  'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts', '0.0.0.0', '255.255.255.255'
]);

function getExtApi() {
  return globalThis.browser ?? globalThis.chrome;
}

function omablockNormalize(entry) {
  return String(entry || '').toLowerCase().trim().replace(/\.+$/, '');
}

function omablockIsValidHostname(entry) {
  const host = omablockNormalize(entry);
  if (!host || host.length > 253 || OMABLOCK_RESERVED_NAMES.has(host)) {
    return false;
  }
  const labels = host.split('.');
  if (labels.length < 2) {
    return false;
  }
  if (OMABLOCK_RESERVED_TLDS.has(labels[labels.length - 1])) {
    return false;
  }
  return OMABLOCK_HOST_RE.test(host);
}

function omablockMatchesHost(hostname, entry) {
  const host = omablockNormalize(hostname);
  const wl = omablockNormalize(entry);
  return !!host && !!wl && (host === wl || host.endsWith('.' + wl));
}

function omablockIsPaused(pauseUntil, nowMs = Date.now()) {
  return typeof pauseUntil === 'number' && Number.isFinite(pauseUntil) && pauseUntil > nowMs;
}

function omablockBuildSyncExport(whitelist, stripTrackingParams = true, blockAnnoyances = true, version = OMABLOCK_VERSION) {
  const clean = [...new Set((whitelist || []).map(omablockNormalize).filter(omablockIsValidHostname))];
  return {
    schema: OMABLOCK_SYNC_SCHEMA,
    version: String(version || OMABLOCK_VERSION),
    whitelist: clean,
    strip_tracking_params: stripTrackingParams !== false,
    block_annoyances: blockAnnoyances !== false
  };
}

// Accepts full omablock-sync-v2 JSON object, plain JSON string array, or newline-separated domains.
function omablockParseSyncImport(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) {
    return { whitelist: [], strip_tracking_params: null, block_annoyances: null, rejected: 0 };
  }
  let candidates = [];
  let stripTrackingParams = null;
  let blockAnnoyances = null;

  if (trimmed.startsWith('{')) {
    let obj;
    try {
      obj = JSON.parse(trimmed);
    } catch {
      return { whitelist: [], strip_tracking_params: null, block_annoyances: null, rejected: 1 };
    }
    if (!obj || typeof obj !== 'object' || !Array.isArray(obj.whitelist)) {
      return { whitelist: [], strip_tracking_params: null, block_annoyances: null, rejected: 1 };
    }
    candidates = obj.whitelist.filter(item => typeof item === 'string');
    if (typeof obj.strip_tracking_params === 'boolean') {
      stripTrackingParams = obj.strip_tracking_params;
    }
    if (typeof obj.block_annoyances === 'boolean') {
      blockAnnoyances = obj.block_annoyances;
    }
  } else if (trimmed.startsWith('[')) {
    let arr;
    try {
      arr = JSON.parse(trimmed);
    } catch {
      return { whitelist: [], strip_tracking_params: null, block_annoyances: null, rejected: 1 };
    }
    if (!Array.isArray(arr)) {
      return { whitelist: [], strip_tracking_params: null, block_annoyances: null, rejected: 1 };
    }
    candidates = arr.filter(item => typeof item === 'string');
  } else {
    candidates = trimmed
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(line => line && !line.startsWith('#'));
  }

  const seen = new Set();
  const whitelist = [];
  let rejected = 0;
  for (const item of candidates) {
    const norm = omablockNormalize(item);
    if (omablockIsValidHostname(norm)) {
      if (!seen.has(norm)) {
        seen.add(norm);
        whitelist.push(norm);
      }
    } else {
      rejected += 1;
    }
  }
  return {
    whitelist,
    strip_tracking_params: stripTrackingParams,
    block_annoyances: blockAnnoyances,
    rejected
  };
}

// Mirrors the whitelist (and optional global pause) into dynamic DNR allow rules.
async function omablockSyncAllowRules(whitelist, pauseActive = false) {
  const ext = getExtApi();
  const domains = [...new Set((whitelist || []).map(omablockNormalize).filter(omablockIsValidHostname))];
  const existing = await ext.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing
    .map(r => r.id)
    .filter(id => id >= OMABLOCK_ALLOW_RULE_BASE_ID);

  const addRules = [];
  if (pauseActive) {
    addRules.push({
      id: OMABLOCK_PAUSE_RULE_ID,
      priority: 200,
      action: { type: 'allowAllRequests' },
      condition: {
        urlFilter: 'http',
        resourceTypes: ['main_frame', 'sub_frame']
      }
    });
  } else {
    for (let i = 0; i < domains.length; i += 1) {
      addRules.push({
        id: OMABLOCK_SITE_RULE_BASE_ID + i,
        priority: 100,
        action: { type: 'allowAllRequests' },
        condition: {
          requestDomains: [domains[i]],
          resourceTypes: ['main_frame', 'sub_frame']
        }
      });
    }
  }
  await ext.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    OMABLOCK_ALLOW_RULE_BASE_ID,
    OMABLOCK_PAUSE_RULE_ID,
    OMABLOCK_SITE_RULE_BASE_ID,
    OMABLOCK_PAUSE_ALARM,
    OMABLOCK_SYNC_SCHEMA,
    OMABLOCK_VERSION,
    omablockNormalize,
    omablockIsValidHostname,
    omablockMatchesHost,
    omablockIsPaused,
    omablockBuildSyncExport,
    omablockParseSyncImport,
    omablockSyncAllowRules
  };
}
