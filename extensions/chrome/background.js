// OmaBlock Shield Bridge v2.0 Background Worker / Event Page (Chrome & Firefox MV3)
// Uses async/await exclusively with zero ephemeral global state; persists pause expiry via storage.local + alarms.

if (typeof importScripts === 'function') {
  importScripts('whitelist.js');
}

const ext = globalThis.browser ?? globalThis.chrome;

let syncBusy = false;
let syncPending = false;

async function readBridgeStorage() {
  try {
    const store = await ext.storage.local.get([
      'omablock_whitelist',
      'omablock_pause_until',
      'omablock_strip_params',
      'omablock_block_annoyances'
    ]);
    return {
      whitelist: Array.isArray(store.omablock_whitelist) ? store.omablock_whitelist : [],
      pauseUntil: typeof store.omablock_pause_until === 'number' ? store.omablock_pause_until : 0,
      stripParams: store.omablock_strip_params !== false,
      blockAnnoyances: store.omablock_block_annoyances !== false
    };
  } catch {
    return {
      whitelist: [],
      pauseUntil: 0,
      stripParams: true,
      blockAnnoyances: true
    };
  }
}

async function normalizeExpiredPause() {
  const state = await readBridgeStorage();
  if (state.pauseUntil > 0 && !omablockIsPaused(state.pauseUntil)) {
    await ext.storage.local.remove(['omablock_pause_until']);
    await ext.alarms.clear(OMABLOCK_PAUSE_ALARM);
    return { ...state, pauseUntil: 0 };
  }
  return state;
}

async function applyRulesetPreferences(stateArg) {
  const state = stateArg || await readBridgeStorage();
  const enableRulesetIds = ['ruleset_ads_trackers'];
  const disableRulesetIds = [];
  if (state.stripParams) {
    enableRulesetIds.push('ruleset_privacy_params');
  } else {
    disableRulesetIds.push('ruleset_privacy_params');
  }
  if (state.blockAnnoyances) {
    enableRulesetIds.push('ruleset_annoyances');
  } else {
    disableRulesetIds.push('ruleset_annoyances');
  }
  await ext.declarativeNetRequest.updateEnabledRulesets({ enableRulesetIds, disableRulesetIds });
  return true;
}

async function resyncAllowRules() {
  if (syncBusy) {
    syncPending = true;
    return true;
  }
  syncBusy = true;
  let ok = true;
  try {
    do {
      syncPending = false;
      const state = await normalizeExpiredPause();
      const paused = omablockIsPaused(state.pauseUntil);
      await omablockSyncAllowRules(state.whitelist, paused);
      await applyRulesetPreferences(state);
    } while (syncPending);
  } catch {
    ok = false;
  } finally {
    syncBusy = false;
  }
  return ok;
}

async function startPauseMinutes(minutes) {
  const mins = Math.max(1, Number(minutes) || 15);
  const until = Date.now() + mins * 60 * 1000;
  await ext.storage.local.set({ omablock_pause_until: until });
  await ext.alarms.create(OMABLOCK_PAUSE_ALARM, { when: until });
  await resyncAllowRules();
  await updateAllBadges();
}

async function clearPause() {
  await ext.storage.local.remove(['omablock_pause_until']);
  await ext.alarms.clear(OMABLOCK_PAUSE_ALARM);
  await resyncAllowRules();
  await updateAllBadges();
}

async function updateTabBadge(tabId, url, stateArg) {
  const state = stateArg || await normalizeExpiredPause();
  const paused = omablockIsPaused(state.pauseUntil);
  let text = '';
  let color = '#15803d';
  try {
    const parsed = new URL(url || '');
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      if (paused) {
        text = 'II';
        color = '#d97706';
      } else {
        const host = parsed.hostname.toLowerCase();
        const off = state.whitelist.some(wl => omablockMatchesHost(host, wl));
        text = off ? 'OFF' : 'ON';
        color = off ? '#64748b' : '#15803d';
      }
    }
  } catch {
    // Non-HTTP(S) or unparseable URL: keep badge empty
  }
  try {
    await ext.action.setBadgeText({ tabId, text });
    if (text) {
      await ext.action.setBadgeBackgroundColor({ tabId, color });
    }
  } catch {
    // Tab may have closed
  }
}

async function updateAllBadges() {
  const state = await normalizeExpiredPause();
  try {
    const tabs = await ext.tabs.query({});
    await Promise.all(tabs.map(tab => updateTabBadge(tab.id, tab.url, state)));
  } catch {
    // Refresh occurs on the next tab event
  }
}

async function restoreStartupState() {
  const state = await normalizeExpiredPause();
  if (omablockIsPaused(state.pauseUntil)) {
    await ext.alarms.create(OMABLOCK_PAUSE_ALARM, { when: state.pauseUntil });
  }
  await resyncAllowRules();
  await updateAllBadges();
}

ext.runtime.onInstalled.addListener(async () => {
  await restoreStartupState();
});

ext.runtime.onStartup.addListener(async () => {
  await restoreStartupState();
});

ext.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm && alarm.name === OMABLOCK_PAUSE_ALARM) {
    await clearPause();
  }
});

ext.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.url || changeInfo.status === 'loading') {
    await updateTabBadge(tabId, tab.url);
  }
});

ext.storage.onChanged.addListener(async (changes, area) => {
  if (area !== 'local') {
    return;
  }
  if (
    changes.omablock_whitelist ||
    changes.omablock_pause_until ||
    changes.omablock_strip_params ||
    changes.omablock_block_annoyances
  ) {
    await resyncAllowRules();
    await updateAllBadges();
  }
});

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender && sender.id && sender.id !== ext.runtime.id) {
    return false;
  }
  if (!msg || typeof msg.type !== 'string') {
    return false;
  }
  (async () => {
    try {
      if (msg.type === 'omablock-sync-allow-rules' || msg.type === 'omablock-sync-rulesets') {
        const ok = await resyncAllowRules();
        await updateAllBadges();
        sendResponse({ ok });
      } else if (msg.type === 'omablock-pause-15m') {
        await startPauseMinutes(15);
        sendResponse({ ok: true });
      } else if (msg.type === 'omablock-resume') {
        await clearPause();
        sendResponse({ ok: true });
      } else if (msg.type === 'omablock-get-state') {
        const state = await normalizeExpiredPause();
        sendResponse({ ok: true, ...state });
      } else {
        sendResponse({ ok: false });
      }
    } catch {
      sendResponse({ ok: false });
    }
  })();
  return true;
});
