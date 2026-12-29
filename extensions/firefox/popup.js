// OmaBlock Shield Bridge v2.0 Popup Controller (Chrome & Firefox MV3)
// Zero inline handlers, textContent only, cross-browser `browser ?? chrome` API, async/await.

const ext = globalThis.browser ?? globalThis.chrome;

function t(key) {
  try {
    return (ext.i18n && ext.i18n.getMessage(key)) || key;
  } catch {
    return key;
  }
}

async function fetchRuleCount(relPath) {
  try {
    const res = await fetch(ext.runtime.getURL(relPath));
    if (!res.ok) {
      return 0;
    }
    const data = await res.json();
    return Array.isArray(data) ? data.length : 0;
  } catch {
    return 0;
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  if (ext.i18n && typeof ext.i18n.getUILanguage === 'function') {
    document.documentElement.lang = ext.i18n.getUILanguage();
  }
  for (const el of document.querySelectorAll('[data-i18n]')) {
    el.textContent = t(el.dataset.i18n);
  }

  // Progressive fallback for engines without native <input type="checkbox" switch>
  if (!('switch' in HTMLInputElement.prototype)) {
    for (const sw of document.querySelectorAll('input[type="checkbox"][switch]')) {
      sw.setAttribute('role', 'switch');
      sw.classList.add('switch-fallback');
    }
  }

  const versionBadgeEl = document.getElementById('versionBadge');
  const activeDomainEl = document.getElementById('activeDomain');
  const statusBadgeEl = document.getElementById('statusBadge');
  const siteToggle = document.getElementById('siteToggle');
  const pauseToggle = document.getElementById('pauseToggle');
  const pauseSub = document.getElementById('pauseSub');
  const stripParamsToggle = document.getElementById('stripParamsToggle');
  const annoyancesToggle = document.getElementById('annoyancesToggle');
  const ruleCountText = document.getElementById('ruleCountText');
  const wlCountText = document.getElementById('wlCountText');
  const syncInput = document.getElementById('syncInput');
  const exportBtn = document.getElementById('exportBtn');
  const importBtn = document.getElementById('importBtn');
  const syncMsg = document.getElementById('syncMsg');

  const manifestVersion = ext.runtime.getManifest().version;
  if (versionBadgeEl) {
    versionBadgeEl.textContent = 'v' + manifestVersion;
  }

  const [adsCount, privacyCount, annoyanceCount] = await Promise.all([
    fetchRuleCount('rules/ads_trackers.json'),
    fetchRuleCount('rules/privacy_params.json'),
    fetchRuleCount('rules/annoyances.json')
  ]);
  const totalRules = adsCount + privacyCount + annoyanceCount;
  ruleCountText.textContent = totalRules.toLocaleString() + ' ' + t('rulesLoaded');

  const tabs = await ext.tabs.query({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  let domain = '';
  let siteSupported = false;

  try {
    const parsed = new URL((tab && tab.url) || '');
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      domain = parsed.hostname.toLowerCase();
      siteSupported = true;
      activeDomainEl.textContent = domain;
    } else {
      activeDomainEl.textContent = t('unsupportedPage');
    }
  } catch {
    activeDomainEl.textContent = tab && tab.url ? t('invalidUrl') : t('unsupportedPage');
  }

  async function loadState() {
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
  }

  let state = await loadState();

  function renderState() {
    const paused = omablockIsPaused(state.pauseUntil);
    const whitelisted = siteSupported && state.whitelist.some(wl => omablockMatchesHost(domain, wl));

    pauseToggle.checked = paused;
    if (paused) {
      const remMins = Math.max(1, Math.ceil((state.pauseUntil - Date.now()) / 60000));
      pauseSub.textContent = remMins + ' min remaining';
    } else {
      pauseSub.textContent = t('pauseSub');
    }

    stripParamsToggle.checked = state.stripParams;
    annoyancesToggle.checked = state.blockAnnoyances;
    wlCountText.textContent = state.whitelist.length + ' ' + t('allowedSuffix');

    if (!siteSupported) {
      siteToggle.disabled = true;
      siteToggle.checked = false;
      statusBadgeEl.textContent = t('disabled');
      statusBadgeEl.className = 'status-badge disabled';
    } else if (paused) {
      siteToggle.disabled = false;
      siteToggle.checked = !whitelisted;
      statusBadgeEl.textContent = t('pausedStatus');
      statusBadgeEl.className = 'status-badge paused';
    } else if (whitelisted) {
      siteToggle.disabled = false;
      siteToggle.checked = false;
      statusBadgeEl.textContent = t('whitelisted');
      statusBadgeEl.className = 'status-badge whitelisted';
    } else {
      siteToggle.disabled = false;
      siteToggle.checked = true;
      statusBadgeEl.textContent = t('protected');
      statusBadgeEl.className = 'status-badge';
    }
  }

  renderState();

  siteToggle.addEventListener('change', async () => {
    if (!siteSupported) {
      return;
    }
    siteToggle.disabled = true;
    try {
      const fresh = await loadState();
      let list = fresh.whitelist.slice();
      if (siteToggle.checked) {
        list = list.filter(item => !omablockMatchesHost(domain, item));
      } else if (!list.includes(domain)) {
        list.push(domain);
      }
      await ext.storage.local.set({ omablock_whitelist: list });
      const res = await ext.runtime.sendMessage({ type: 'omablock-sync-allow-rules' });
      if (!res || !res.ok) {
        throw new Error('sync failed');
      }
      state = await loadState();
      renderState();
      if (tab && typeof tab.id === 'number') {
        await ext.tabs.reload(tab.id);
      }
    } catch {
      statusBadgeEl.textContent = t('error');
    } finally {
      siteToggle.disabled = !siteSupported;
    }
  });

  pauseToggle.addEventListener('change', async () => {
    pauseToggle.disabled = true;
    try {
      const msgType = pauseToggle.checked ? 'omablock-pause-15m' : 'omablock-resume';
      const res = await ext.runtime.sendMessage({ type: msgType });
      if (!res || !res.ok) {
        throw new Error('pause toggle failed');
      }
      state = await loadState();
      renderState();
    } catch {
      syncMsg.textContent = t('error');
    } finally {
      pauseToggle.disabled = false;
    }
  });

  stripParamsToggle.addEventListener('change', async () => {
    stripParamsToggle.disabled = true;
    try {
      await ext.storage.local.set({ omablock_strip_params: stripParamsToggle.checked });
      await ext.runtime.sendMessage({ type: 'omablock-sync-rulesets' });
      state = await loadState();
      renderState();
    } catch {
      syncMsg.textContent = t('error');
    } finally {
      stripParamsToggle.disabled = false;
    }
  });

  annoyancesToggle.addEventListener('change', async () => {
    annoyancesToggle.disabled = true;
    try {
      await ext.storage.local.set({ omablock_block_annoyances: annoyancesToggle.checked });
      await ext.runtime.sendMessage({ type: 'omablock-sync-rulesets' });
      state = await loadState();
      renderState();
    } catch {
      syncMsg.textContent = t('error');
    } finally {
      annoyancesToggle.disabled = false;
    }
  });

  exportBtn.addEventListener('click', async () => {
    try {
      const fresh = await loadState();
      const payload = omablockBuildSyncExport(
        fresh.whitelist,
        fresh.stripParams,
        fresh.blockAnnoyances,
        manifestVersion
      );
      const serialized = JSON.stringify(payload, null, 2);
      syncInput.value = serialized;
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(serialized);
        syncMsg.textContent = t('exportCopied');
      } else {
        syncMsg.textContent = t('exportReady');
      }
    } catch {
      syncMsg.textContent = t('error');
    }
  });

  importBtn.addEventListener('click', async () => {
    importBtn.disabled = true;
    try {
      const parsed = omablockParseSyncImport(syncInput.value);
      const fresh = await loadState();
      const merged = [...new Set([...fresh.whitelist, ...parsed.whitelist])];
      const updates = { omablock_whitelist: merged };
      if (typeof parsed.strip_tracking_params === 'boolean') {
        updates.omablock_strip_params = parsed.strip_tracking_params;
      }
      if (typeof parsed.block_annoyances === 'boolean') {
        updates.omablock_block_annoyances = parsed.block_annoyances;
      }
      await ext.storage.local.set(updates);
      await ext.runtime.sendMessage({ type: 'omablock-sync-allow-rules' });
      state = await loadState();
      renderState();
      syncMsg.textContent =
        parsed.whitelist.length + ' ' + t('importedSuffix') +
        (parsed.rejected > 0 ? ' (' + parsed.rejected + ' rejected)' : '');
    } catch {
      syncMsg.textContent = t('error');
    } finally {
      importBtn.disabled = false;
    }
  });
});
