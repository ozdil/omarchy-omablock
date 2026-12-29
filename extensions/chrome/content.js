// OmaBlock Shield Bridge v2.0 DOM Sentinel Content Script (Chrome & Firefox MV3)
// Zero-FOUC ad container suppression honoring whitelist, 15m pause, and protected sites.

(async function () {
  'use strict';

  const ext = globalThis.browser ?? globalThis.chrome;
  const hostname = window.location.hostname.toLowerCase();
  const isSite = (site) => hostname === site || hostname.endsWith('.' + site);

  // Never touch critical productivity & video platforms
  const PROTECTED_DOMAINS = [
    'youtube.com',
    'youtu.be',
    'google.com',
    'github.com',
    'wikipedia.org'
  ];

  for (const domain of PROTECTED_DOMAINS) {
    if (isSite(domain)) {
      return;
    }
  }

  // Inject zero-FOUC CSS before async storage read; removed below if whitelisted/paused.
  const SAFE_CSS = `
    div[id*="google_ads"],
    div[id^="div-gpt-ad"],
    div[class*="dfp-ad"],
    div[class*="adsbygoogle"],
    ins.adsbygoogle,
    iframe[id*="google_ads_iframe"],
    .advertisement,
    .ad-banner,
    .sponsor-content,
    .outbrain,
    .taboola,
    .criteo-ad,
    .yandex-ad,
    [data-ad-unit],
    [data-ad-client],
    .popup-ad,
    .ad-overlay,
    .modal-advertisement,
    .floating-banner,
    #interstitial-ad,
    div[id*="interstitial-ad"],
    div[class*="interstitial-ad"] {
      display: none !important;
      visibility: hidden !important;
      height: 0 !important;
      pointer-events: none !important;
    }
  `;

  const styleEl = document.createElement('style');
  styleEl.id = 'omablock-dynamic-cosmetic';
  styleEl.textContent = SAFE_CSS;
  (document.head || document.documentElement).appendChild(styleEl);

  try {
    const store = await ext.storage.local.get(['omablock_whitelist', 'omablock_pause_until']);
    const whitelist = store && Array.isArray(store.omablock_whitelist) ? store.omablock_whitelist : [];
    const paused = store && omablockIsPaused(store.omablock_pause_until);
    if (paused || whitelist.some(wl => omablockMatchesHost(hostname, wl))) {
      styleEl.remove();
      return;
    }
  } catch {
    // Fail-safe: keep cosmetic suppression active
  }

  const SITE_SELECTORS = {
    'donanimhaber.com':
      'a[href*="ad.donanimhaber.com"], a[href*="adserve.donanimhaber.com"], img[src*="adserve.donanimhaber.com"], div#rotator0, div#rotator1, div#rotator2, div#rotator3, div.reklam-alani, div[id^="dha-counter"]',
    'haberler.com':
      '#sticky-ad-container, .ana_masthead_1056x250, .reklamAlani, [id^="ad_slot_"]',
    'sondakika.com':
      '.reklam-alani, .masthead-ad, #sticky-ad-container, div[id^="div-gpt-ad"]',
    'mynet.com':
      '.my-ad-box, .mynet-ad, .advertorial-box, div[class*="ad-container"]',
    'hurriyet.com.tr':
      '.medyanet-ad, .adv-masthead, .dfp-ad-container, div[data-ad-position]',
    'milliyet.com.tr':
      '.medyanet-ad, .adv-masthead, .ad-wrapper, div[data-ad-position]',
    'sozcu.com.tr':
      '.ad-slot, .reklam-kutusu, .masthead-reklam, div[id^="sozcu-ad"]',
    'shiftdelete.net':
      '.sdn-ad, .ad-holder, .reklam-alani, .sticky-footer-ad',
    'webtekno.com':
      '.wt-ad-container, .reklam-alani, .sponsored-card, .sticky-ad',
    'technopat.net':
      '.tp-ad-slot, .reklam-alani, .p-body-header .adsbygoogle, .ad-block-slot'
  };

  let matchedSelector = '';
  for (const [site, selector] of Object.entries(SITE_SELECTORS)) {
    if (isSite(site)) {
      matchedSelector = selector;
      break;
    }
  }

  if (!matchedSelector) {
    return;
  }

  function purgeFirstPartyAds() {
    const targets = document.querySelectorAll(matchedSelector);
    for (let i = 0; i < targets.length; i += 1) {
      const el = targets[i];
      if (el && el.parentNode) {
        el.style.setProperty('display', 'none', 'important');
        el.style.setProperty('visibility', 'hidden', 'important');
        el.style.setProperty('height', '0', 'important');
        el.style.setProperty('pointer-events', 'none', 'important');
      }
    }
  }

  purgeFirstPartyAds();

  let purgeScheduled = false;
  const schedulePurge = () => {
    if (purgeScheduled) {
      return;
    }
    purgeScheduled = true;
    requestAnimationFrame(() => {
      purgeScheduled = false;
      purgeFirstPartyAds();
    });
  };

  const startObserver = () => {
    if (document.body) {
      new MutationObserver(schedulePurge).observe(document.body, {
        childList: true,
        subtree: true
      });
    }
  };

  if (document.body) {
    startObserver();
  } else {
    document.addEventListener('DOMContentLoaded', () => {
      purgeFirstPartyAds();
      startObserver();
    });
  }
})();
