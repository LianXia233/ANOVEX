window.ANOVEXConfig = (function () {
  'use strict';

  const params = new URLSearchParams(window.location.search);
  const meta = document.querySelector('meta[name="anovex-api-base"]');
  let stored = '';
  try { stored = window.localStorage.getItem('anovex.theme') || ''; } catch (error) { /* private mode */ }
  const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
  /* Light is the default; 'auto' follows the OS. Anything else stored by an
   * older build ('dark'/'light') keeps working. */
  const themePref = (stored === 'light' || stored === 'dark' || stored === 'auto') ? stored : 'light';

  /* The API secret may arrive once via `?secret=` (LuCI jump link). Persist it
   * in sessionStorage and drop it from the address bar so it does not end up
   * in browser history, bookmarks or a reverse-proxy access log. */
  let secret = params.get('secret') || '';
  try {
    if (secret) {
      window.sessionStorage.setItem('anovex.secret', secret);
      params.delete('secret');
      const query = params.toString();
      window.history.replaceState(null, '',
        window.location.pathname + (query ? '?' + query : '') + window.location.hash);
    } else {
      secret = window.sessionStorage.getItem('anovex.secret') || '';
    }
  } catch (error) { /* private mode / storage disabled */ }
  if (!secret) secret = window.ANOVEX_SECRET || '';

  /* `?api=` exists for reverse-proxy setups that serve the UI and the API
   * from a different path/host of the SAME router. Anything pointing at
   * another host would silently forward every poll — and the X-ANOVEX-Secret
   * header and the WS auth frame — to that host, so a crafted link must not
   * be able to exfiltrate the secret: reject foreign hosts and fall back to
   * the default base. */
  function resolveApiBase(candidate) {
    const fallback = (meta && meta.content) || '/anovex/api';
    if (!candidate) return fallback;
    try {
      const url = new URL(candidate, window.location.href);
      /* Compare the hostname, not host: host carries the port, so the API on
       * the same router but its own port (:9098) used to be rejected as a
       * foreign host and silently replaced by a relative base that 404s. */
      if (url.hostname !== window.location.hostname) {
        console.warn('anovex: ignoring cross-host ?api= target ' + url.host);
        return fallback;
      }
      return candidate;
    } catch (error) {
      return fallback;
    }
  }

  /* The package also ships this UI under /www so uhttpd can serve it on :80
   * next to LuCI. There the relative base points at a path only the API port
   * answers, so every call would 404. Offer the dedicated port on the same
   * host as a one-shot fallback; ?api= and ANOVEX_API_BASE still win. */
  function fallbackApiBase() {
    const port = window.location.port;
    if (port && port !== '80' && port !== '443') return '';
    /* The backend injects window.ANOVEX_API_PORT from the bound listener port
     * (see lib.rs webui_index_with_port). Fall back to the core default 9090 —
     * NEVER a stale hardcoded 9098, which has no listener and made every call
     * from a :80-hosted copy of this UI fail to wire up. Guard the injected
     * value so a NaN / out-of-range port can never produce a broken URL. */
    const injected = Number(window.ANOVEX_API_PORT);
    const apiPort = (Number.isInteger(injected) && injected > 0 && injected < 65536)
      ? injected : 9090;
    if (String(apiPort) === port) return '';
    return window.location.protocol + '//' + window.location.hostname + ':' + apiPort + '/anovex/api';
  }

  return {
    apiBase: resolveApiBase(params.get('api') || window.ANOVEX_API_BASE),
    fallbackApiBase: fallbackApiBase,
    secret: secret,
    pollInterval: Number(window.ANOVEX_POLL_INTERVAL) || 2000,
    timeout: Number(window.ANOVEX_TIMEOUT) || 12000,
    mock: params.has('mock') || window.ANOVEX_MOCK === true,
    theme: themePref
  };
})();
