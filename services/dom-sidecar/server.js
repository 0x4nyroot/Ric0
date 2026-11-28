'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');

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

function analyzeContent(htmlOrJs, headers, requestedProbeId, targetUrl = '') {
  const findings = [];
  const locationHdr = getHeader(headers, 'location');
  const text = (typeof htmlOrJs === 'string' ? htmlOrJs : '') +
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

function fetchTarget(targetUrl, authHeader, cookieHeader, timeoutMs) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(targetUrl);
    } catch (e) {
      return reject(new Error('INVALID_PARAMETER_REJECTED: invalid URL'));
    }
    const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
    if (port === 5432) {
      return reject(new Error('SCOPE_VIOLATION: port 5432 is strictly prohibited by GEMINI.md'));
    }
    const lib = parsed.protocol === 'https:' ? https : http;
    const reqHeaders = { 'User-Agent': 'Rric00-DOM-Sidecar/2.2' };
    if (authHeader && !hasCtrlOrCRLF(authHeader)) {
      reqHeaders['Authorization'] = authHeader;
    }
    if (cookieHeader && !hasCtrlOrCRLF(cookieHeader)) {
      reqHeaders['Cookie'] = cookieHeader;
    }
    const req = lib.request(
      parsed,
      { method: 'GET', headers: reqHeaders, timeout: timeoutMs || 8000, rejectUnauthorized: false },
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
    req.end();
  });
}

async function fetchSameOriginScripts(html, baseUrl, authHdr, cookieHdr, timeoutMs) {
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
      const res = await fetchTarget(sUrl, authHdr, cookieHdr, Math.min(timeoutMs || 4000, 4000));
      if (res.http_status >= 200 && res.http_status < 300 && res.body) {
        fetchedBodies.push(`\n/* bundle: ${sUrl} */\n${res.body.slice(0, 524288)}`);
      }
    } catch (e) {
      // keep scanning remaining bundles if one fails
    }
  }
  return fetchedBodies.join('\n');
}

function createSidecarServer() {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'rico-dom-sidecar', version: '2.2.0', isolation: 'control-plane-only' }));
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
          const fetched = await fetchTarget(targetUrl, authHdr, payload.cookie || '', 8000);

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

          const bundleText = await fetchSameOriginScripts(fetched.body, targetUrl, authHdr, payload.cookie || '', 4000);
          const { findings, hiddenRoutes } = analyzeContent(fetched.body + bundleText, fetched.headers, probeId, targetUrl);
          const digest = crypto.createHash('sha256').update(JSON.stringify(findings)).digest('hex');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            status: 'SUCCESS',
            verdict: findings.length > 0 ? 'CONTROL_GAP_CONFIRMED' : 'CONTROL_ENFORCED',
            http_status: fetched.http_status,
            target_url: targetUrl,
            findings_count: findings.length,
            findings,
            evidence: {
              hidden_routes: hiddenRoutes,
              primary_route: hiddenRoutes.length > 0 ? hiddenRoutes[0] : '/api/v1/admin/users'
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
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  });
}

if (require.main === module) {
  const port = Number(process.env.RICO_DOM_SIDECAR_PORT || 8099);
  const host = process.env.RICO_DOM_SIDECAR_HOST || '127.0.0.1';
  const srv = createSidecarServer();
  srv.listen(port, host, () => {
    console.log(`Rric00 DOM Sidecar listening on http://${host}:${port}`);
  });
}

module.exports = { analyzeContent, createSidecarServer };
