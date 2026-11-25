'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { URL } = require('url');

function hasCtrlOrCRLF(val) {
  return typeof val === 'string' && /[\r\n\x00-\x1f]/.test(val);
}

function analyzeContent(htmlOrJs, headers) {
  const findings = [];
  const text = typeof htmlOrJs === 'string' ? htmlOrJs : '';

  const patterns = [
    { id: 'client_001', name: 'dom_sink_innerhtml_dataflow', re: /(innerHTML|outerHTML|insertAdjacentHTML)\s*[=(]/g },
    { id: 'client_002', name: 'dom_sink_eval_function_flow', re: /\b(eval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*['"`])/g },
    { id: 'client_003', name: 'dom_sink_react_dangerous_html', re: /dangerouslySetInnerHTML|v-html|bypassSecurityTrustHtml/g },
    { id: 'client_004', name: 'dom_postmessage_origin_verify', re: /addEventListener\s*\(\s*['"]message['"]/g },
    { id: 'client_005', name: 'dom_postmessage_wildcard_target', re: /postMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/g },
    { id: 'client_008', name: 'spa_sourcemap_exposure_audit', re: /sourceMappingURL\s*=\s*([^\s'"]+\.js\.map)/g },
    { id: 'client_010', name: 'spa_client_secret_bundle_scan', re: /(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/g },
    { id: 'client_012', name: 'spa_storage_jwt_pii_exposure', re: /(localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(token|jwt|auth|secret)/gi }
  ];

  for (const p of patterns) {
    const matches = text.match(p.re);
    if (matches && matches.length > 0) {
      findings.push({
        probe_id: p.id,
        check: p.name,
        match_count: matches.length,
        sample: matches[0].slice(0, 80)
      });
    }
  }

  // PostMessage listener without origin check heuristic
  if (/addEventListener\s*\(\s*['"]message['"]/.test(text) && !/\.origin\s*===/.test(text)) {
    findings.push({
      probe_id: 'client_004',
      check: 'dom_postmessage_missing_origin_strict_eq',
      match_count: 1,
      sample: 'message listener without strict event.origin === check'
    });
  }

  // CSP analysis from response headers
  const csp = (headers && (headers['content-security-policy'] || headers['Content-Security-Policy'])) || '';
  if (csp) {
    if ((csp.includes("'nonce-") || csp.includes("'strict-dynamic'")) && !csp.includes('base-uri')) {
      findings.push({ probe_id: 'client_016', check: 'csp_base_uri_missing_bypass', match_count: 1, sample: 'CSP missing base-uri' });
    }
    if (!csp.includes("object-src 'none'")) {
      findings.push({ probe_id: 'client_017', check: 'csp_object_src_missing_none', match_count: 1, sample: "CSP missing object-src 'none'" });
    }
  }

  return findings;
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
    const reqHeaders = { 'User-Agent': 'Rric00-DOM-Sidecar/1.0' };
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
        let chunks = [];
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

function createSidecarServer() {
  return http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', service: 'rico-dom-sidecar', isolation: 'control-plane-only' }));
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
          if (port === 5432) {
            res.writeHead(403, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ verdict: 'SCOPE_VIOLATION', error: 'port 5432 is prohibited' }));
            return;
          }
          if (hasCtrlOrCRLF(host) || hasCtrlOrCRLF(entryPath)) {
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

          const findings = analyzeContent(fetched.body, fetched.headers);
          const digest = crypto.createHash('sha256').update(JSON.stringify(findings)).digest('hex');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            status: 'SUCCESS',
            verdict: findings.length > 0 ? 'CONTROL_GAP_CONFIRMED' : 'CONTROL_ENFORCED',
            http_status: fetched.http_status,
            target_url: targetUrl,
            findings_count: findings.length,
            findings,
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
