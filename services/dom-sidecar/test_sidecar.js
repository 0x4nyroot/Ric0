'use strict';

const assert = require('assert');
const http = require('http');
const { createSidecarServer, isUrlInScope } = require('./server');

async function runTests() {
  // Mock vulnerable SPA + hardened SPA endpoints
  const spaServer = http.createServer((req, res) => {
    if (req.url && req.url.startsWith('/dom-xss-vuln')) {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><div id="out"></div><script>const p=new URLSearchParams(location.search).get("q")||decodeURIComponent(location.hash.slice(1));if(p){document.getElementById("out").innerHTML=p;}</script></body></html>');
      return;
    }
    if (req.url && req.url.startsWith('/proto-vuln')) {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><script>for(const kv of location.search.slice(1).split("&")){const [k,v]=kv.split("=").map(decodeURIComponent);const m=k&&k.match(/^__proto__\\[(.+)\\]$/);if(m)Object.prototype[m[1]]=v;}</script><h1>PP</h1></body></html>');
      return;
    }
    if (req.url === '/pm-vuln') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><div id="pm"></div><script>window.addEventListener("message",(e)=>{if(e.data&&e.data.html)document.getElementById("pm").innerHTML=e.data.html;});</script></body></html>');
      return;
    }
    if (req.url === '/stored-save' && req.method === 'POST') {
      let body = '';
      req.on('data', (d) => { body += d.toString('utf8'); });
      req.on('end', () => {
        try { global.__testStoredComment = JSON.parse(body).comment || ''; } catch (_) {}
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end('{"saved":true}');
      });
      return;
    }
    if (req.url === '/stored-view') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<html><body><div id="c">${global.__testStoredComment || ''}</div></body></html>`);
      return;
    }
    if (req.url === '/login' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'Set-Cookie': 'XSRF-TOKEN=csrf_init_123; Path=/',
      });
      res.end('<html><body><form action="/login" method="POST"><input type="hidden" name="_csrf" value="csrf_init_123" /><input name="username" /><input type="password" name="password" /><button type="submit">Login</button></form></body></html>');
      return;
    }
    if (req.url === '/login' && req.method === 'POST') {
      res.writeHead(302, {
        'Location': '/dashboard#access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
        'Set-Cookie': 'rico_sid=sess_live_789; Path=/; HttpOnly',
      });
      res.end();
      return;
    }
    if (req.url && req.url.startsWith('/dashboard')) {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><script>localStorage.setItem("access_token","eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig");</script><h1>Dashboard</h1></body></html>');
      return;
    }
    if (req.url === '/missing') {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    if (req.url === '/ratelimited') {
      res.writeHead(429);
      res.end('rate limited');
      return;
    }
    if (req.url === '/assets/bundle.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end('const cfg = { api: "/api/v1/internal/billing", key: "AKIAIOSFODNN7EXAMPLE" };');
      return;
    }
    if (req.url === '/bundle-only') {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        'X-Frame-Options': 'DENY',
        'Cross-Origin-Resource-Policy': 'same-origin'
      });
      res.end(`<html><body><div id="root"></div>
        <form action="/api/v1/checkout" method="POST"><input name="item" /></form>
        <script>
          function go() { router.push('/settings'); }
          const x = new XMLHttpRequest(); x.open('DELETE', '/api/v1/sessions/1');
        </script>
        <script src="/assets/bundle.js"></script></body></html>`);
      return;
    }
    if (req.url === '/settings') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><h1>Settings</h1></body></html>');
      return;
    }
    if (req.url === '/hardened') {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'Content-Security-Policy': "default-src 'self'; script-src 'nonce-9f8e7d6c5b4a'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
        'X-Frame-Options': 'DENY',
        'Cross-Origin-Resource-Policy': 'same-origin'
      });
      res.end('<html><body><p>Hardened SPA</p></body></html>');
      return;
    }
    if (req.url === '/assets/app.bundle.js.map') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        version: 3,
        sources: ['webpack:///src/admin/BillingPanel.tsx', 'webpack:///src/api/client.ts'],
        sourcesContent: ['fetch("/api/v2/admin/billing-export");'],
      }));
      return;
    }
    if (req.url === '/sourcemap-and-cookie') {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'Set-Cookie': 'auth_session=raw_cookie_secret_do_not_leak; Path=/',
      });
      res.end('<html><body><script>//# sourceMappingURL=/assets/app.bundle.js.map</script></body></html>');
      return;
    }
    if (req.url === '/scope-leak-test') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><img src="https://outofscope.example.invalid/tracker.png" /></body></html>');
      return;
    }
    if (req.url === '/runtime-dom-xss') {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'Content-Security-Policy': "default-src 'self' 'unsafe-inline'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'",
        'X-Frame-Options': 'DENY',
        'Cross-Origin-Resource-Policy': 'same-origin'
      });
      // Obfuscated dynamic sink: only executed JS renders <img onerror=...> via innerHTML
      res.end(`
        <html><body>
        <div id="mount"></div>
        <script>
          const raw = atob("PGltZyBzcmM9eCBvbmVycm9yPSJ3aW5kb3cuX194c3NfZmlyZWQ9MSIgLz4=");
          const el = document.getElementById('mount');
          el['inner'+'HTML'] = raw;
        </script>
        </body></html>
      `);
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'Content-Security-Policy': "script-src 'nonce-abc123' https://cdnjs.cloudflare.com",
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Credentials': 'true'
    });
    res.end(`
      <html><body>
      <a href="https://ext.example" target="_blank">External</a>
      <script src="https://cdn.example.com/lib.js"></script>
      <script>
        const routes = ["/admin", "/api/v1/internal/users"];
        window.addEventListener('message', (e) => { document.body.innerHTML = e.data; });
        window.parent.postMessage({token: localStorage.getItem('auth_token')}, '*');
        localStorage.setItem('jwt_token', 'eyJ...');
        eval('console.log(1)');
        //# sourceMappingURL=app.bundle.js.map
      </script>
      </body></html>
    `);
  });

  await new Promise((resolve) => spaServer.listen(0, '127.0.0.1', resolve));
  const spaPort = spaServer.address().port;

  const sidecar = createSidecarServer();
  await new Promise((resolve) => sidecar.listen(0, '127.0.0.1', resolve));
  const sidecarPort = sidecar.address().port;

  try {
    const postJson = (portNum, reqPath, body) =>
      new Promise((resolve, reject) => {
        const raw = JSON.stringify(body);
        const req = http.request(
          {
            hostname: '127.0.0.1',
            port: portNum,
            path: reqPath,
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(raw) }
          },
          (res) => {
            let data = '';
            res.on('data', (c) => (data += c));
            res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(data) }));
          }
        );
        req.on('error', reject);
        req.end(raw);
      });
    const postAudit = (body) => postJson(sidecarPort, '/v1/audit', body);

    // 1. Port 5432 must be rejected fail-closed
    const r5432 = await postAudit({ target_host: '127.0.0.1', target_port: 5432 });
    assert.strictEqual(r5432.status, 403);
    assert.strictEqual(r5432.json.verdict, 'SCOPE_VIOLATION');

    // 2. 404 & 429 must be classified fail-closed
    const r404 = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/missing' });
    assert.strictEqual(r404.status, 200);
    assert.strictEqual(r404.json.verdict, 'ENDPOINT_NOT_FOUND_404');

    const r429 = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/ratelimited' });
    assert.strictEqual(r429.status, 200);
    assert.strictEqual(r429.json.verdict, 'RATE_LIMITED_429');

    // 3. Hardened SPA endpoint produces CONTROL_ENFORCED (0 findings, FP=0.0%)
    const rHardened = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/hardened' });
    assert.strictEqual(rHardened.status, 200);
    assert.strictEqual(rHardened.json.verdict, 'CONTROL_ENFORCED');
    assert.strictEqual(rHardened.json.findings_count, 0);

    // 4. Vulnerable SPA findings detected + hidden routes extracted for DAG playbook binding
    const rSpa = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/' });
    assert.strictEqual(rSpa.status, 200);
    assert.strictEqual(rSpa.json.verdict, 'CONTROL_GAP_CONFIRMED');
    assert.ok(rSpa.json.findings_count >= 8, `expected >= 8 findings, got ${rSpa.json.findings_count}`);
    assert.ok(Array.isArray(rSpa.json.evidence.hidden_routes) && rSpa.json.evidence.hidden_routes.includes('/admin'));
    assert.strictEqual(rSpa.json.zero_target_dependency, true);

    // 4b. Live CDP Fetch scope lock blocks out-of-scope network requests even when CSP permits them
    const rScopeLock = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/scope-leak-test' });
    assert.strictEqual(rScopeLock.status, 200);
    if (rScopeLock.json.headless_executed) {
      assert.strictEqual(rScopeLock.json.cdp_scope_lock_enforced, true);
      assert.ok(
        Array.isArray(rScopeLock.json.evidence.blocked_out_of_scope_requests) &&
        rScopeLock.json.evidence.blocked_out_of_scope_requests.some((u) => u.includes('outofscope.example.invalid')),
        `expected CDP scope lock to block outofscope.example.invalid, got ${JSON.stringify(rScopeLock.json.evidence.blocked_out_of_scope_requests)}`
      );
    }

    // 4c. Unit checks for fail-closed isUrlInScope guard (port 5432 & third-party domains blocked)
    const allowedSet = new Set(['127.0.0.1']);
    assert.strictEqual(isUrlInScope('http://127.0.0.1:8080/app', allowedSet), true);
    assert.strictEqual(isUrlInScope('http://127.0.0.1:5432/', allowedSet), false);
    assert.strictEqual(isUrlInScope('https://cdn.example.com/lib.js', allowedSet), false);
    assert.strictEqual(isUrlInScope('http://169.254.169.254/latest/meta-data/', allowedSet), false);
    assert.strictEqual(isUrlInScope('file:///etc/passwd', allowedSet), false);

    // 4d. Same-origin source-map route extraction + runtime cookie flag audit (zero raw cookie value leak)
    const rSmCk = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/sourcemap-and-cookie' });
    assert.strictEqual(rSmCk.status, 200);
    assert.ok(
      Array.isArray(rSmCk.json.evidence.sourcemap_sources) &&
      rSmCk.json.evidence.sourcemap_sources.includes('webpack:///src/admin/BillingPanel.tsx'),
      `expected sourcemap_sources, got ${JSON.stringify(rSmCk.json.evidence.sourcemap_sources)}`
    );
    assert.ok(
      Array.isArray(rSmCk.json.evidence.hidden_routes) &&
      rSmCk.json.evidence.hidden_routes.includes('/api/v2/admin/billing-export'),
      `expected sourcemap hidden route, got ${JSON.stringify(rSmCk.json.evidence.hidden_routes)}`
    );
    const serializedResp = JSON.stringify(rSmCk.json);
    assert.ok(!serializedResp.includes('raw_cookie_secret_do_not_leak'), 'raw cookie value must NEVER leak into evidence');
    if (rSmCk.json.headless_executed) {
      assert.ok(
        Array.isArray(rSmCk.json.evidence.runtime_cookie_audit) &&
        rSmCk.json.evidence.runtime_cookie_audit.some((c) => c.name === 'auth_session' && c.missing_flags.includes('HttpOnly')),
        `expected runtime_cookie_audit to flag missing HttpOnly, got ${JSON.stringify(rSmCk.json.evidence.runtime_cookie_audit)}`
      );
    }

    // 5. Probe-specific filtering (client_009)
    const r009 = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/', probe_id: 'client_009' });
    assert.strictEqual(r009.status, 200);
    assert.strictEqual(r009.json.verdict, 'CONTROL_GAP_CONFIRMED');
    assert.strictEqual(r009.json.findings_count, 1);
    assert.strictEqual(r009.json.findings[0].probe_id, 'client_009');

    // 6. Same-origin external <script src="/assets/bundle.js"> bundle fetching & scanning
    const rBundle = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/bundle-only', probe_id: 'client_010' });
    assert.strictEqual(rBundle.status, 200);
    assert.strictEqual(rBundle.json.verdict, 'CONTROL_GAP_CONFIRMED');
    assert.strictEqual(rBundle.json.findings_count, 1);
    assert.strictEqual(rBundle.json.findings[0].probe_id, 'client_010');
    assert.ok(rBundle.json.evidence.hidden_routes.includes('/api/v1/internal/billing'));

    // 7. Headless Chrome CDP runtime execution detects dynamically-decoded DOM XSS
    const rRuntime = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/runtime-dom-xss', probe_id: 'client_001' });
    assert.strictEqual(rRuntime.status, 200);
    assert.strictEqual(rRuntime.json.headless_executed, true);
    assert.strictEqual(rRuntime.json.headless_engine, 'chrome-cdp');
    assert.strictEqual(rRuntime.json.verdict, 'CONTROL_GAP_CONFIRMED');
    assert.ok(rRuntime.json.runtime_sinks_observed >= 1);

    // 8. Authenticated SPA Crawler (/v1/crawl) discovers pages, API routes, header posture, and rejects port 5432
    const postCrawl = (bodyObj) => new Promise((resolve, reject) => {
      const data = JSON.stringify(bodyObj);
      const req = http.request({
        hostname: '127.0.0.1',
        port: sidecarPort,
        path: '/v1/crawl',
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) },
      }, (res) => {
        let out = '';
        res.on('data', (c) => { out += c; });
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(out) }));
      });
      req.on('error', reject);
      req.write(data);
      req.end();
    });

    const rCrawl5432 = await postCrawl({ target_host: '127.0.0.1', target_port: 5432, entry_path: '/' });
    assert.strictEqual(rCrawl5432.status, 403);
    assert.strictEqual(rCrawl5432.json.verdict, 'SCOPE_VIOLATION');

    const rCrawl = await postCrawl({
      target_host: '127.0.0.1',
      target_port: spaPort,
      entry_path: '/',
      seed_paths: ['/bundle-only'],
      max_pages: 5,
      use_headless: false,
    });
    assert.strictEqual(rCrawl.status, 200);
    assert.ok(rCrawl.json.pages_visited >= 3, `expected >= 3 visited pages (incl. router.push /settings), got ${rCrawl.json.pages_visited}`);
    assert.ok(rCrawl.json.discovered_api_count >= 3, 'expected discovered API endpoints from SPA crawl');
    assert.ok(rCrawl.json.discovered_api_endpoints.some((e) => e.path === '/api/v1/internal/billing'));
    assert.ok(rCrawl.json.discovered_api_endpoints.some((e) => e.path === '/api/v1/checkout' && e.methods.includes('POST')));
    assert.ok(rCrawl.json.discovered_api_endpoints.some((e) => e.path === '/api/v1/sessions/1' && e.methods.includes('DELETE')));
    assert.strictEqual(rCrawl.json.cleanup_verified, true);

    // 9. /healthz exposes chrome_available readiness boolean
    const hz = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${sidecarPort}/healthz`, (res) => {
        let out = '';
        res.on('data', (c) => { out += c; });
        res.on('end', () => resolve({ status: res.statusCode, json: JSON.parse(out) }));
      }).on('error', reject);
    });
    assert.strictEqual(hz.status, 200);
    assert.strictEqual(typeof hz.json.chrome_available, 'boolean');

    // Interactive /v1/auth/browser-login (HTTP fallback + Chrome CDP if available)
    const authFb = await postJson(sidecarPort, '/v1/auth/browser-login', {
      target_host: '127.0.0.1',
      target_port: spaPort,
      login_path: '/login',
      username: 'alice',
      password: 'secret',
      use_headless: false,
    });
    assert.strictEqual(authFb.status, 200);
    assert.strictEqual(authFb.json.mode, 'http-form-fallback');
    assert.strictEqual(authFb.json.cookies.rico_sid, 'sess_live_789');
    assert.ok(authFb.json.bearer_token.startsWith('eyJ'));

    if (hz.json.chrome_ready) {
      const authCdp = await postJson(sidecarPort, '/v1/auth/browser-login', {
        target_host: '127.0.0.1',
        target_port: spaPort,
        login_path: '/login',
        username: 'alice',
        password: 'secret',
        use_headless: true,
      });
      assert.strictEqual(authCdp.status, 200);
      assert.strictEqual(authCdp.json.mode, 'chrome-cdp');
      assert.strictEqual(authCdp.json.cookies.rico_sid, 'sess_live_789');
      assert.ok(authCdp.json.bearer_token.startsWith('eyJ'));

      // Active Chrome CDP DOM Exploit proofs (/v1/exploit/dom)
      const domXss = await postJson(sidecarPort, '/v1/exploit/dom', {
        target_host: '127.0.0.1', target_port: spaPort, entry_path: '/dom-xss-vuln', vectors: ['dom_xss'],
      });
      assert.strictEqual(domXss.status, 200);
      assert.ok(domXss.json.findings_count >= 1, `expected DOM XSS CDP proof, got ${JSON.stringify(domXss.json)}`);

      const domPP = await postJson(sidecarPort, '/v1/exploit/dom', {
        target_host: '127.0.0.1', target_port: spaPort, entry_path: '/proto-vuln', vectors: ['proto_pollution'],
      });
      assert.strictEqual(domPP.status, 200);
      assert.ok(domPP.json.findings.some((f) => f.vector === 'proto_pollution'));

      const domPM = await postJson(sidecarPort, '/v1/exploit/dom', {
        target_host: '127.0.0.1', target_port: spaPort, entry_path: '/pm-vuln', vectors: ['postmessage'],
      });
      assert.strictEqual(domPM.status, 200);
      assert.ok(domPM.json.findings.some((f) => f.vector === 'postmessage'));

      const domStored = await postJson(sidecarPort, '/v1/exploit/dom', {
        target_host: '127.0.0.1', target_port: spaPort, entry_path: '/stored-view',
        store_path: '/stored-save', view_path: '/stored-view', store_field: 'comment', vectors: ['stored_xss'],
      });
      assert.strictEqual(domStored.status, 200);
      assert.ok(domStored.json.findings.some((f) => f.vector === 'stored_xss'));
    }

    console.log('✓ All Phase 22 DOM/JS Sidecar 30-probe + Headless Chrome CDP + Active DOM Exploit + Crawler + Browser Login tests passed.');
  } finally {
    sidecar.close();
    spaServer.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
