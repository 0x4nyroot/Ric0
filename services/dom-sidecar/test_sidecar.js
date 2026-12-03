'use strict';

const assert = require('assert');
const http = require('http');
const { createSidecarServer } = require('./server');

async function runTests() {
  // Mock vulnerable SPA + hardened SPA endpoints
  const spaServer = http.createServer((req, res) => {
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
      res.end('<html><body><div id="root"></div><script src="/assets/bundle.js"></script></body></html>');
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
    const postAudit = (body) =>
      new Promise((resolve, reject) => {
        const raw = JSON.stringify(body);
        const req = http.request(
          {
            hostname: '127.0.0.1',
            port: sidecarPort,
            path: '/v1/audit',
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
    assert.ok(rCrawl.json.pages_visited >= 2, `expected >= 2 visited pages, got ${rCrawl.json.pages_visited}`);
    assert.ok(rCrawl.json.discovered_api_count >= 1, 'expected discovered API endpoints from SPA crawl');
    assert.ok(rCrawl.json.discovered_api_endpoints.some((e) => e.path === '/api/v1/internal/billing'));
    assert.strictEqual(rCrawl.json.cleanup_verified, true);

    console.log('✓ All Phase 22 DOM/JS Sidecar 30-probe + Headless Chrome CDP + Authenticated SPA Crawler tests passed.');
  } finally {
    sidecar.close();
    spaServer.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
