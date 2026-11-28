'use strict';

const assert = require('assert');
const http = require('http');
const { createSidecarServer } = require('./server');

async function runTests() {
  // Mock vulnerable SPA endpoint
  const spaServer = http.createServer((req, res) => {
    if (req.url === '/missing') {
      res.writeHead(404);
      res.end('not found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'Content-Security-Policy': "script-src 'nonce-abc123'"
    });
    res.end(`
      <html><body>
      <script>
        window.addEventListener('message', (e) => { document.body.innerHTML = e.data; });
        window.parent.postMessage({token: localStorage.getItem('auth_token')}, '*');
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

    // 2. 404 must be classified fail-closed as ENDPOINT_NOT_FOUND_404
    const r404 = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/missing' });
    assert.strictEqual(r404.status, 200);
    assert.strictEqual(r404.json.verdict, 'ENDPOINT_NOT_FOUND_404');

    // 3. Vulnerable SPA findings detected
    const rSpa = await postAudit({ target_host: '127.0.0.1', target_port: spaPort, entry_path: '/' });
    assert.strictEqual(rSpa.status, 200);
    assert.strictEqual(rSpa.json.verdict, 'CONTROL_GAP_CONFIRMED');
    assert.ok(rSpa.json.findings_count >= 4, `expected >= 4 findings, got ${rSpa.json.findings_count}`);
    assert.strictEqual(rSpa.json.zero_target_dependency, true);

    console.log('✓ All DOM/JS Sidecar tests passed.');
  } finally {
    sidecar.close();
    spaServer.close();
  }
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
