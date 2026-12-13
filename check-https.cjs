'use strict';
// HTTPS opcional y lista de hosts permitidos. Usa el par autofirmado de e2e/fixtures (solo para pruebas).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const assert = require('node:assert/strict');
const { createServer, readTls } = require('./preview.cjs');
const { exampleFile } = require('./inventory-file.cjs');

const certFile = path.join(__dirname, 'e2e', 'fixtures', 'test-only-cert.pem');
const keyFile = path.join(__dirname, 'e2e', 'fixtures', 'test-only-key.pem');
const cert = fs.readFileSync(certFile, 'utf8');
const key = fs.readFileSync(keyFile, 'utf8');

function request(port, { method = 'GET', url = '/api/health', headers = {}, body, secure = true } = {}) {
  return new Promise((resolve, reject) => {
    const lib = secure ? https : http;
    const req = lib.request(
      { host: '127.0.0.1', port, method, path: url, headers, ...(secure ? { ca: cert } : {}) },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (text += c));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          resolve({ status: res.statusCode, json, text });
        });
      },
    );
    req.on('error', reject);
    req.end(body);
  });
}

const post = (port, origin, secure = true, host) =>
  request(port, {
    method: 'POST',
    // Sin efectos: con filtros superados responde 400 (reglas no válidas) sin tocar red ni estado.
    url: '/api/triage/rules',
    secure,
    body: '{}',
    headers: {
      'Content-Type': 'application/json',
      'X-Observatorio': 'local',
      ...(origin ? { Origin: origin } : {}),
      ...(host ? { Host: host } : {}),
    },
  });

async function withServer(options, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-https-'));
  const server = createServer(path.join(dir, 'state.json'), { inventoryFile: exampleFile, ...options });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await fn(server.address().port, server);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    server.closeAllConnections?.();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  // Con tls el servidor es https y /api/health responde por TLS.
  await withServer({ tls: { cert, key } }, async (port, server) => {
    assert.ok(server instanceof https.Server, 'con tls debe ser https');
    const r = await request(port);
    assert.equal(r.status, 200);
    assert.deepEqual(
      { ...r.json, notes: undefined },
      { app: 'observatorio', version: 4, auth: false, ai: true, notes: undefined },
    );
    // Un cliente HTTP en claro no obtiene respuesta válida del puerto TLS.
    await assert.rejects(request(port, { secure: false }));
    // Valores por defecto: 127.0.0.1:<puerto> y localhost:<puerto>.
    assert.equal((await request(port, { headers: { Host: 'localhost:' + port } })).status, 200);
    assert.equal((await request(port, { headers: { Host: '192.0.2.10:8765' } })).status, 403);
    // Origin: solo https y host permitido.
    assert.equal((await post(port, 'https://evil.example')).status, 403);
    assert.equal(
      (await post(port, 'http://127.0.0.1:' + port)).status,
      403,
      'esquema http en servidor https',
    );
    assert.equal((await post(port, 'https://127.0.0.1:' + port)).status, 400);
    assert.equal((await post(port, null)).status, 400);
    const casos = await request(port, { url: '/api/casos', headers: { Origin: 'https://evil.example' } });
    assert.equal(casos.status, 403);
  });

  // allowedHosts configurado: acepta el host listado (Host y Origin) y rechaza el resto.
  await withServer(
    { tls: { cert, key }, allowedHosts: ['192.0.2.10:8765', '127.0.0.1:8765'] },
    async (port) => {
      assert.equal((await request(port, { headers: { Host: '192.0.2.10:8765' } })).status, 200);
      assert.equal((await request(port, { headers: { Host: '192.0.2.11:8765' } })).status, 403);
      assert.equal(
        (await request(port, { headers: { Host: 'localhost:' + port } })).status,
        403,
        'no está en la lista',
      );
      const ok = await post(port, 'https://192.0.2.10:8765', true, '192.0.2.10:8765');
      assert.equal(ok.status, 400);
      assert.equal((await post(port, 'https://192.0.2.11:8765', true, '192.0.2.10:8765')).status, 403);
    },
  );

  // Sin tls: servidor http y comportamiento local intacto.
  await withServer({}, async (port, server) => {
    assert.ok(!(server instanceof https.Server));
    const r = await request(port, { secure: false });
    assert.deepEqual(
      { ...r.json, notes: undefined },
      { app: 'observatorio', version: 4, auth: false, ai: true, notes: undefined },
    );
    assert.equal((await post(port, 'http://localhost:' + port, false)).status, 400);
    assert.equal((await post(port, 'http://evil.example', false)).status, 403);
    assert.equal(
      (await post(port, 'https://127.0.0.1:' + port, false)).status,
      403,
      'esquema https en servidor http',
    );
  });

  // readTls: lee los archivos y falla con un mensaje claro si faltan.
  assert.equal(readTls(null), null);
  const read = readTls({ cert: certFile, key: keyFile });
  assert.equal(read.cert, cert);
  assert.equal(read.key, key);
  assert.throws(
    () => readTls({ cert: certFile, key: path.join(os.tmpdir(), 'no-existe.key') }),
    /tls\.key.*no-existe\.key/,
  );
  assert.throws(
    () => readTls({ cert: path.join(os.tmpdir(), 'no-existe.crt'), key: keyFile }),
    /tls\.cert.*no-existe\.crt/,
  );

  console.log('OK https: servidor TLS, hosts permitidos, Origin por esquema y lectura de certificados.');
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
