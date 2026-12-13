'use strict';
// IA desactivable (ai.enabled), Informes sin las notas de la bóveda y enlace de los avisos.
// Servidor de prueba en puerto libre, con carpetas temporales y datos ficticios; sin red ni Codex.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const assert = require('node:assert/strict');
const { createServer } = require('./preview.cjs');
const { createNotifier } = require('./notify.cjs');
const { exampleFile } = require('./inventory-file.cjs');

function request(port, { method = 'GET', url = '/api/health', body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: url,
        headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
      },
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

async function withServer(options, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-ai-'));
  const server = createServer(path.join(dir, 'state.json'), { inventoryFile: exampleFile, ...options });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    await fn(server.address().port, dir);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    server.closeAllConnections?.();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const noteName = 'Informes de servidores - Estado y acceso de inventario.md';
const noteUrl = '/boveda/Agente/' + encodeURIComponent(noteName);
const send = (port) =>
  request(port, { method: 'POST', url: '/api/chat/send', body: JSON.stringify({ consultationId: 'x' }) });

async function main() {
  const emptyNotes = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-notas-'));
  const fullNotes = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-notas-'));
  for (const n of [noteName, 'CVE-2026-119618 - Inventario y parcheo de servidores.md'])
    fs.writeFileSync(path.join(fullNotes, n), 'Nota ficticia');
  try {
    // IA activa por defecto.
    await withServer({ notesDir: fullNotes }, async (port) => {
      const h = await request(port);
      assert.deepEqual(h.json, { app: 'observatorio', version: 4, auth: false, ai: true, notes: true });
      assert.equal((await request(port, { url: noteUrl })).status, 200);
      const status = await request(port, { url: '/api/chat/status' });
      assert.notEqual(status.json?.disabled, true);
      assert.notEqual((await send(port)).status, 409, 'con IA activa el envío no responde 409');
    });
    // ai.enabled: false.
    await withServer({ ai: { enabled: false }, notesDir: emptyNotes }, async (port) => {
      const h = await request(port);
      assert.equal(h.json.ai, false);
      assert.equal(h.json.notes, false, 'sin notas en la carpeta');
      const r = await send(port);
      assert.equal(r.status, 409);
      assert.match(r.json.error, /desactivada/i);
      const st = await request(port, { url: '/api/chat/status' });
      assert.equal(st.status, 200);
      assert.deepEqual([st.json.available, st.json.disabled], [false, true]);
      assert.equal((await request(port, { url: noteUrl })).status, 404, 'nota ausente: 404, no 500');
    });
    // Valor sin ai (opciones antiguas) o con enabled true: activa.
    await withServer({ ai: { enabled: true }, notesDir: fullNotes }, async (port) => {
      assert.equal((await request(port)).json.ai, true);
    });
  } finally {
    fs.rmSync(emptyNotes, { recursive: true, force: true });
    fs.rmSync(fullNotes, { recursive: true, force: true });
  }

  // Enlace del correo/aviso: Windows (defecto) y servidor.
  const finding = {
    key: 'k',
    alias: 'Demo',
    type: 'package',
    group: 'g',
    priority: 'alta',
    score: 50,
    packages: [],
    reasons: [],
  };
  async function urlFor(config) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-aviso-'));
    try {
      const toasts = [];
      const notifier = createNotifier({
        dir,
        config: { notifications: { windows: true, minPriority: 'media' }, ...config },
        toaster: async (s) => toasts.push(s),
        platform: 'win32',
      });
      await notifier.run([finding]);
      assert.equal(toasts.length, 1);
      return toasts[0].url;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  assert.equal(await urlFor({ port: 8765 }), 'http://127.0.0.1:8765/#prioridades');
  assert.equal(
    await urlFor({ port: 8765, tls: null, allowedHosts: ['127.0.0.1:8765', 'localhost:8765'] }),
    'http://127.0.0.1:8765/#prioridades',
  );
  assert.equal(
    await urlFor({
      port: 8765,
      tls: { cert: 'c', key: 'k' },
      allowedHosts: ['observatorio.example.test:8765'],
    }),
    'https://observatorio.example.test:8765/#prioridades',
  );
  console.log('check-ai: OK');
}
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
