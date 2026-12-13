'use strict';
// El verificador usa el ejecutor en Node (runQuery) cuando ssh.executor es "node" y el .ps1 cuando es
// "powershell". Todo con ejecutores simulados: no se conecta a ningún sitio.
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os'),
  assert = require('node:assert/strict');
const { createStore } = require('./state.cjs'),
  { createTriage } = require('./triage.cjs'),
  { createVerifier } = require('./verification.cjs'),
  { readFailure } = require('./read-failures.cjs');

const wait = async (verifier) => {
  for (let i = 0; i < 60 && verifier.status().active; i++) await new Promise((r) => setTimeout(r, 10));
};
async function main() {
  const before = {
    alias: 'DemoWeb1',
    hostname: 'test-host',
    ip: '203.0.113.10',
    account: 'inventario_ro',
    os: 'AlmaLinux 8.10',
    checkedAt: '2026-11-23T10:00:00Z',
    packages: [{ name: 'sw-nginx', version: '1', architecture: 'x86_64' }],
    activeServices: [],
    disks: [],
    limitations: [],
  };
  const body =
    '=== IDENTIDAD ===\n2026-11-24T10:00:00Z\nuid=1000(inventario_ro) gid=1000(inventario_ro)\ntest-host\n6.1\nPRETTY_NAME="AlmaLinux 8.10"\n=== PAQUETES PARCIALES ===\nsw-nginx\t2\tx86_64\tinstalled\n=== SERVICIOS PARCIALES ===\nnginx.service loaded active running\n=== FIN ===\n';
  const raw = {
    alias: before.alias,
    mode: 'partial',
    profiles: ['nginx'],
    checkedAt: '2026-11-24T10:00:00Z',
    body,
    limited: true,
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-executor-'));
  try {
    const store = createStore(path.join(dir, 'state.json'));
    store.update((s) => {
      s.news = [];
      s.consultations = [];
      s.assessmentRules = [
        {
          id: 'fixture-nginx',
          product: 'NGINX',
          package: 'sw-nginx',
          os: before.os,
          cve: 'CVE-2026-12345',
          affectedVersions: ['1'],
          fixedVersions: ['2'],
          conditions: [],
          source: 'https://example.org/advisory',
          checked: '2026-11-24',
        },
      ];
    });
    const triage = createTriage(store, {
      inventoryProvider: (s) => [{ ...before, ...s.securityInventory?.DemoWeb1 }],
    });
    triage.ingest(
      { id: 's', url: 'https://example.org' },
      [{ title: 'NGINX CVE-2026-12345', url: 'https://example.org/nginx' }],
      raw.checkedAt,
      'Test',
    );
    const id = store.read().state.news[0].id;
    const reset = () => {
      store.update((s) => {
        delete s.securityInventory;
      });
      triage.run();
    };
    const nodeConfig = { sshUser: 'inventario_ro', ssh: { executor: 'node' } };

    // Ejecutor en Node: runQuery recibe alias, modo y perfiles; el .ps1 no se toca.
    const queries = [],
      psCalls = [];
    let reply = async (q) => {
      queries.push(q);
      return raw;
    };
    let verifier = createVerifier(store, triage, {
      config: nodeConfig,
      runQuery: (q, deps) => {
        assert.equal(deps.config, nodeConfig, 'runQuery recibe la configuración');
        return reply(q);
      },
      exec: async (...a) => psCalls.push(a),
    });
    verifier.start(id);
    await wait(verifier);
    let job = store.read().state.verificationJobs.at(-1);
    assert.equal(job.status, 'completed');
    assert.equal(psCalls.length, 0, 'con executor node no se lanza el .ps1');
    assert.equal(queries.length, 1);
    assert.equal(queries[0].alias, 'DemoWeb1');
    assert.equal(queries[0].mode, 'partial');
    assert.deepEqual(queries[0].profiles, ['nginx']);
    assert.equal(store.read().state.news[0].comparison.matches[0].partialCheckedAt, raw.checkedAt);

    // Los errores del ejecutor (Error con .code) llegan a la interfaz con la misma forma de fallo.
    for (const code of ['host_key', 'authentication', 'timeout', 'integrity', 'identity']) {
      reply = async () => {
        throw Object.assign(new Error('texto interno ' + code), { code });
      };
      reset();
      verifier.start(id);
      await wait(verifier);
      job = store.read().state.verificationJobs.at(-1);
      const r = job.results[0];
      assert.equal(r.ok, false);
      assert.equal(r.failure.code, code);
      assert.ok(
        r.failure.reason && r.failure.nextStep,
        'misma forma que con el .ps1: motivo y siguiente paso',
      );
      assert.equal(r.error, r.failure.reason);
      assert.ok(!JSON.stringify(r).includes('texto interno'), 'no se vuelca el mensaje interno');
      assert.equal(job.status, 'partial');
    }
    // El código «config» conserva el texto fijo del ejecutor (p. ej. servidor con contraseña).
    const cfgFailure = readFailure(
      Object.assign(new Error('Destino fuera de los remotos autorizados.'), { code: 'config' }),
    );
    assert.equal(cfgFailure.code, 'config');
    assert.match(cfgFailure.reason, /Destino fuera/);
    assert.equal(readFailure({ code: 'ENOENT' }).code, 'identity', 'los códigos del sistema siguen igual');
    assert.equal(readFailure(Error('sin código')).code, 'unknown');

    // Ejecutor PowerShell: con ssh.executor "powershell" se lanza el .ps1 y no runQuery.
    const ps = [];
    verifier = createVerifier(store, triage, {
      config: { sshUser: 'inventario_ro', ssh: { executor: 'powershell' } },
      powershell: 'pwsh.exe',
      exec: async (cmd, args) => {
        ps.push([cmd, args]);
        return { stdout: JSON.stringify(raw) };
      },
    });
    reset();
    verifier.start(id);
    await wait(verifier);
    assert.equal(store.read().state.verificationJobs.at(-1).status, 'completed');
    assert.equal(ps.length, 1);
    assert.ok(ps[0][1].includes('-Profiles'));
    // Inyectar solo `exec` (pruebas heredadas del .ps1) también elige el .ps1.
    const legacy = [];
    verifier = createVerifier(store, triage, {
      config: nodeConfig,
      exec: async (cmd, args) => {
        legacy.push(args);
        return { stdout: JSON.stringify(raw) };
      },
    });
    reset();
    verifier.start(id);
    await wait(verifier);
    assert.equal(legacy.length, 1, 'exec inyectado = ejecutor .ps1');
    // Por plataforma: sin ssh.executor, Windows usa el .ps1 y Linux el de Node; lo explícito manda.
    const { chooseExecutor } = require('./verification.cjs'),
      { loadConfig } = require('./config.cjs');
    const none = path.join(dir, 'no-existe.json');
    assert.equal(chooseExecutor({}, loadConfig(none, 'win32')), 'powershell');
    assert.equal(chooseExecutor({}, loadConfig(none, 'linux')), 'node');
    assert.equal(chooseExecutor({}, { ssh: { executor: 'node' } }), 'node');
    assert.equal(chooseExecutor({}, { ssh: { executor: 'powershell' } }), 'powershell');
    console.log('OK ejecutor: verificación con runQuery (Node) o .ps1, fallos con la misma forma.');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
