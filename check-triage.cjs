'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { createStore } = require('./state.cjs'),
  { createTriage, assess, validRule, baselinePath } = require('./triage.cjs'),
  { createVerifier } = require('./verification.cjs'),
  { createServer } = require('./preview.cjs');
async function main() {
  {
    // Rutas relativas a workspaceRoot; sin él, la raíz de siempre (dos niveles sobre la app).
    const tmpRoot = path.join(os.tmpdir(), 'observatorio-ws-ficticio');
    assert.equal(
      baselinePath({ workspaceRoot: tmpRoot, inventoryBaseline: 'datos/inv.json' }),
      path.join(tmpRoot, 'datos', 'inv.json'),
    );
    assert.equal(
      baselinePath({ inventoryBaseline: 'datos/inv.json' }),
      path.resolve(__dirname, '../..', 'datos/inv.json'),
    );
    assert.equal(
      baselinePath({}),
      path.resolve(__dirname, '../..', 'outputs/inventario-seguridad-2026-11-23/inventario-seguridad.json'),
    );
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-triage-')),
    store = createStore(path.join(dir, 'state.json'));
  const asset = {
    alias: 'DemoWeb1',
    ip: '203.0.113.10',
    account: 'inventario_ro',
    hostname: 'host-test',
    os: 'AlmaLinux 8.10',
    checkedAt: '2026-11-23T12:00:00Z',
    packages: [{ name: 'sw-nginx', version: '1.0-provider.1', architecture: 'x86_64' }],
    limitations: [],
  };
  const provider = (s) => [{ ...asset, ...s.securityInventory?.DemoWeb1 }];
  let time = '2026-11-24T12:00:00Z';
  const triage = createTriage(store, { inventoryProvider: provider, now: () => new Date(time) });
  const source = { id: 's', url: 'https://example.org', name: 'Fuente' },
    entry = { title: 'NGINX CVE-2026-12345', url: 'https://example.org/nginx', excerpt: 'Aviso público' };
  const rule = {
    id: 'r',
    product: 'NGINX',
    package: 'sw-nginx',
    os: asset.os,
    cve: 'CVE-2026-12345',
    affectedVersions: ['1.0-provider.1'],
    fixedVersions: ['1.0-provider.2'],
    conditions: ['HTTP/2 habilitado'],
    source: 'https://example.org/advisory',
    checked: '2026-11-24',
  };
  try {
    store.update((s) => {
      s.news = [];
      s.consultations = [];
      s.assessmentRules = [rule];
    });
    triage.ingest(
      source,
      [
        entry,
        { title: 'FortiGate VPN credentials', url: 'https://example.org/fortigate' },
        { title: 'Unrelated weather', url: 'https://example.org/other' },
      ],
      time,
      'Test',
    );
    assert.equal(store.read().state.news.length, 1, 'Solo coincidencias al disco');
    assert.equal(triage.listing().items.length, 3);
    assert.equal(triage.listing().history[0].comparison.status, 'match');
    assert.ok(
      triage
        .listing()
        .items.find((n) => n.url.endsWith('/fortigate'))
        .comparison.missing.some((x) => x.includes('no hay inventario')),
    );
    triage.run();
    assert.equal(store.read().state.news[0].events.length, 1, 'Repetir no añade hitos');
    const restart = createTriage(store, { inventoryProvider: provider });
    restart.run();
    assert.equal(restart.listing().items.length, 1, 'Temporales no sobreviven reinicio');
    assert.equal(validRule(rule), true);
    assert.equal(validRule({ ...rule, fixedVersions: ['1.0-provider.1'] }), false);
    store.update((s) => (s.assessmentRules = [rule]));
    triage.run();
    assert.equal(
      store.read().state.news[0].comparison.status,
      'match',
      'No se omiten condiciones de afectación',
    );
    store.update((s) => (s.assessmentRules = [{ ...rule, conditions: [] }]));
    triage.run();
    assert.equal(store.read().state.news[0].comparison.status, 'affected');
    const wrong = assess({ ...entry, cves: [rule.cve] }, [{ ...asset, os: 'Debian 11' }], [rule]);
    assert.notEqual(wrong.status, 'affected', 'Distribución distinta no comparte regla');
    const fixed = { ...asset, packages: [{ ...asset.packages[0], version: '1.0-provider.2' }] };
    assert.notEqual(
      assess({ ...entry, cves: [rule.cve, 'CVE-2026-99999'] }, [fixed], [rule]).status,
      'patch_installed',
      'Un CVE sin regla impide dar por cubierto todo el aviso',
    );
    assert.notEqual(
      assess(
        { ...entry, cves: [rule.cve] },
        [
          {
            ...fixed,
            packages: [...fixed.packages, { name: 'nginx-other', version: 'old', architecture: 'x86_64' }],
          },
        ],
        [rule],
      ).status,
      'patch_installed',
      'No se omiten otras instalaciones/componentes',
    );
    const calls = [],
      body =
        '=== IDENTIDAD ===\n2026-11-24T13:00:00Z\nuid=1000(inventario_ro) gid=1000(inventario_ro)\nhost-test\n6.0\nPRETTY_NAME="AlmaLinux 8.10"\n=== PAQUETES SEGURIDAD ===\nsw-nginx\t1.0-provider.2\tx86_64\tinstalled\n=== COMPONENTES PANEL ===\n=== FIN ===\n';
    const verifier = createVerifier(store, triage, {
      exec: async (command, args) => {
        calls.push([command, args]);
        return {
          stdout: JSON.stringify({
            alias: 'DemoWeb1',
            checkedAt: '2026-11-24T13:00:00Z',
            body,
            limited: true,
          }),
        };
      },
    });
    assert.throws(() => verifier.start('https://evil.example/; rm -rf /'));
    const id = store.read().state.news[0].id;
    verifier.start(id, undefined, 'full');
    assert.throws(() => verifier.start(id), 'Una sola tanda global');
    for (let i = 0; i < 30 && verifier.status().active; i++) await new Promise((r) => setTimeout(r, 10));
    const saved = store.read().state;
    assert.equal(saved.verificationJobs.at(-1).status, 'completed');
    assert.equal(saved.verificationJobs.at(-1).results[0].changes[0].current, '1.0-provider.2');
    assert.equal(
      saved.news[0].comparison.status,
      'patch_installed',
      'Paquete corregido no acredita resolución',
    );
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0][1].slice(-2), ['-Alias', 'DemoWeb1']);
    assert.ok(!calls[0][1].join(' ').includes(entry.title), 'Ningún texto de noticias entra en SSH');
    time = '2026-11-28T12:00:00Z';
    triage.run();
    assert.equal(triage.listing().items.length, 1, 'Caducan temporales en memoria');
    store.update((s) => {
      delete s.securityInventory;
    });
    const group = [
      asset,
      ...['Fae', 'DemoSrv10', 'DemoSrv11'].map((alias, i) => ({
        ...asset,
        alias,
        ip: '203.0.113.' + (10 + i),
      })),
      { ...asset, alias: 'LOCAL', ip: '192.168.0.50' },
    ];
    const batch = createTriage(store, { inventoryProvider: () => group });
    batch.run();
    let concurrent = 0,
      peak = 0;
    const v2 = createVerifier(store, batch, {
      exec: async (cmd, args) => {
        concurrent++;
        peak = Math.max(peak, concurrent);
        await new Promise((r) => setTimeout(r, 25));
        concurrent--;
        const alias = args.at(-1);
        if (alias === 'DemoSrv11') throw Error('No access');
        return { stdout: JSON.stringify({ alias, checkedAt: '2026-11-24T14:00:00Z', body, limited: false }) };
      },
    });
    v2.start(id, undefined, 'full');
    for (let i = 0; i < 50 && v2.status().active; i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(peak, 3, 'Máximo real de tres procesos de lectura');
    assert.equal(store.read().state.verificationJobs.at(-1).status, 'partial');
    assert.ok(!store.read().state.verificationJobs.at(-1).targets.includes('LOCAL'), 'Local excluido');
    assert.equal(
      store
        .read()
        .state.verificationJobs.at(-1)
        .results.filter((r) => !r.ok).length,
      1,
    );
    const server = createServer(path.join(dir, 'api.json'), {
      triageOptions: { inventoryProvider: provider },
      collectorOptions: { fetcher: async () => ({ status: 403 }) },
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const selectedCalls = [],
      selectionVerifier = createVerifier(store, batch, {
        exec: async (cmd, args) => {
          selectedCalls.push(args.at(-1));
          throw Error('Simulated access failure');
        },
      });
    assert.throws(() => selectionVerifier.start(null, []));
    assert.throws(() => selectionVerifier.start(null, ['LOCAL']));
    assert.throws(() => selectionVerifier.start(null, ['unknown']));
    selectionVerifier.start(null, ['DemoWeb1', 'DemoSrv10']);
    for (let i = 0; i < 30 && selectionVerifier.status().active; i++)
      await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(selectedCalls.sort(), ['DemoSrv10', 'DemoWeb1']);
    assert.equal(store.read().state.verificationJobs.at(-1).scope, 'selection');
    // 17 servidores ficticios (antes se leía el inventario real, fuera de la app).
    const roster = Array.from({ length: 17 }, (_, i) => ({
      alias: 'DemoLote' + (i + 1),
      ip: '203.0.113.' + (100 + i),
      sshPort: 22,
      account: 'inventario_ro',
      os: 'AlmaLinux 9.4',
      packages: [],
    }));
    const allTriage = createTriage(store, { inventoryProvider: () => roster });
    let allCalls = 0;
    const allVerifier = createVerifier(store, allTriage, {
      exec: async () => {
        allCalls++;
        throw Error('Simulated access failure');
      },
    });
    allVerifier.start(
      null,
      roster.map((a) => a.alias),
    );
    for (let i = 0; i < 60 && allVerifier.status().active; i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(allCalls, 17);
    assert.equal(store.read().state.verificationJobs.at(-1).targets.length, 17);
    try {
      assert.equal(
        (await fetch(base + '/api/verification/start', { method: 'POST', body: '{}' })).status,
        403,
      );
      const headers = { 'Content-Type': 'application/json', 'X-Observatorio': 'local' };
      assert.equal(
        (
          await fetch(base + '/api/triage/rules', {
            method: 'POST',
            headers,
            body: JSON.stringify({ rules: [{ command: 'touch x' }] }),
          })
        ).status,
        400,
      );
      assert.equal(
        (await fetch(base + '/api/triage/run', { method: 'POST', headers, body: '{}' })).status,
        200,
      );
      assert.equal((await fetch(base + '/api/triage')).status, 200);
      assert.equal((await fetch(base + '/api/inventory')).status, 200);
      const r = server.observatorio.store.read();
      r.state.securityInventory = { DemoWeb1: { ip: '127.0.0.1' } };
      r.state.news = [{ id: 'fake', title: 'Fake' }];
      assert.equal(
        (await fetch(base + '/api/state', { method: 'POST', headers, body: JSON.stringify(r) })).status,
        200,
      );
      assert.equal(
        server.observatorio.store.read().state.securityInventory,
        undefined,
        'El navegador no cambia destinos/snapshots',
      );
      assert.equal(
        server.observatorio.store.read().state.news.length,
        0,
        'El navegador no fabrica histórico',
      );
    } finally {
      await new Promise((r) => server.close(r));
    }
    console.log(
      'OK contraste: retención selectiva, caducidad, fechas, reglas exactas, condiciones, cambios, fallo seguro, exclusión local y revisión SSH simulada sin conexiones reales.',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
