'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os'),
  assert = require('node:assert/strict'),
  { createStore } = require('./state.cjs'),
  { createTriage } = require('./triage.cjs'),
  { createVerifier } = require('./verification.cjs'),
  { definitions, queryFor, mergeSpecific, capability } = require('./targeted-lookups.cjs');
async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-specific-')),
    store = createStore(path.join(dir, 'state.json'));
  const before = {
    alias: 'DemoWeb1',
    hostname: 'test-host',
    ip: '203.0.113.10',
    account: 'inventario_ro',
    os: 'AlmaLinux 9.9',
    checkedAt: '2026-11-23T10:00:00Z',
    packages: [
      { name: 'psa', version: '18.0.82-2.redhat.9+p18.0.82.4+t261119.0511', architecture: 'x86_64' },
    ],
    panel: ['18.0.82'],
    extensionEvidence: {
      'Site Import': { present: true, origin: 'Test: presencia del componente, versión pendiente' },
    },
    disks: [{ percent: 40 }],
    limitations: [],
  };
  const head =
    '=== IDENTIDAD ===\n2026-11-24T15:00:00Z\nuid=1000(inventario_ro) gid=1000(inventario_ro)\ntest-host\n6.1\nPRETTY_NAME="AlmaLinux 9.9"\n=== BUSQUEDA CONCRETA ===\n';
  let raw = {
    alias: 'DemoWeb1',
    mode: 'specific',
    lookup: 'site-import',
    checkedAt: '2026-11-24T15:00:00Z',
    body: head + 'status=found\nid=site-import\nversion=1.12.2\nrelease=1\n=== FIN ===\n',
  };
  try {
    for (const id of Object.keys(definitions)) {
      const q = queryFor(id);
      assert.equal(q.charCodeAt(9), 110, 'Escape de salto correcto');
      assert.ok(q.includes('=== FIN ==='));
      assert.ok(!/sudo|restart|dnf |yum |apt-get|curl |wget |plesk bin/.test(q));
      assert.equal(fs.readFileSync(path.join(__dirname, 'lookup-queries', id + '.sh'), 'utf8'), q);
    }
    assert.throws(() => queryFor('../../creds'));
    assert.equal(capability({ status: 'needs_info', component: 'plesk-php80' }).id, 'php-80');
    assert.equal(capability({ status: 'needs_info', component: 'Alcance pendiente' }).id, null);
    const merged = mergeSpecific(raw, before, 'site-import');
    assert.equal(merged.fresh.checkedAt, before.checkedAt);
    assert.deepEqual(merged.fresh.disks, before.disks);
    assert.equal(merged.fresh.extensionEvidence['Site Import'].version, '1.12.2');
    assert.throws(() => mergeSpecific({ ...raw, lookup: 'ruby-extension' }, before, 'site-import'));
    assert.throws(() =>
      mergeSpecific({ ...raw, body: raw.body.replace('test-host', 'other-host') }, before, 'site-import'),
    );
    const packageBefore = {
      ...before,
      packages: [...before.packages, { name: 'ghostscript', version: '9.54.0-1', architecture: 'x86_64' }],
    };
    const absentPackages = mergeSpecific(
      {
        ...raw,
        lookup: 'ghostscript',
        body: head + 'status=found\n=== PAQUETES CONCRETOS ===\n=== FIN ===\n',
      },
      packageBefore,
      'ghostscript',
    );
    assert.equal(absentPackages.found, false);
    assert.deepEqual(
      absentPackages.fresh.packages,
      packageBefore.packages,
      'Sin datos no se borra la evidencia anterior ni se acredita ausencia',
    );
    store.update((s) => {
      s.news = [];
      s.consultations = [];
    });
    const triage = createTriage(store, {
      inventoryProvider: (s) => [{ ...before, ...s.securityInventory?.DemoWeb1 }],
    });
    triage.ingest(
      { id: 's', url: 'https://support.plesk.com' },
      [
        {
          title: 'Plesk Site Import CVE-2026-87898',
          url: 'https://support.plesk.com/hc/en-us/articles/43641151026583-test',
        },
      ],
      raw.checkedAt,
      'Test',
    );
    const newsId = store.read().state.news[0].id;
    const calls = [],
      verifier = createVerifier(store, triage, {
        exec: async (cmd, args) => {
          calls.push(args);
          return { stdout: JSON.stringify(raw) };
        },
      });
    assert.throws(() =>
      verifier.start(newsId, ['DemoWeb1'], 'specific', { component: 'Site Import; curl evil' }),
    );
    assert.throws(() => verifier.start(newsId, ['LOCAL'], 'specific', { component: 'Site Import' }));
    verifier.start(newsId, ['DemoWeb1'], 'specific', { component: 'Site Import' });
    assert.throws(() => verifier.start(newsId, ['DemoWeb1'], 'full'));
    for (let i = 0; i < 40 && verifier.status().active; i++) await new Promise((r) => setTimeout(r, 10));
    let s = store.read().state;
    assert.equal(s.verificationJobs.at(-1).reviewType, 'specific');
    assert.equal(s.verificationJobs.at(-1).status, 'completed');
    assert.equal(s.securityInventory.DemoWeb1.checkedAt, before.checkedAt);
    assert.equal(s.news[0].comparison.status, 'resolved');
    assert.equal(calls[0][calls[0].indexOf('-Lookup') + 1], 'site-import');
    assert.ok(!calls[0].join(' ').includes('curl evil'));
    assert.throws(
      () => verifier.start(newsId, ['DemoWeb1'], 'specific', { component: 'Site Import' }),
      'Dato ya completado no dispara otra búsqueda',
    );
    store.update((s) => {
      s.securityInventory.DemoWeb1.extensionEvidence = { 'Site Import': { present: true } };
    });
    triage.run();
    raw = { ...raw, body: head + 'status=parser_missing\n=== FIN ===\n' };
    verifier.start(newsId, ['DemoWeb1'], 'specific', { component: 'Site Import' });
    for (let i = 0; i < 40 && verifier.status().active; i++) await new Promise((r) => setTimeout(r, 10));
    s = store.read().state;
    assert.equal(s.verificationJobs.at(-1).status, 'needs_info');
    assert.equal(s.news[0].comparison.status, 'needs_info');
    assert.equal(
      s.securityInventory.DemoWeb1.extensionEvidence['Site Import'].present,
      true,
      'Falta parser conserva la presencia previamente documentada',
    );
    console.log(
      'OK búsquedas concretas: comando fijo, dato y servidor validados, fechas preservadas, recontraste y errores de permisos/parser seguros. Simulación, sin SSH real.',
    );
    const batchAliases = ['DemoWeb1', 'DemoWeb2', 'DemoBD', 'Fae', 'DemoSrv12'],
      batchAssets = batchAliases.map((alias) => ({ ...before, alias }));
    store.update((s) => {
      s.news = [
        {
          id: 'batch-case',
          retainedForMatch: true,
          events: [],
          comparison: {
            status: 'needs_info',
            matches: batchAliases.map((alias) => ({ alias })),
            versionReview: {
              results: batchAliases.map((alias) => ({
                alias,
                checks: [{ component: 'Site Import', status: 'needs_info' }],
              })),
            },
          },
        },
      ];
      s.securityInventory = {};
    });
    let concurrent = 0,
      maximum = 0;
    const batchVerifier = createVerifier(
      store,
      { run() {}, inventory: () => batchAssets },
      {
        exec: async (cmd, args) => {
          concurrent++;
          maximum = Math.max(maximum, concurrent);
          await new Promise((r) => setTimeout(r, 15));
          concurrent--;
          const alias = args.at(-1);
          if (alias === 'Fae') throw Error('Simulated access failure');
          return {
            stdout: JSON.stringify({
              ...raw,
              alias,
              body:
                head +
                (alias === 'DemoSrv12'
                  ? 'status=parser_missing\n'
                  : 'status=found\nid=site-import\nversion=1.12.2\nrelease=1\n') +
                '=== FIN ===\n',
            }),
          };
        },
      },
    );
    store.update((s) => (s.news[0].comparison.versionReview.results[4].checks[0].status = 'resolved'));
    assert.throws(() =>
      batchVerifier.start('batch-case', batchAliases, 'specific', { component: 'Site Import' }),
    );
    assert.equal(batchVerifier.status().active, null, 'Se valida todo el lote antes de conectar');
    store.update((s) => (s.news[0].comparison.versionReview.results[4].checks[0].status = 'needs_info'));
    batchVerifier.start('batch-case', batchAliases, 'specific', { component: 'Site Import' });
    assert.throws(() => batchVerifier.start('batch-case', ['DemoWeb1'], 'full'));
    for (let i = 0; i < 100 && batchVerifier.status().active; i++)
      await new Promise((r) => setTimeout(r, 10));
    const batchState = store.read().state,
      batchJob = batchState.verificationJobs.at(-1);
    assert.equal(batchJob.results.length, 5);
    assert.equal(batchJob.results.filter((r) => r.ok && r.found).length, 3);
    assert.equal(batchJob.results.filter((r) => !r.ok).length, 1);
    assert.equal(batchJob.results.filter((r) => r.found === false).length, 1);
    assert.equal(maximum, 3);
    assert.equal(batchJob.status, 'partial');
    assert.equal(batchState.securityInventory.DemoWeb1.checkedAt, before.checkedAt);
    console.log(
      'OK lotes: mismo dato en varios servidores, validación previa de todos, máximo tres conexiones y resultados independientes ante fallos. Sin SSH real.',
    );
    store.update((s) => {
      s.securityInventory = {};
      for (const row of s.news[0].comparison.versionReview.results)
        row.checks = [
          { component: 'Site Import', status: row.alias === 'DemoSrv12' ? 'resolved' : 'needs_info' },
          { component: 'Ruby', status: 'needs_info' },
        ];
    });
    const multiCalls = [],
      hostConcurrency = new Map();
    let multiConcurrent = 0,
      multiMaximum = 0;
    const multiVerifier = createVerifier(
      store,
      { run() {}, inventory: () => batchAssets },
      {
        exec: async (cmd, args) => {
          const alias = args.at(-1),
            lookup = args[args.indexOf('-Lookup') + 1];
          multiCalls.push([alias, lookup]);
          hostConcurrency.set(alias, (hostConcurrency.get(alias) || 0) + 1);
          assert.equal(hostConcurrency.get(alias), 1, 'Un solo dato por servidor a la vez');
          multiMaximum = Math.max(multiMaximum, ++multiConcurrent);
          await new Promise((r) => setTimeout(r, 15));
          multiConcurrent--;
          hostConcurrency.set(alias, hostConcurrency.get(alias) - 1);
          if (alias === 'Fae' && lookup === 'site-import') throw Error('Simulated failure');
          return {
            stdout: JSON.stringify({
              ...raw,
              alias,
              lookup,
              body:
                head +
                (alias === 'DemoBD' && lookup === 'ruby-extension'
                  ? 'status=parser_missing\n'
                  : 'status=found\nid=' + lookup + '\nversion=2.0.0\nrelease=1\n') +
                '=== FIN ===\n',
            }),
          };
        },
      },
    );
    assert.throws(() => multiVerifier.start('batch-case', batchAliases, 'specific', { components: [] }));
    assert.throws(() =>
      multiVerifier.start('batch-case', batchAliases, 'specific', {
        components: ['Site Import', 'Unapproved command'],
      }),
    );
    assert.equal(multiCalls.length, 0);
    const multiStart = multiVerifier.start('batch-case', batchAliases, 'specific', {
      components: ['Site Import', 'Ruby', 'Ruby'],
    });
    assert.equal(multiStart.totalTasks, 9);
    for (let i = 0; i < 150 && multiVerifier.status().active; i++)
      await new Promise((r) => setTimeout(r, 10));
    const multiState = store.read().state,
      multiJob = multiState.verificationJobs.at(-1);
    assert.equal(multiJob.results.length, 9);
    assert.equal(multiMaximum, 3);
    assert.equal(
      multiCalls.filter(([a, l]) => a === 'DemoSrv12' && l === 'site-import').length,
      0,
      'No se consulta el dato ya resuelto',
    );
    assert.ok(
      multiJob.results.some((r) => r.alias === 'Fae' && r.component === 'Ruby' && r.ok),
      'Continúa tras un fallo en otro dato del mismo servidor',
    );
    assert.ok(multiState.securityInventory.DemoWeb1.extensionEvidence['Site Import']);
    assert.ok(
      multiState.securityInventory.DemoWeb1.extensionEvidence.Ruby,
      'No se pierde el primer dato al guardar el segundo',
    );
    assert.equal(multiState.securityInventory.DemoWeb1.checkedAt, before.checkedAt);
    console.log(
      'OK varios datos: matriz de necesidades por servidor, duplicados eliminados, fallos independientes y evidencias acumuladas sin sobrescrituras. Sin SSH real.',
    );
    store.update((s) => {
      for (const row of s.news[0].comparison.versionReview.results)
        row.checks.push({ component: 'Node.js Toolkit', status: 'needs_info' });
    });
    const priorCalls = multiCalls.length,
      missingOnlyStart = multiVerifier.start('batch-case', ['DemoWeb1', 'DemoBD'], 'specific', {
        components: ['Ruby', 'Node.js Toolkit'],
        missingOnly: true,
      });
    assert.equal(
      missingOnlyStart.totalTasks,
      3,
      'Excluye Ruby ya leído en DemoWeb1 aunque se seleccione otra tecnología',
    );
    for (let i = 0; i < 150 && multiVerifier.status().active; i++)
      await new Promise((r) => setTimeout(r, 10));
    assert.equal(
      multiCalls.slice(priorCalls).some(([a, l]) => a === 'DemoWeb1' && l === 'ruby-extension'),
      false,
    );
    assert.ok(
      multiCalls.slice(priorCalls).some(([a, l]) => a === 'DemoBD' && l === 'ruby-extension'),
      'Reintenta el dato no obtenido',
    );
    console.log(
      'OK solo faltantes: el lote evita volver a consultar datos obtenidos en un servidor que necesita otro componente.',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
