'use strict';
const fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os'),
  assert = require('node:assert/strict');
const { mergePartial } = require('./partial-snapshot.cjs'),
  { createStore } = require('./state.cjs'),
  { createTriage } = require('./triage.cjs'),
  { createVerifier } = require('./verification.cjs');
async function main() {
  const before = {
    alias: 'DemoWeb1',
    hostname: 'test-host',
    ip: '203.0.113.10',
    account: 'inventario_ro',
    os: 'AlmaLinux 8.10',
    checkedAt: '2026-11-23T10:00:00Z',
    packages: [
      { name: 'sw-nginx', version: '1', architecture: 'x86_64' },
      { name: 'mysql', version: '5', architecture: 'x86_64' },
    ],
    activeServices: [],
    disks: [{ percent: 80 }],
    sshConfigPartial: 'Preservar',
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
  const fresh = mergePartial(raw, before, ['nginx']);
  assert.equal(fresh.checkedAt, before.checkedAt);
  assert.equal(fresh.componentCheckedAt.nginx, raw.checkedAt);
  assert.deepEqual(fresh.disks, before.disks);
  assert.equal(fresh.sshConfigPartial, before.sshConfigPartial);
  assert.equal(fresh.packages.find((p) => p.name === 'mysql').version, '5');
  assert.equal(fresh.packages.find((p) => p.name === 'sw-nginx').version, '2');
  assert.throws(() => mergePartial({ ...raw, profiles: ['php'] }, before, ['nginx']));
  assert.throws(() =>
    mergePartial({ ...raw, body: body.replace('sw-nginx\t2', 'openssh-server\t2') }, before, ['nginx']),
  );
  assert.throws(() => mergePartial({ ...raw, body: body.replace('=== FIN ===', '') }, before, ['nginx']));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-partial-')),
    store = createStore(path.join(dir, 'state.json'));
  try {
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
    const id = store.read().state.news[0].id,
      calls = [];
    const verifier = createVerifier(store, triage, {
      exec: async (cmd, args) => {
        calls.push(args);
        return { stdout: JSON.stringify(raw) };
      },
    });
    assert.throws(() => verifier.start(id, undefined, 'other'));
    verifier.start(id);
    for (let i = 0; i < 30 && verifier.status().active; i++) await new Promise((r) => setTimeout(r, 10));
    const s = store.read().state;
    assert.equal(s.verificationJobs.at(-1).reviewType, 'partial');
    assert.equal(s.verificationJobs.at(-1).status, 'completed');
    assert.equal(s.securityInventory.DemoWeb1.checkedAt, before.checkedAt);
    assert.equal(s.news[0].comparison.matches[0].partialCheckedAt, raw.checkedAt);
    assert.equal(s.news[0].comparison.matches[0].inventoryAt, before.checkedAt);
    assert.ok(calls[0].includes('-Profiles'));
    assert.equal(calls[0][calls[0].indexOf('-Profiles') + 1], 'nginx');
    assert.equal(s.verificationJobs.at(-1).results[0].changes.length, 1);
    assert.match(s.news[0].events.at(-1).summary, /parcial/);
    const script = fs.readFileSync(path.join(__dirname, 'verify-readonly.ps1'), 'utf8');
    const partial = script.slice(
      script.indexOf("if($Mode -eq 'partial')"),
      script.indexOf('$start=[Diagnostics.'),
    );
    assert.ok(!partial.includes('df -P'));
    assert.ok(!partial.includes('ss -lntup'));
    assert.ok(!partial.includes('systemctl --failed'));
    assert.ok(partial.includes('$packagePatterns.ContainsKey'));
    console.log(
      'OK parciales: consultas acotadas, perfiles fijos, fechas separadas, datos ajenos preservados, cambios y recontraste sin SSH real.',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
