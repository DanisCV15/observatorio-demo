'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  { assess, createTriage } = require('./triage.cjs'),
  { createStore } = require('./state.cjs');
const plesk = {
  alias: 'PleskHost',
  os: 'AlmaLinux 9.9',
  checkedAt: '2026-11-23T10:00:00Z',
  packages: [
    { name: 'psa', version: '18.0.82-2+p18.0.82.4' },
    { name: 'sw-nginx', version: '1.30.7-2+p18.0.82.4' },
    { name: 'kernel', version: '5.14.0-test' },
    { name: 'plesk-php74', version: '7.4.33-provider' },
  ],
  panel: [],
};
const cpanel = {
  ...plesk,
  alias: 'CpanelHost',
  panel: ['11.138.0.28'],
  packages: [
    { name: 'cpanel-core', version: '11.138.0.28' },
    { name: 'ea-nginx', version: '1.31.9' },
    { name: 'kernel', version: '5.14.0-test' },
  ],
};
const assets = [plesk, cpanel];
for (const title of [
  'Palo Alto PAN-OS: Linux kernel Fragnesia CVE-2026-46300',
  'FortiGate uses NGINX and PHP CVE-2026-12345',
  'Apache Roller vulnerability',
  'Linux kernel security update',
  'PHP vulnerability announcement',
]) {
  const c = assess({ title, url: 'https://example.org/news', excerpt: '', cves: [] }, assets);
  assert.equal(c.association, 'possible', title);
  assert.equal(c.matches.length, 0, title);
  assert.equal(c.status, 'possible_relation');
  assert.ok(!JSON.stringify(c.possibleRelations).includes('PleskHost'));
}
const official = {
  title: 'Plesk NGINX security update',
  url: 'https://support.plesk.com/hc/en-us/articles/45139407796119',
  cves: [],
};
const confirmed = assess(official, assets);
assert.equal(confirmed.association, 'confirmed');
assert.deepEqual(
  confirmed.matches.map((m) => m.alias),
  ['PleskHost'],
);
assert.ok(!confirmed.matches[0].products.includes('Linux'));
const panelOnly = { ...plesk, packages: plesk.packages.filter((p) => p.name === 'psa') };
assert.equal(assess(official, [panelOnly]).association, 'possible', 'Plesk sin NGINX no acredita componente');
const upload = {
    title: 'Upload2Shell in Roundcube shipped with Plesk for Linux',
    url: 'https://support.plesk.com/hc/en-us/articles/45221939870871',
    cves: [],
  },
  roundcube = { name: 'plesk-roundcube', version: '1.6.21-provider' },
  ghostscript = { name: 'ghostscript', version: '10.08.0-provider' };
for (const extra of [[], [roundcube], [ghostscript]])
  assert.equal(
    assess(upload, [{ ...panelOnly, packages: [...panelOnly.packages, ...extra] }]).association,
    'possible',
    'La cadena exige acreditar los componentes de Roundcube y Ghostscript',
  );
const complete = assess(upload, [
  { ...panelOnly, packages: [...panelOnly.packages, roundcube, ghostscript] },
]);
assert.equal(complete.association, 'confirmed');
assert.ok(complete.matches[0].associationEvidence.components.some((c) => c.component === 'Ghostscript'));
const rc = {
  title: 'Roundcube in Plesk vulnerability',
  url: 'https://support.plesk.com/hc/en-us/articles/44377842609303',
  cves: [],
};
const mixed = assess(rc, [
  { ...panelOnly, alias: 'missing' },
  { ...panelOnly, alias: 'installed', packages: [...panelOnly.packages, roundcube] },
]);
assert.deepEqual(
  mixed.matches.map((m) => m.alias),
  ['installed'],
);
assert.ok(mixed.componentPossibilities.length);
assert.equal(assess(rc, [panelOnly]).association, 'possible');
const extension = {
  title: 'Site Import vulnerability in Plesk',
  url: 'https://support.plesk.com/hc/en-us/articles/43641151026583',
  cves: [],
};
assert.equal(assess(extension, [plesk]).association, 'possible');
assert.equal(
  assess(extension, [{ ...plesk, extensionEvidence: { 'Site Import': { version: '1.12.2' } } }]).association,
  'confirmed',
);
const php = {
  title: 'Plesk PHP security release',
  url: 'https://support.plesk.com/hc/en-us/articles/45146523211671',
  cves: [],
};
assert.equal(assess(php, [panelOnly]).association, 'possible');
assert.equal(assess(php, [plesk]).association, 'confirmed');
const toolkit = {
  title: 'WP Toolkit proxy vulnerability in cPanel',
  url: 'https://support.cpanel.net/hc/en-us/articles/45133380394135',
  cves: [],
};
assert.equal(assess(toolkit, [cpanel]).association, 'possible');
assert.equal(
  assess(toolkit, [
    { ...cpanel, packages: [...cpanel.packages, { name: 'wp-toolkit-cpanel', version: '6.11.5' }] },
  ]).association,
  'confirmed',
);
const core = {
  title: 'Plesk Backup Manager vulnerability',
  url: 'https://support.plesk.com/hc/en-us/articles/43248932867351',
  cves: [],
};
assert.equal(
  assess(core, [panelOnly]).association,
  'confirmed',
  'Una función integrada se acredita con el núcleo que la contiene',
);
const rule = {
  id: 'kernel-rule',
  product: 'Linux',
  package: 'kernel',
  os: plesk.os,
  cve: 'CVE-2026-46300',
  affectedVersions: ['5.14.0-test'],
  fixedVersions: ['5.14.0-fixed'],
  conditions: [],
  source: 'https://vendor.example/advisory',
  checked: '2026-11-25',
};
const linux = { title: 'Linux kernel CVE-2026-46300', url: 'https://example.org/kernel', cves: [rule.cve] };
assert.equal(assess(linux, [plesk], [rule]).association, 'confirmed');
assert.equal(assess(linux, [{ ...plesk, os: 'Debian 11' }], [rule]).matches.length, 0);
assert.equal(
  assess(linux, [{ ...plesk, packages: [{ name: 'linux-image', version: '5.14.0-test' }] }], [rule]).matches
    .length,
  0,
);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'association-'));
try {
  const store = createStore(path.join(dir, 'state.json')),
    triage = createTriage(store, { inventoryProvider: () => assets });
  store.update((s) => {
    s.news = [
      {
        id: 'old-case',
        title: 'Palo Alto Linux kernel',
        url: 'https://example.org/old',
        firstSeen: '2026-11-20T10:00:00Z',
        firstMatchedAt: '2026-11-24T10:00:00Z',
        retainedForMatch: true,
        events: [],
        cves: [],
      },
    ];
    s.consultations = [];
  });
  triage.run();
  const old = store.read().state.news[0];
  assert.equal(old.comparison.association, 'possible');
  assert.equal(old.comparison.matches.length, 0);
  assert.equal(old.firstSeen, '2026-11-20T10:00:00Z');
  triage.ingest(
    { id: 'test', url: 'https://example.org' },
    [{ title: 'New generic PHP vulnerability', url: 'https://example.org/new' }],
    new Date().toISOString(),
    'Test',
  );
  assert.equal(store.read().state.news.length, 1, 'Las nuevas sospechas no crean histórico persistente');
  assert.ok(triage.listing().items.some((n) => n.url.endsWith('/new')));
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(
  'OK relaciones: menciones sin servidores, criterios por proveedor/SO/paquete, migración sin borrar historial y retención selectiva. Sin SSH.',
);
