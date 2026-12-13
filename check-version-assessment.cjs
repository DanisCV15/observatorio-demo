'use strict';
const assert = require('node:assert/strict'),
  { evaluate, review } = require('./version-assessment.cjs'),
  { specification } = require('./advisory-catalog.cjs');
const base = {
  alias: 'a',
  os: 'AlmaLinux 9.9',
  checkedAt: '2026-11-23T10:00:00Z',
  panel: ['11.138.0.28'],
  packages: [],
};
let spec = { kind: 'cpanel', fixed: { 138: '11.138.0.28' }, source: 'https://support.cpanel.net/example' };
assert.equal(evaluate(base, spec)[0].status, 'resolved');
assert.equal(evaluate({ ...base, panel: ['11.138.0.27'] }, spec)[0].status, 'affected');
const plesk = {
  ...base,
  panel: ['18.0.82'],
  packages: [
    { name: 'psa', version: '18.0.82-2.redhat.9+p18.0.82.4+t261119.0511' },
    { name: 'sw-nginx', version: '1.30.7-2.redhat.9+p18.0.82.4+t261119.0511' },
    { name: 'sw-cp-server', version: '2.14.19-2.redhat.9+p18.0.82.4+t261119.0511' },
  ],
};
assert.equal(evaluate(plesk, spec)[0].status, 'not_applicable', 'No se aplican versiones cPanel a Plesk');
spec = { kind: 'nginx', source: 'https://nginx.org/en/security_advisories.html' };
assert.ok(
  evaluate(plesk, spec).every((c) => c.status === 'resolved'),
  'Panel NGINX comparado por build del proveedor',
);
assert.equal(
  evaluate(
    {
      ...plesk,
      packages: plesk.packages.map((p) =>
        p.name === 'sw-cp-server' ? { ...p, version: p.version.replace('82.4', '82.3') } : p,
      ),
    },
    spec,
  ).at(-1).status,
  'affected',
  'No se omite el servidor NGINX del panel',
);
assert.equal(
  evaluate(plesk, {
    kind: 'extension',
    vendor: 'plesk',
    source: 'https://support.plesk.com/example',
    components: [['Site Import', '1.13.2']],
  }).at(-1).status,
  'needs_info',
  'Panel nuevo no confirma extensiones',
);
const ubuntu = {
  ...base,
  os: 'Ubuntu 24.04.5 LTS',
  panel: [],
  packages: [{ name: 'apache2', version: '2.4.58-1ubuntu8.19' }],
};
assert.equal(evaluate(ubuntu, { kind: 'apache', source: 'https://httpd.apache.org/' })[0].status, 'resolved');
assert.equal(
  evaluate(
    { ...ubuntu, packages: [{ name: 'apache2', version: '2.4.58-1ubuntu8.18' }] },
    { kind: 'apache' },
  )[0].status,
  'affected',
  'Se compara revisión de Ubuntu, no solo upstream',
);
assert.equal(
  evaluate(
    {
      ...base,
      os: 'AlmaLinux 9.9',
      panel: [],
      packages: [{ name: 'mod_http2', version: '2.0.26-7.el9_9.1' }],
    },
    { kind: 'apache' },
  )[0].status,
  'resolved',
);
// Una pre-release del número corregido no cuenta como corregida (falso «resolved»).
const eaNginx = (version) =>
  evaluate({ ...base, packages: [{ name: 'ea-nginx', version }] }, { kind: 'nginx' })[0].status;
assert.equal(eaNginx('1.31.9-1.1.1.cpanel'), 'resolved');
assert.equal(eaNginx('1.31.9~rc1-1.cpanel'), 'affected', 'pre-release con ~');
assert.equal(eaNginx('1.31.9-rc1'), 'affected', 'pre-release upstream');
assert.equal(eaNginx('1.31.10~rc1-1'), 'resolved', 'pre-release de una versión posterior');
assert.equal(evaluate(plesk, { kind: 'windows' })[0].status, 'not_applicable');
const upload = evaluate(
  { ...plesk, packages: [...plesk.packages, { name: 'plesk-roundcube', version: '1.6.21-provider' }] },
  { kind: 'upload', roundcube: '1.6.20', missing: 'Falta Ghostscript' },
);
assert.equal(upload[0].status, 'resolved');
assert.equal(upload.at(-1).status, 'needs_info', 'Roundcube no acredita Ghostscript');
assert.equal(
  specification({ url: 'https://evil.example/articles/45146523211671', cves: [] }),
  null,
  'No se acepta un ID de fabricante en otro dominio',
);
const unrelated = review({ url: 'https://example.org/palo-alto-confirms-nginx', cves: [] }, [plesk]);
assert.equal(unrelated.status, 'needs_info', 'Sin inventario de PAN-OS no se declara parcheado');
// Repaso opcional con las noticias guardadas en data/state.json (solo en el equipo con datos reales;
// en un clon del repositorio no existe y se omite). Con OBSERVATORIO_SKIP_REAL_DATA=1 (lo pone
// deploy/actualizar.sh en el servidor) tampoco se leen los datos reales del servicio.
const fs = require('node:fs'),
  stateFile = require('node:path').join(__dirname, 'data/state.json');
let total = 0;
if (process.env.OBSERVATORIO_SKIP_REAL_DATA === '1')
  console.log('AVISO versiones: OBSERVATORIO_SKIP_REAL_DATA=1; se omite el repaso con data/state.json real.');
else if (fs.existsSync(stateFile)) {
  const s = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  const { inventory, assess } = require('./triage.cjs'),
    assets = inventory(s.state);
  for (const n of s.state.news) {
    const c = assess(n, assets);
    assert.ok(c.association, 'Falta separar relación ' + n.title);
    if (c.versionReview) {
      assert.ok(c.versionReview.results.every((r) => c.matches.some((m) => m.alias === r.alias)));
      assert.ok(c.versionReview.sources.every((u) => u.startsWith('https://')));
    }
    if (c.association !== 'confirmed') assert.equal(c.matches.length, 0);
    total++;
  }
} else console.log('Sin data/state.json: se omite el repaso con noticias guardadas.');
console.log(
  'OK versiones: ' +
    total +
    ' noticias clasificadas, límites de proveedor, backports, panel/sitios, componentes ausentes y datos insuficientes. Sin SSH ni cambios de servidores.',
);
