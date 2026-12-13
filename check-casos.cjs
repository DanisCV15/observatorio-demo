'use strict';
// Pruebas de los casos de Prioridades (casos.cjs, casos-historial.cjs y GET /api/casos).
// Datos sintéticos: sin red, sin servidores y sin tocar data/.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildCases, command } = require('./casos.cjs');
const { createCaseHistory } = require('./casos-historial.cjs');

const alma = 'AlmaLinux 9.9 (Chartreuse Bobcat)';
const deb = 'Debian GNU/Linux 11 (bullseye)';
const kernelFinding = (alias, status, extra = {}) => ({
  key: alias + '|kernel',
  alias,
  type: 'package',
  group: alias === 'deb1' ? 'linux' : 'kernel',
  os: alias === 'deb1' ? deb : alma,
  packages:
    alias === 'deb1'
      ? [{ name: 'linux-image-5.10.0-32-amd64', installed: '5.10.223-1', fixed: '5.10.240-1' }]
      : [
          { name: 'kernel-core', installed: '5.14.0-427.22.1.el9_4', fixed: '5.14.0-741.27.1.el9_9' },
          { name: 'kernel-tools', installed: '5.14.0-427.22.1.el9_4', fixed: '5.14.0-741.27.1.el9_9' },
        ],
  advisories: [
    {
      id: 'ALSA-1',
      label: 'important',
      summary: 'kernel',
      fixed: '5.14.0-741.27.1.el9_9',
      published: '2026-11-01',
    },
  ],
  advisoryCount: 1,
  cves: ['CVE-2024-1086', 'CVE-2026-0001'],
  cveCount: 300,
  fixAvailable: true,
  kernel: {
    running: '5.14.0-427.22.1.el9_4.x86_64',
    newest: '5.14.0-427.22.1.el9_4',
    kernelcare: false,
    rebootFixes: false,
  },
  priority: 'crítica',
  score: 120,
  epss: 0.5,
  kev: [{ cve: 'CVE-2024-1086', added: '2024-05-30', ransomware: true }],
  reasons: ['Explotado activamente.'],
  criticality: 'media',
  confirmation: { status, reason: 'motivo ' + status, checkedAt: '2026-11-26T10:00:00Z', packages: [] },
  ...extra,
});

const vulnsResult = {
  generatedAt: '2026-11-26T10:00:00Z',
  coverage: [
    { alias: 'alma1', os: alma },
    { alias: 'alma2', os: alma },
    { alias: 'deb1', os: deb },
    { alias: 'web9', os: alma },
  ],
  findings: [
    kernelFinding('alma1', 'confirmed', {
      confirmation: {
        status: 'confirmed',
        reason: 'Núcleo en uso anterior a la corregida.',
        checkedAt: '2026-11-26T10:00:00Z',
        packages: [
          {
            pkg: '@kernel',
            installed: '5.14.0-427.22.1.el9_4',
            cmp: 'lt',
            fixed: '5.14.0-741.27.1.el9_9',
            verdict: 'lt',
          },
          {
            pkg: 'kernel-tools',
            installed: '5.14.0-741.27.1.el9_9',
            cmp: 'ge',
            fixed: '5.14.0-741.27.1.el9_9',
            verdict: 'ge',
          },
        ],
      },
    }),
    kernelFinding('alma2', 'dismissed', { priority: 'media', score: 50 }),
    kernelFinding('deb1', 'pending', { priority: 'alta', score: 80 }),
    {
      key: 'alma2|openssl',
      alias: 'alma2',
      type: 'package',
      group: 'openssl',
      os: alma,
      packages: [{ name: 'openssl-libs', installed: '3.2.2-6.el9_5', fixed: '3.2.2-7.el9_6' }],
      advisories: [],
      cves: ['CVE-2026-5000'],
      cveCount: 1,
      fixAvailable: true,
      priority: 'alta',
      score: 70,
      reasons: [],
      criticality: 'alta',
      confirmation: { status: 'dismissed', reason: 'Ya actualizado.', checkedAt: '2026-11-26T10:00:00Z' },
    },
    {
      key: 'viejo|eol',
      alias: 'viejo',
      type: 'eol',
      title: 'Sistema operativo sin soporte de seguridad',
      detail: 'CentOS 7 sin soporte.',
      os: 'CentOS Linux 7 (Core)',
      cves: [],
      fixAvailable: false,
      priority: 'crítica',
      score: 95,
      confirmation: {
        status: 'confirmed',
        reason: 'Sistema sin soporte según /etc/os-release del servidor.',
      },
    },
  ],
};

const news = [
  {
    // Comparte CVE con el caso openssl: se une a él y añade web9 como servidor de noticia.
    id: 'news-joined',
    title: 'OpenSSL publica correcciones',
    url: 'https://openssl.example/aviso',
    sourceIds: ['src-1'],
    published: '2026-11-25T00:00:00Z',
    firstSeen: '2026-11-25T08:00:00Z',
    cves: ['CVE-2026-5000'],
    status: 'reviewed',
    analysisIds: ['a1'],
    comparison: {
      association: 'confirmed',
      products: ['OpenSSL'],
      matches: [
        { alias: 'alma2', products: ['OpenSSL'], status: 'affected', missing: [] },
        { alias: 'web9', products: ['OpenSSL'], status: 'affected', missing: [] },
      ],
    },
  },
  {
    // Sin caso OSV: caso propio con prioridad estimada (KEV) y servidores sin confirmar / descartados.
    id: 'news-alone',
    title: 'Fallo explotado en PHP',
    url: 'https://php.example/aviso',
    sourceIds: ['src-2'],
    firstSeen: '2026-11-24T08:00:00Z',
    cves: ['CVE-2026-7777'],
    status: 'pending',
    comparison: {
      association: 'confirmed',
      products: ['PHP'],
      matches: [
        {
          alias: 'alma1',
          products: ['PHP'],
          status: 'needs_info',
          missing: ['Falta la revisión corregida.'],
        },
        { alias: 'alma2', products: ['PHP'], status: 'resolved', missing: [] },
        { alias: 'deb1', products: ['PHP'], status: 'patch_installed', missing: [] },
      ],
    },
  },
  {
    id: 'news-info',
    title: 'Aviso informativo de cPanel',
    url: 'https://cpanel.example/aviso',
    firstSeen: '2026-11-23T08:00:00Z',
    cves: [],
    status: 'pending',
    comparison: { association: 'informational', products: ['cPanel'], matches: [] },
  },
  {
    id: 'news-possible',
    title: 'Mención genérica de Apache',
    url: 'https://apache.example/aviso',
    firstSeen: '2026-11-23T09:00:00Z',
    cves: ['CVE-2026-8888'],
    status: 'pending',
    comparison: { association: 'possible', products: ['Apache HTTP Server'], matches: [] },
  },
];
const intel = { kev: { 'CVE-2026-7777': { added: '2026-11-20', ransomware: false } }, epss: {} };
const sources = [
  { id: 'src-1', name: 'Fuente uno' },
  { id: 'src-2', name: 'Fuente dos' },
];
const consultations = [
  {
    id: 'q1',
    title: 'Consulta OpenSSL',
    newsId: 'news-joined',
    delivery: { status: 'answered', queuedAt: '2026-11-25T09:00:00Z', answeredAt: '2026-11-25T09:05:00Z' },
  },
];
const now = '2026-11-26T12:00:00.000Z';
const built = buildCases({ vulnsResult, news, now, intel, sources, consultations });
const byId = Object.fromEntries(built.cases.map((c) => [c.id, c]));

// Agrupación del núcleo en varios servidores (kernel de AlmaLinux y linux de Debian en un caso).
const kernel = byId['osv:kernel'];
assert.equal(kernel.title, 'Núcleo Linux (kernel)');
assert.deepEqual(
  kernel.servers.map((s) => [s.alias, s.state]),
  [
    ['alma1', 'confirmed'],
    ['deb1', 'pending'],
    ['alma2', 'dismissed'],
  ],
);
assert.equal(kernel.state, 'confirmed');
assert.equal(kernel.priority, 'crítica');
assert.equal(kernel.score, 120);
assert.equal(kernel.priorityEstimated, false);
assert.equal(kernel.cves[0], 'CVE-2024-1086', 'KEV primero');
assert.equal(kernel.cveCount, 300);
assert.deepEqual(kernel.kev, [{ cve: 'CVE-2024-1086', added: '2024-05-30', ransomware: true }]);
assert.equal(kernel.epss, 0.5);
assert.equal(kernel.sources[0].type, 'osv');
assert.equal(kernel.sources[0].advisories[0].id, 'ALSA-1');
// Versión que devolvió el servidor: @kernel cubre kernel-core; kernel-tools tiene su propia fila.
const alma1 = kernel.servers[0];
assert.deepEqual(
  alma1.packages.map((p) => [p.name, p.now, p.verdict]),
  [
    ['kernel-core', '5.14.0-427.22.1.el9_4', 'lt'],
    ['kernel-tools', '5.14.0-741.27.1.el9_9', 'ge'],
  ],
);
assert.equal(alma1.findingKey, 'alma1|kernel');
assert.equal(alma1.checkedAt, '2026-11-26T10:00:00Z');
assert.deepEqual(alma1.kernel, {
  running: '5.14.0-427.22.1.el9_4.x86_64',
  newest: '5.14.0-427.22.1.el9_4',
  kernelcare: false,
  rebootFixes: false,
});
// Acción propuesta del núcleo: actualizar y reiniciar; o solo reiniciar si ya está instalado el corregido.
assert.match(alma1.command, /^dnf upgrade --refresh kernel-core kernel-tools\n# después: reiniciar/);
assert.match(
  kernel.servers[1].command,
  /^apt-get update && apt-get install --only-upgrade linux-image-5\.10\.0-32-amd64\n# después: reiniciar/,
);
assert.equal(
  command({ ...vulnsResult.findings[0], kernel: { rebootFixes: true, newest: '5.14.0-741.27.1.el9_9' } }),
  'Reiniciar en el núcleo ya instalado (5.14.0-741.27.1.el9_9) en una ventana de mantenimiento.',
);
assert.match(byId['osv:eol'].servers[0].command, /Planificar la migración/);
assert.equal(byId['osv:eol'].title, 'Sistema operativo sin soporte');
assert.equal(byId['osv:eol'].state, 'confirmed');

// Dormidos y mitigación.
{
  const sleepEntry = (over = {}) => ({ reason: 'Necesario', until: '2027-03-01T00:00:00Z', mitigation: '', noMigration: false, ...over });
  const eolOnly = { ...vulnsResult, findings: vulnsResult.findings.filter((f) => f.type === 'eol') };
  const slept = buildCases({ vulnsResult: eolOnly, now: '2026-11-27T10:00:00Z', sleeping: new Map([['viejo|eol', sleepEntry()]]) });
  const eol = slept.cases.find((c) => c.id === 'osv:eol');
  assert.equal(eol.state, 'dormant');
  assert.equal(eol.servers[0].sleep.reason, 'Necesario');
  assert.equal(slept.counts['crítica'], 0);
  assert.equal(slept.stateCounts.dormant, 1);

  // Dos servidores con uno dormido: el caso sigue por el despierto.
  const twoEol = {
    ...eolOnly,
    findings: [...eolOnly.findings, { ...eolOnly.findings[0], key: 'viejo2|eol', alias: 'viejo2' }],
  };
  const half = buildCases({ vulnsResult: twoEol, now: '2026-11-27T10:00:00Z', sleeping: new Map([['viejo2|eol', sleepEntry()]]) });
  const eol2 = half.cases.find((c) => c.id === 'osv:eol');
  assert.equal(eol2.state, 'confirmed');
  assert.equal(half.counts['crítica'], 1);
  assert.equal(eol2.servers[1].alias, 'viejo2');
  assert.ok(eol2.servers[1].sleep.reason);
  assert.equal(eol2.servers[0].sleep, undefined);

  // Mitigación del eol: pautas generales, con o sin plan de migración, y la nota aplicada.
  const m1 = eol2.servers[0].mitigation;
  assert.ok(m1.guidance.includes('Plan de migración con fecha'));
  assert.equal(m1.applied, null);
  const noMig = buildCases({
    vulnsResult: eolOnly,
    now: '2026-11-27T10:00:00Z',
    sleeping: new Map([['viejo|eol', sleepEntry({ noMigration: true, mitigation: 'Solo 443 abierto' })]]),
  }).cases[0].servers[0].mitigation;
  assert.ok(!noMig.guidance.includes('Plan de migración con fecha'));
  assert.ok(noMig.guidance.includes('Reducir los servicios expuestos a internet'));
  assert.equal(noMig.applied, 'Solo 443 abierto');

  // Paquete sin corrección con workaround en el aviso; con corrección, sin apartado.
  const { mitigationOf } = require('./mitigacion.cjs');
  const pkg = mitigationOf({ type: 'package', fixAvailable: false }, [
    { id: 'X-1', details: 'Descripción del fallo.\n\nWorkaround: desactivar mod_x.', url: 'https://ejemplo/X-1' },
  ]);
  assert.match(pkg.source.text, /^Workaround/);
  assert.ok(pkg.guidance.includes('Desactivar o desinstalar el componente si no se usa'));
  assert.equal(alma1.mitigation, undefined);
}

// Noticia unida por CVE al caso OSV: fuente añadida, web9 entra como servidor de noticia, alma2 no se duplica.
const openssl = byId['osv:openssl'];
assert.ok(!byId['news:news-joined'], 'no crea caso propio');
assert.deepEqual(
  openssl.sources.map((s) => s.type),
  ['osv', 'news'],
);
const joined = openssl.sources[1];
assert.equal(joined.source, 'Fuente uno');
assert.equal(joined.association, 'confirmed');
assert.equal(joined.analysisCount, 2, 'un análisis y una consulta');
assert.deepEqual(
  openssl.servers.map((s) => [s.alias, s.origin, s.state]),
  [
    ['web9', 'news', 'unconfirmed'],
    ['alma2', 'osv', 'dismissed'],
  ],
);
assert.deepEqual(openssl.servers[1].newsIds, ['news-joined']);
assert.match(openssl.servers[0].reason, /falta confirmarlo en el servidor/);
assert.equal(openssl.servers[0].os, alma);
// Estado agregado: ningún servidor confirmado, uno por revisar (de la noticia) → unconfirmed estimado.
assert.equal(openssl.state, 'unconfirmed');
assert.equal(openssl.priorityEstimated, true);

// Noticia sola: caso propio con prioridad estimada (KEV → al menos alta) y estados por servidor.
const alone = byId['news:news-alone'];
assert.equal(alone.state, 'unconfirmed');
assert.equal(alone.priorityEstimated, true);
assert.equal(alone.priority, 'alta');
assert.deepEqual(alone.kev, [{ cve: 'CVE-2026-7777', added: '2026-11-20', ransomware: false }]);
assert.equal(alone.family, 'PHP');
assert.deepEqual(
  alone.servers.map((s) => [s.alias, s.state]),
  [
    ['alma1', 'unconfirmed'],
    ['alma2', 'dismissed'],
    ['deb1', 'dismissed'],
  ],
);
assert.equal(alone.servers[0].reason, 'Falta la revisión corregida.');
assert.ok(alone.servers.every((s) => s.origin === 'news' && s.command === null && s.state !== 'confirmed'));
// Dos noticias sobre el mismo CVE: un solo caso con las dos fuentes y sin servidores repetidos.
{
  const twin = {
    ...news.find((n) => n.id === 'news-alone'),
    id: 'news-twin',
    title: 'Otra noticia del mismo fallo',
  };
  const merged = buildCases({ vulnsResult, news: [...news, twin], now, intel, sources, consultations });
  const ids = merged.cases.map((c) => c.id);
  assert.ok(ids.includes('news:news-alone') && !ids.includes('news:news-twin'));
  const c = merged.cases.find((x) => x.id === 'news:news-alone');
  assert.deepEqual(
    c.sources.map((s) => s.newsId),
    ['news-alone', 'news-twin'],
  );
  assert.equal(c.servers.length, 3);
  assert.deepEqual(c.servers.find((s) => s.alias === 'alma1').newsIds, ['news-alone', 'news-twin']);
}

// Informativas: sin servidores (también la de posible relación sin coincidencias).
for (const id of ['news:news-info', 'news:news-possible']) {
  assert.equal(byId[id].state, 'informational');
  assert.deepEqual(byId[id].servers, []);
  assert.equal(byId[id].priorityEstimated, true);
}

// Orden y recuentos.
assert.deepEqual(
  built.cases.map((c) => c.id),
  ['osv:kernel', 'osv:eol', 'news:news-alone', 'osv:openssl', ...built.cases.slice(4).map((c) => c.id)],
);
assert.ok(built.cases.slice(4).every((c) => c.state === 'informational'));
assert.deepEqual(built.counts, { crítica: 2, alta: 0, media: 0, baja: 0 });
assert.deepEqual(built.stateCounts, {
  confirmed: 2,
  unconfirmed: 2,
  pending: 0,
  dismissed: 0,
  dormant: 0,
  informational: 2,
});
assert.equal(alone.firstSeen, '2026-11-24T08:00:00Z', 'sin historial: primera vez que se vio la noticia');
assert.deepEqual(buildCases({ now }), {
  counts: { crítica: 0, alta: 0, media: 0, baja: 0 },
  stateCounts: { confirmed: 0, unconfirmed: 0, pending: 0, dismissed: 0, dormant: 0, informational: 0 },
  cases: [],
});

// Historial: detected, confirmed → dismissed, noticias, avisos, consultas y persistencia entre pasadas.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-casos-'));
(async () => {
  try {
    const file = path.join(dir, 'osv', 'case-history.json');
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'osv', 'notified.json'),
      JSON.stringify({ keys: { 'alma1|kernel': { priority: 'crítica', at: '2026-11-26T10:16:00Z' } } }),
    );
    const history = createCaseHistory(file);
    const opts = {
      consultations,
      analyses: [{ id: 'a1', title: 'Análisis OpenSSL', checked: '2026-11-25' }],
    };
    const first = buildCases({ vulnsResult, news, now, intel, sources, consultations });
    history.update(first.cases, now, opts);
    const k1 = first.cases.find((c) => c.id === 'osv:kernel');
    assert.deepEqual(
      k1.timeline.map((e) => e.type),
      ['detected', 'notified'],
    );
    assert.equal(k1.firstSeen, now);
    const o1 = first.cases.find((c) => c.id === 'osv:openssl');
    assert.deepEqual(o1.timeline.map((e) => e.type).sort(), [
      'consulted',
      'consulted',
      'consulted',
      'detected',
      'news',
    ]);
    assert.ok(fs.existsSync(file));

    // Segunda pasada: alma1 pasa de confirmed a dismissed; entra un servidor nuevo; deb1 desaparece.
    const later = '2026-11-27T12:00:00.000Z';
    const changed = structuredClone(vulnsResult);
    changed.findings[0].confirmation = { status: 'dismissed', reason: 'Ya actualizado.', packages: [] };
    changed.findings[2] = kernelFinding('alma3', 'pending', { priority: 'alta', score: 80 });
    const second = buildCases({ vulnsResult: changed, news, now: later, intel, sources, consultations });
    createCaseHistory(file).update(second.cases, later, opts);
    const k2 = second.cases.find((c) => c.id === 'osv:kernel');
    assert.equal(k2.firstSeen, now, 'firstSeen persiste entre pasadas');
    assert.equal(k2.lastChange, later);
    assert.equal(k2.state, 'pending');
    const recent = k2.timeline.filter((e) => e.at === later);
    assert.deepEqual(recent.map((e) => [e.type, e.alias]).sort(), [
      ['detected', 'alma3'],
      ['dismissed', 'alma1'],
      ['dismissed', 'deb1'],
    ]);
    assert.match(recent.find((e) => e.alias === 'alma1').text, /confirmado en el servidor → descartado/);
    assert.equal(k2.timeline.length, 5);
    assert.equal(k2.servers.find((s) => s.alias === 'alma1').firstSeen, now);
    assert.equal(k2.servers.find((s) => s.alias === 'alma3').firstSeen, later);
    // Una tercera pasada igual no añade eventos ni reescribe el archivo.
    const mtime = fs.statSync(file).mtimeMs;
    const third = buildCases({ vulnsResult: changed, news, now: later, intel, sources, consultations });
    createCaseHistory(file).update(third.cases, '2026-11-28T00:00:00.000Z', opts);
    assert.equal(third.cases.find((c) => c.id === 'osv:kernel').timeline.length, 5);
    assert.equal(fs.statSync(file).mtimeMs, mtime);
    // Vuelve deb1 (reaparece como pendiente) y alma1 vuelve a estar confirmado.
    const fourth = buildCases({
      vulnsResult,
      news,
      now: '2026-11-29T00:00:00.000Z',
      intel,
      sources,
      consultations,
    });
    createCaseHistory(file).update(fourth.cases, '2026-11-29T00:00:00.000Z', opts);
    const k4 = fourth.cases.find((c) => c.id === 'osv:kernel');
    assert.ok(k4.timeline.some((e) => e.type === 'reopened' && e.alias === 'deb1'));
    assert.ok(k4.timeline.some((e) => e.type === 'confirmed' && e.alias === 'alma1'));
    // Sin resultado OSV (archivo aún no generado) no se dan por desaparecidos los casos OSV.
    const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
    createCaseHistory(file).update([], '2026-11-30T00:00:00.000Z', { complete: { osv: false, news: false } });
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), raw);
    // Archivo dañado: se empieza vacío y se conserva la copia.
    fs.writeFileSync(file, '{dañado');
    const fresh = buildCases({ vulnsResult, news, now: later, intel });
    createCaseHistory(file).update(fresh.cases, later);
    assert.equal(fresh.cases.find((c) => c.id === 'osv:kernel').timeline[0].type, 'detected');
    assert.equal(fs.readFileSync(file + '.danado', 'utf8'), '{dañado');
    // Límite de eventos en disco.
    const big = JSON.parse(fs.readFileSync(file, 'utf8'));
    big.cases['osv:kernel'].events = Array.from({ length: 260 }, (_, i) => ({
      key: 'x' + i,
      at: new Date(Date.parse(now) - (260 - i) * 1000).toISOString(),
      type: 'news',
      text: 'x',
    }));
    fs.writeFileSync(file, JSON.stringify(big));
    const capped = buildCases({ vulnsResult, news, now: later, intel });
    createCaseHistory(file).update(capped.cases, later);
    assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).cases['osv:kernel'].events.length, 200);
    assert.equal(capped.cases.find((c) => c.id === 'osv:kernel').timeline.length, 30);

    // GET /api/casos sobre un directorio temporal.
    const { createServer } = require('./preview.cjs');
    const stateDir = path.join(dir, 'servidor');
    fs.mkdirSync(path.join(stateDir, 'osv'), { recursive: true });
    fs.writeFileSync(path.join(stateDir, 'osv', 'result.json'), JSON.stringify(vulnsResult));
    const server = createServer(path.join(stateDir, 'state.json'), {
      triageOptions: { inventoryProvider: () => [] },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    try {
      const r = await fetch(base + '/api/casos');
      assert.equal(r.status, 200);
      assert.equal(r.headers.get('cache-control'), 'no-store');
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
      const body = await r.json();
      assert.ok(body.generatedAt);
      assert.equal(body.vulns.findings, undefined);
      assert.equal(body.vulns.running, false);
      assert.equal(body.vulns.coverage.length, 4);
      assert.equal(body.cases[0].id, 'osv:kernel');
      assert.equal(body.counts['crítica'], 2);
      assert.equal(body.cases[0].timeline[0].type, 'detected');
      assert.ok(fs.existsSync(path.join(stateDir, 'osv', 'case-history.json')));
      const evil = await fetch(base + '/api/casos', { headers: { Origin: 'https://evil.example' } });
      assert.equal(evil.status, 403);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
    console.log('check-casos: ok');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
