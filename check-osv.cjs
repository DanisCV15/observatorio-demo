'use strict';
// Pruebas de OSV, prioridad y lector ZIP con datos sintéticos. Sin red ni servidores.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  zlib = require('node:zlib');
const osv = require('./osv.cjs');
const { forEachEntry } = require('./zip.cjs');
const { prioritize, cvss3, atLeast } = require('./priority.cjs');

// ZIP mínimo (deflate) para probar el lector y la sincronización completa.
function makeZip(entries) {
  const locals = [],
    centrals = [];
  let offset = 0;
  for (const [name, text] of entries) {
    const data = Buffer.from(text),
      deflated = zlib.deflateRawSync(data),
      nameBuf = Buffer.from(name),
      crc = zlib.crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(8, 8);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(deflated.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    locals.push(local, nameBuf, deflated);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(deflated.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, nameBuf);
    offset += 30 + nameBuf.length + deflated.length;
  }
  const cd = Buffer.concat(centrals),
    end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(cd.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, end]);
}

const record = (id, eco, name, fixed, extra = {}) => ({
  id,
  modified: '2026-11-20T00:00:00Z',
  summary: extra.summary || id,
  upstream: extra.cves || [],
  severity:
    extra.vector || extra.vector4
      ? [
          ...(extra.vector ? [{ type: 'CVSS_V3', score: extra.vector }] : []),
          ...(extra.vector4 ? [{ type: 'CVSS_V4', score: extra.vector4 }] : []),
        ]
      : undefined,
  affected: [
    {
      package: { name, ecosystem: eco },
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }],
      ecosystem_specific: extra.urgency ? { urgency: extra.urgency } : undefined,
    },
  ],
});

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-osv-'));
  try {
    // Ecosistemas y nombres fuente.
    assert.equal(osv.targetOf('Debian GNU/Linux 11 (bullseye)').ecosystem, 'Debian:11');
    assert.equal(osv.targetOf('Ubuntu 24.04.5 LTS').ecosystem, 'Ubuntu:24.04:LTS');
    assert.equal(osv.targetOf('AlmaLinux 8.10 (Cerulean Leopard)').ecosystem, 'AlmaLinux:8');
    assert.ok(osv.targetOf('CentOS Linux 7 (Core)').eol);
    assert.ok(osv.debCandidates('libssl3t64:amd64').includes('openssl'));
    assert.ok(osv.debCandidates('apache2-bin').includes('apache2'));
    assert.ok(osv.debCandidates('php8.3-fpm').includes('php8.3'));
    assert.ok(
      !osv.debCandidates('openssh-blacklist').includes('openssh'),
      'openssh-blacklist es otro paquete',
    );
    assert.deepEqual(osv.debCandidates('linux-image-amd64'), [], 'metapaquetes fuera');
    assert.equal(osv.rpmFamily('kernel-core'), 'kernel');
    assert.equal(osv.rpmFamily('openssl-libs'), 'openssl');
    assert.ok(
      !osv.sameStream('8.0.30-8.el9_9.2', '8.3.36-1.module_el9.8.0+330+fdc30075'),
      'otro flujo de módulo',
    );
    assert.ok(osv.sameStream('2.4.62-1.el9', '2.4.62-4.el9'));
    assert.ok(!osv.fromDistro('22.23.5-1nodesource') && osv.fromDistro('3.1.2-1.el8_10.1'));

    const assets = [
      {
        alias: 'deb1',
        os: 'Debian GNU/Linux 11 (bullseye)',
        runningKernel: '5.10.0-32-amd64',
        packages: [
          { name: 'apache2-bin', version: '2.4.62-1~deb11u1' },
          { name: 'libssl1.1:amd64', version: '1.1.1w-0+deb11u1' },
          { name: 'libssl0.9.8', version: '0.9.8o-4squeeze14' },
          { name: 'linux-image-5.10.0-32-amd64', version: '5.10.223-1' },
          { name: 'linux-image-5.10.0-35-amd64', version: '5.10.237-1' },
          { name: 'bash', version: '5.1-2+deb11u1' },
        ],
        listeners: [{ protocol: 'tcp', port: 443, scope: 'wildcard' }],
      },
      {
        alias: 'alma1',
        os: 'AlmaLinux 9.9 (Chartreuse Bobcat)',
        runningKernel: '5.14.0-427.22.1.el9_4.x86_64',
        packages: [
          { name: 'php-cli', version: '8.0.30-8.el9_9.2' },
          { name: 'openssl-libs', version: '3.2.2-6.el9_5' },
          { name: 'nodejs', version: '22.23.5-1nodesource' },
          { name: 'kernel-core', version: '5.14.0-427.22.1.el9_4' },
          { name: 'kernel-core', version: '5.14.0-741.27.1.el9_9' },
        ],
        listeners: [],
      },
      { alias: 'viejo', os: 'CentOS Linux 7 (Core)', packages: [] },
    ];

    // Sincronización completa con un zip falso servido por un "fetcher" simulado.
    const zips = {
      'Debian:11': makeZip([
        [
          'DSA-1.json',
          JSON.stringify(
            record('DSA-1', 'Debian:11', 'apache2', '2.4.62-1~deb11u2', {
              cves: ['CVE-2026-0001'],
              vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
            }),
          ),
        ],
        [
          'CVE-2.json',
          JSON.stringify(
            record('CVE-2026-0002', 'Debian:11', 'openssl', '1.1.1w-0+deb11u2', {
              vector4: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
            }),
          ),
        ],
        [
          'CVE-3.json',
          JSON.stringify(record('CVE-2026-0003', 'Debian:11', 'bash', null, { urgency: 'unimportant' })),
        ],
        ['CVE-4.json', JSON.stringify(record('CVE-2026-0004', 'Debian:12', 'apache2', '9.9'))],
        [
          'K.json',
          JSON.stringify(record('DSA-9', 'Debian:11', 'linux', '5.10.230-1', { cves: ['CVE-2026-0009'] })),
        ],
      ]),
      AlmaLinux: makeZip([
        [
          'A1.json',
          JSON.stringify(
            record('ALSA-2026:1', 'AlmaLinux:9', 'php-cli', '8.3.36-1.module_el9.8.0+330+fdc30075', {
              summary: 'Important: php:8.3 security update',
            }),
          ),
        ],
        [
          'A2.json',
          JSON.stringify(
            record('ALSA-2026:2', 'AlmaLinux:9', 'openssl-libs', '1:3.2.2-7.el9_6', {
              summary: 'Moderate: openssl security update',
              cves: ['CVE-2026-0005'],
            }),
          ),
        ],
        [
          'A3.json',
          JSON.stringify(record('ALSA-2026:3', 'AlmaLinux:9', 'nodejs', '1:24.0.0-1.module_el9', {})),
        ],
        [
          'A4.json',
          JSON.stringify(
            record('ALSA-2026:4', 'AlmaLinux:9', 'kernel-core', '5.14.0-741.27.1.el9_9', {
              summary: 'Important: kernel',
              cves: ['CVE-2026-0010'],
            }),
          ),
        ],
      ]),
    };
    let incrementalCalls = 0;
    const fetcher = {
      async toFile(url, file) {
        const bucket = decodeURIComponent(url.split('/').at(-2));
        fs.writeFileSync(file, zips[bucket]);
        return { file };
      },
      async text(url) {
        incrementalCalls++;
        if (url.endsWith('modified_id.csv')) return '2026-11-25T00:00:00Z,DSA-1\n2026-11-01T00:00:00Z,OLD\n';
        return JSON.stringify(
          record('DSA-1', 'Debian:11', 'apache2', '2.4.62-1~deb11u3', { cves: ['CVE-2026-0001'] }),
        );
      },
    };
    const first = await osv.sync(dir, assets, { fetcher });
    assert.deepEqual(first.map((r) => r.mode).sort(), ['full', 'full']);
    assert.ok(!fs.readdirSync(dir).some((f) => f.endsWith('.zip')), 'el zip se borra tras filtrar');
    const deb = JSON.parse(fs.readFileSync(path.join(dir, 'Debian_11.json'), 'utf8'));
    assert.ok(!deb.records.some((r) => r.id === 'CVE-2026-0003'), 'urgencia unimportant descartada');
    assert.ok(!deb.records.some((r) => r.id === 'CVE-2026-0004'), 'otra versión de Debian descartada');
    const dsa1 = deb.records.find((r) => r.id === 'DSA-1'),
      cve2 = deb.records.find((r) => r.id === 'CVE-2026-0002');
    assert.ok(dsa1.vector && !dsa1.vector4, 'aviso solo v3');
    assert.ok(!cve2.vector && /^CVSS:4\.0\//.test(cve2.vector4), 'aviso solo v4: se guarda el vector 4.0');

    // Segunda pasada inmediata: no descarga nada. Forzada: incremental.
    assert.deepEqual(
      (await osv.sync(dir, assets, { fetcher })).map((r) => r.mode),
      ['skipped', 'skipped'],
    );
    // Un almacén de formato anterior (sin vector4) se vuelve a descargar entero.
    const oldFormat = JSON.parse(fs.readFileSync(path.join(dir, 'AlmaLinux.json'), 'utf8'));
    delete oldFormat.format;
    fs.writeFileSync(path.join(dir, 'AlmaLinux.json'), JSON.stringify(oldFormat));
    assert.deepEqual(
      (await osv.sync(dir, assets, { fetcher })).map((r) => r.mode).sort(),
      ['full', 'skipped'],
      'formato antiguo: descarga completa',
    );
    const inc = await osv.sync(dir, assets.slice(0, 1), { fetcher, force: true });
    assert.equal(inc[0].mode, 'incremental');
    assert.equal(inc[0].changed, 1, 'solo los cambios posteriores a la última sincronización');

    // Zip directo.
    let names = [];
    const zfile = path.join(dir, 'x.zip');
    fs.writeFileSync(zfile, zips.AlmaLinux);
    forEachEntry(zfile, (n, read) => names.push(n + ':' + JSON.parse(read()).id));
    assert.equal(names.length, 4);

    const { findings, coverage } = osv.evaluate(dir, assets);
    const get = (alias, group) => findings.find((f) => f.alias === alias && f.group === group);
    assert.equal(
      get('deb1', 'apache2').packages[0].fixed,
      '2.4.62-1~deb11u3',
      'actualización incremental aplicada',
    );
    assert.ok(get('deb1', 'openssl'), 'libssl1.1 se cruza con openssl');
    assert.ok(
      findings
        .find((f) => f.alias === 'deb1' && f.type === 'obsolete')
        .packages.some((p) => p.name === 'libssl0.9.8'),
    );
    const debKernel = get('deb1', 'linux');
    assert.ok(debKernel.kernel.rebootFixes, 'hay un núcleo corregido instalado: basta con reiniciar');
    assert.ok(!get('alma1', 'php'), 'otro flujo de módulo no aplica');
    assert.ok(
      !findings.some((f) => f.alias === 'alma1' && f.group === 'nodejs'),
      'paquetes de terceros fuera',
    );
    assert.ok(get('alma1', 'openssl').approximate, 'época ignorada marcada');
    assert.ok(get('alma1', 'kernel'), 'núcleo en ejecución antiguo');
    assert.ok(get('alma1', 'kernel').kernel.rebootFixes);
    assert.equal(findings.find((f) => f.alias === 'viejo').type, 'eol');
    assert.equal(coverage.find((c) => c.alias === 'alma1').status, 'checked');

    // Inventario con época (rpm) y paquete fuente (deb): comparación exacta y sin tabla de equivalencias.
    const withFields = structuredClone(assets);
    withFields[1].packages.find((p) => p.name === 'openssl-libs').epoch = '1';
    withFields[0].packages.push({
      name: 'nombre-raro-de-apache',
      version: '2.4.62-1~deb11u1',
      source: 'apache2',
    });
    const exact = osv.evaluate(dir, withFields).findings;
    const exactGet = (alias, group) => exact.find((f) => f.alias === alias && f.group === group);
    assert.ok(!exactGet('alma1', 'openssl').approximate, 'con la época real la comparación no es aproximada');
    assert.ok(
      exactGet('deb1', 'apache2').packages.some((p) => p.name === 'nombre-raro-de-apache'),
      'el paquete fuente del inventario manda sobre la tabla',
    );
    const { parseSnapshot } = require('./verification.cjs');
    assert.ok(parseSnapshot);

    // Prioridad.
    assert.equal(cvss3('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
    const config = { criticality: { deb1: 'alta' } };
    const intel = {
      kev: { 'CVE-2026-0001': { added: '2026-11-01', ransomware: false } },
      epss: { 'CVE-2026-0001': [0.6, 0.99] },
    };
    const apache = prioritize(get('deb1', 'apache2'), { asset: assets[0], intel, config });
    assert.equal(apache.priority, 'crítica');
    assert.ok(apache.reasons.some((r) => /KEV/.test(r)) && apache.exposure.exposed);
    const ssl = prioritize(get('deb1', 'openssl'), { asset: assets[0], intel, config });
    assert.equal(ssl.cvss, 8.7, 'aviso solo v4: gravedad calculada con CVSS 4.0');
    assert.ok(ssl.reasons.includes('Gravedad 8.7 (CVSS 4.0).'));
    const eol = prioritize(
      findings.find((f) => f.type === 'eol'),
      { asset: assets[2], intel, config },
    );
    assert.equal(eol.priority, 'crítica');
    const kc = prioritize(
      { ...get('alma1', 'kernel'), kernel: { ...get('alma1', 'kernel').kernel, kernelcare: true } },
      {
        asset: assets[1],
        intel: { kev: { 'CVE-2026-0010': {} }, epss: {} },
        config: {},
      },
    );
    assert.equal(kc.priority, 'media', 'con KernelCare se pide confirmar antes de escalar');
    assert.ok(atLeast('crítica', 'alta') && !atLeast('media', 'alta'));

    // Servicio: solo avisa de lo confirmado en el servidor (SSH simulado).
    const { createVulnService } = require('./vulns.cjs');
    const configFile = path.join(dir, 'config.json');
    fs.writeFileSync(
      configFile,
      JSON.stringify({ sshUser: 'inventario_ro', notifications: { windows: true, minPriority: 'baja' } }),
    );
    const toasts = [],
      sshCalls = [];
    const answer = (alias, lines) => {
      const rows = lines.map((l) => {
        const [key, pkg] = l.split('|');
        // alma1 ya actualizó openssl desde el inventario; lo demás sigue igual.
        return pkg.startsWith('openssl') && alias === 'alma1'
          ? `R|${key}|${pkg}|1:9.9-1.el9|ge|si|`
          : `R|${key}|${pkg}|0.1-1|lt|no|`;
      });
      const body = [
        '=== IDENTIDAD ===',
        '2026-11-26T12:00:00Z',
        'uid=1001(inventario_ro) gid=1001',
        '=== CONFIRMACION ===',
        ...rows,
        '=== KERNELCARE ===',
        'kcare=no',
        '=== FIN ===',
      ].join('\n');
      return { alias, checkedAt: '2026-11-26T12:00:00Z', body };
    };
    const fakeSsh = async (_ps, args) => {
      const alias = args[args.indexOf('-Alias') + 1];
      sshCalls.push(alias);
      const lines = fs
        .readFileSync(args[args.indexOf('-DataFile') + 1], 'utf8')
        .trim()
        .split('\n');
      return { stdout: JSON.stringify(answer(alias, lines)) };
    };
    const service = createVulnService({
      triage: { inventory: () => assets },
      dir,
      configFile,
      exec: fakeSsh,
      powershell: 'pwsh.exe',
      notifierOptions: { toaster: async (s) => toasts.push(s), platform: 'win32' },
    });
    let result = await service.refresh({ network: false });
    assert.ok(
      result.findings.filter((f) => f.type !== 'eol').every((f) => f.confirmation.status === 'pending'),
    );
    assert.equal(result.counts.media + result.counts.alta + result.counts.baja, 0, 'sin confirmar no cuenta');
    assert.equal(toasts.length, 1, 'solo el sistema sin soporte (dato del propio servidor) avisa');
    result = await service.confirm();
    assert.deepEqual(
      [...new Set(sshCalls)].sort(),
      ['alma1', 'deb1'],
      'el servidor sin soporte no se consulta',
    );
    const status = (alias, group) =>
      result.findings.find((f) => f.alias === alias && f.group === group).confirmation;
    assert.equal(status('alma1', 'openssl').status, 'dismissed', 'actualizado desde el inventario');
    assert.equal(status('alma1', 'kernel').status, 'confirmed');
    assert.ok(result.confirmationCounts.confirmed >= 2 && result.confirmationCounts.dismissed >= 1);
    assert.equal(toasts.length, 2, 'avisa una vez de los confirmados');
    // Si el aviso cambia (otra versión corregida), la confirmación anterior deja de valer.
    const saved = JSON.parse(fs.readFileSync(path.join(dir, 'confirmations.json'), 'utf8'));
    for (const r of Object.values(saved.alma1.results)) r.signature = 'otra';
    fs.writeFileSync(path.join(dir, 'confirmations.json'), JSON.stringify(saved));
    result = await service.refresh({ network: false });
    assert.match(status('alma1', 'kernel').reason, /cambió/);
    assert.throws(
      () => createVulnService({ triage: { inventory: () => [] }, dir, configFile }).confirm(),
      /No hay hallazgos/,
    );

    // Ejecutor en Node: los datos van como lista a runQuery (sin archivo ni .ps1) y los fallos
    // conservan la forma de siempre.
    fs.rmSync(path.join(dir, 'confirmations.json'));
    const nodeCalls = [];
    const nodeService = createVulnService({
      triage: { inventory: () => assets },
      dir,
      configFile,
      runQuery: async (q, deps) => {
        nodeCalls.push(q);
        assert.equal(deps.config.sshUser, 'inventario_ro', 'recibe la configuración cargada');
        if (q.alias === 'deb1') throw Object.assign(new Error('interno'), { code: 'host_key' });
        return answer(q.alias, q.data);
      },
      exec: async () => assert.fail('con runQuery inyectado no se lanza el .ps1'),
      notifierOptions: { toaster: async () => {} },
    });
    await nodeService.refresh({ network: false });
    result = await nodeService.confirm();
    assert.deepEqual(nodeCalls.map((q) => q.alias).sort(), ['alma1', 'deb1']);
    assert.ok(nodeCalls.every((q) => q.mode === 'confirm' && Array.isArray(q.data) && q.data.length));
    const nodeSaved = JSON.parse(fs.readFileSync(path.join(dir, 'confirmations.json'), 'utf8'));
    assert.equal(nodeSaved.deb1.error.code, 'host_key', 'el código del ejecutor llega a la interfaz');
    assert.ok(nodeSaved.deb1.error.reason && !JSON.stringify(nodeSaved.deb1).includes('interno'));
    assert.equal(nodeSaved.alma1.error, undefined);
    assert.equal(status('alma1', 'kernel').status, 'confirmed');

    console.log(
      'OK OSV: ecosistemas, nombres fuente, descarga filtrada, incremental, flujos de módulo, terceros, obsoletos, reinicio, KernelCare, EOL y prioridad. Sin red.',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
