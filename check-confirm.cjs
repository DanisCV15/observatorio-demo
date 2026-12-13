'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { buildData, parse, judge } = require('./confirm.cjs');

const alma = 'AlmaLinux 9.9 (Chartreuse Bobcat)';
const findings = [
  {
    key: 'h|mariadb',
    type: 'package',
    os: alma,
    cves: ['CVE-2025-30722', 'CVE-2025-30693'],
    packages: [
      { name: 'mariadb', installed: '10.5.22-1.el9_2.alma.1', fixed: '3:10.5.29-3.el9_7' },
      { name: 'mariadb-server', installed: '10.5.22-1.el9_2.alma.1', fixed: '3:10.5.29-3.el9_7' },
    ],
  },
  {
    key: 'h|kernel',
    type: 'package',
    os: alma,
    kernel: { running: '5.14.0-503.38.1.el9_5.x86_64' },
    cves: ['CVE-2026-1111', 'CVE-2026-2222'],
    packages: [
      { name: 'kernel', fixed: '5.14.0-741.27.1.el9_9' },
      { name: 'kernel-core', fixed: '5.14.0-741.27.1.el9_9' },
      { name: 'kernel-tools', fixed: '5.14.0-741.27.1.el9_9' },
    ],
  },
  { key: 'h|eol', type: 'eol', os: 'CentOS Linux 7' },
  {
    key: 'h|bad',
    type: 'package',
    os: alma,
    cves: ['CVE-1;rm'],
    packages: [{ name: 'x;rm -rf', fixed: '1' }],
  },
];

// Datos: el núcleo en uso es una sola línea @kernel; los nombres no válidos no llegan al script.
const data = buildData(findings);
assert.deepEqual(data.lines, [
  '0|mariadb|3:10.5.29-3.el9_7|CVE-2025-30722,CVE-2025-30693',
  '1|mariadb-server|3:10.5.29-3.el9_7|CVE-2025-30722,CVE-2025-30693',
  '2|@kernel|5.14.0-741.27.1.el9_9|CVE-2026-1111,CVE-2026-2222',
  '3|kernel-tools|5.14.0-741.27.1.el9_9|CVE-2026-1111,CVE-2026-2222',
]);
// Mismo patrón que verify-readonly.ps1 (la última barrera antes de SSH).
const ps1 = fs.readFileSync(path.join(__dirname, 'verify-readonly.ps1'), 'utf8');
const pattern = new RegExp(ps1.match(/\$linePattern='([^']+)'/)[1]);
for (const line of data.lines) assert.match(line, pattern);
for (const bad of ['0|a b|1|', '0|a|1|CVE-1;id', "0|a|1'|", '0|a|$(id)|', '0|a|1|\nx'])
  assert.doesNotMatch(bad, pattern);

const body = (rows, kcare = 'kcare=no') =>
  [
    '=== IDENTIDAD ===',
    '2026-11-26T12:00:00Z',
    '=== CONFIRMACION ===',
    ...rows,
    '=== KERNELCARE ===',
    kcare,
    '=== FIN ===',
  ].join('\n');
const verdict = (rows, kcare, f = findings[0]) => judge(f, data, parse(body(rows, kcare)));

// Vulnerable según el servidor y Observatorio, sin el CVE en el registro de cambios.
let v = verdict([
  'R|0|mariadb|3:10.5.22-1.el9_2.alma.1|lt|si|',
  'R|1|mariadb-server|3:10.5.22-1.el9_2.alma.1|lt|si|',
]);
assert.equal(v.status, 'confirmed');
// Ya actualizado desde el inventario.
v = verdict(['R|0|mariadb|3:10.5.29-3.el9_7|ge|si|', 'R|1|mariadb-server|3:10.5.29-3.el9_7|ge|si|']);
assert.equal(v.status, 'dismissed');
// Desinstalado.
assert.equal(verdict(['R|0|mariadb|-|-|no|', 'R|1|mariadb-server|-|-|no|']).status, 'dismissed');
// Los comparadores discrepan: no se da por bueno.
assert.equal(
  verdict(['R|0|mariadb|3:10.5.22-1.el9_2.alma.1|ge|si|', 'R|1|mariadb-server|-|-|no|']).status,
  'unconfirmed',
);
// Versión anterior pero el registro ya menciona los CVE (parche aplicado a la versión antigua).
v = verdict([
  'R|0|mariadb|3:10.5.22-1.el9_2.alma.1|lt|si|CVE-2025-30722,CVE-2025-30693',
  'R|1|mariadb-server|3:10.5.22-1.el9_2.alma.1|lt|si|CVE-2025-30722,CVE-2025-30693',
]);
assert.equal(v.status, 'unconfirmed');
// Sin comparador en el servidor: decide Observatorio, ya con época.
assert.equal(
  verdict(['R|0|mariadb|3:10.5.22-1.el9_2.alma.1|?|no|', 'R|1|mariadb-server|-|-|no|']).status,
  'confirmed',
);
// Sin respuesta del servidor para un paquete.
assert.equal(verdict(['R|0|mariadb|-|-|no|']).status, 'unconfirmed');

// Núcleo con KernelCare.
const k = (kcare) =>
  verdict(
    ['R|2|@kernel|5.14.0-503.38.1.el9_5|lt|si|', 'R|3|kernel-tools|5.14.0-741.27.1.el9_9|ge|si|'],
    kcare,
    findings[1],
  );
assert.equal(k('kcare=instalado\nkcare_uname=5.14.0-741.27.1.el9_9.x86_64').status, 'dismissed');
assert.equal(k('kcare=instalado\nkcare_uname=sin-acceso').status, 'unconfirmed');
v = k('kcare=instalado\nkcare_uname=5.14.0-600.1.1.el9_7.x86_64');
assert.equal(v.status, 'confirmed');
assert.match(v.reason, /pero la versión corregida es 5\.14\.0-741\.27\.1/);
v = k('kcare=no');
assert.equal(v.status, 'confirmed');
assert.match(v.reason, /Núcleo en uso 5\.14\.0-503/);
// Núcleo parcheado en caliente, pero con paquetes auxiliares sin actualizar.
v = verdict(
  ['R|2|@kernel|5.14.0-503.38.1.el9_5|lt|si|', 'R|3|kernel-tools|5.14.0-600.1.1.el9_7|lt|si|'],
  'kcare=instalado\nkcare_uname=5.14.0-741.27.1.el9_9',
  findings[1],
);
assert.equal(v.status, 'confirmed');
assert.equal(v.kernelPatched, true);
assert.match(v.reason, /quedan sin actualizar: kernel-tools/);
// Núcleo sin corrección publicada: KernelCare no puede tenerla, sigue confirmado.
const nofixKernel = { ...findings[1], key: 'h|k0', packages: [{ name: 'kernel', fixed: undefined }] };
const nofixData = buildData([nofixKernel]);
v = judge(
  nofixKernel,
  nofixData,
  parse(body(['R|0|@kernel|5.10.223-1|ge|si|'], 'kcare=instalado\nkcare_uname=5.10.0-32-amd64')),
);
assert.equal(v.status, 'confirmed');
assert.match(v.reason, /sin corrección publicada/);
// Lo que el script no comprueba queda sin confirmar, nunca confirmado.
assert.equal(judge(findings[2], data, parse(body([]))).status, 'unconfirmed');

assert.equal(parse(body([])).checkedAt, '2026-11-26T12:00:00Z');

// Confirmación automática: solo con confirmation.auto === true. Se simula un resultado con un hallazgo
// pendiente; si autoConfirm llegase a confirm(), este lanzaría «No hay hallazgos» (inventario vacío)
// antes de cualquier SSH, y exec registraría cualquier llamada.
{
  const os = require('node:os');
  const { createVulnService } = require('./vulns.cjs');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-autoconfirm-'));
  try {
    fs.writeFileSync(
      path.join(tmp, 'result.json'),
      JSON.stringify({ findings: [{ key: 'h|x', alias: 'h', confirmation: { status: 'pending' } }] }),
    );
    const configFile = path.join(tmp, 'config.json');
    const execCalls = [];
    const service = () =>
      createVulnService({
        triage: { inventory: () => [] },
        dir: tmp,
        configFile,
        exec: async (...args) => execCalls.push(args),
        powershell: 'pwsh.exe',
      });
    for (const cfg of [{}, { confirmation: {} }, { confirmation: { auto: false } }]) {
      fs.writeFileSync(configFile, JSON.stringify(cfg));
      assert.equal(service().autoConfirm(), undefined, 'no confirma con ' + JSON.stringify(cfg));
    }
    fs.writeFileSync(configFile, JSON.stringify({ confirmation: { auto: 'false' } }));
    assert.throws(() => service().autoConfirm(), /confirmation\.auto/, 'texto "false": error, no se adivina');
    // Control positivo: con true sí intenta confirmar.
    fs.writeFileSync(configFile, JSON.stringify({ confirmation: { auto: true } }));
    assert.throws(() => service().autoConfirm(), /No hay hallazgos/);
    assert.equal(execCalls.length, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
console.log('check-confirm: ok');
