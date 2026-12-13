'use strict';
// Confirmación en el propio servidor de los hallazgos de Prioridades.
// buildData: hallazgos de un servidor -> líneas de datos para lookup-queries/confirmar.sh.
// parse: salida del script -> filas por paquete y estado de KernelCare.
// judge: decide para cada hallazgo confirmed | dismissed | unconfirmed, con el motivo.
// Un hallazgo solo queda "confirmado" si el comparador del servidor y el de Observatorio coinciden en
// que la versión instalada es anterior a la corregida y el registro de cambios no lo contradice.
const { compareDpkg, compareRpm } = require('./versions.cjs');

const PKG = /^[A-Za-z0-9][A-Za-z0-9+._-]{0,99}$/;
const VER = /^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,99}$/;
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const RUNNING_KERNEL = /^(kernel|kernel-core|kernel-modules|linux-image-\d.*)$/;
const MAX_LINES = 400;

const isRpm = (finding) => !/Ubuntu|Debian/i.test(finding.os || '');
const cvesOf = (finding) => (finding.cves || []).filter((c) => CVE.test(c)).slice(0, 60);

// Paquetes a comprobar de un hallazgo. El núcleo en uso se comprueba una sola vez como @kernel.
function checksOf(finding) {
  // Las bibliotecas obsoletas no tienen versión corregida: basta con saber si siguen instaladas.
  if (finding.type === 'obsolete')
    return (finding.packages || []).filter((p) => PKG.test(p.name)).map((p) => ({ pkg: p.name, fixed: '0' }));
  if (finding.type !== 'package') return [];
  const checks = [];
  let kernel = null;
  for (const p of finding.packages || []) {
    const fixed = p.fixed && VER.test(p.fixed) ? p.fixed : '0';
    if (finding.kernel && RUNNING_KERNEL.test(p.name)) {
      if (!kernel) checks.push((kernel = { pkg: '@kernel', fixed }));
      continue;
    }
    if (PKG.test(p.name)) checks.push({ pkg: p.name, fixed });
  }
  return checks;
}

function buildData(findings) {
  const index = [],
    lines = [];
  for (const finding of findings) {
    const cves = cvesOf(finding).join(',');
    for (const check of checksOf(finding)) {
      if (lines.length >= MAX_LINES) break;
      const key = String(lines.length);
      index.push({ key, finding: finding.key, pkg: check.pkg, fixed: check.fixed });
      lines.push([key, check.pkg, check.fixed, cves].join('|'));
    }
  }
  return { lines, index };
}

function parse(body) {
  const rows = [],
    kcare = { installed: false, uname: null };
  let checkedAt = null;
  for (const raw of String(body || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!checkedAt && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(line)) checkedAt = line;
    if (line.startsWith('R|')) {
      const [, key, pkg, installed, cmp, log, found] = line.split('|');
      rows.push({
        key,
        pkg,
        installed: installed === '-' ? null : installed,
        cmp: ['lt', 'ge'].includes(cmp) ? cmp : cmp === '-' ? 'missing' : 'unknown',
        hasLog: log === 'si',
        found: (found || '').split(',').filter((c) => CVE.test(c)),
      });
    } else if (line === 'kcare=instalado') kcare.installed = true;
    else if (line.startsWith('kcare_uname=') && line !== 'kcare_uname=sin-acceso')
      kcare.uname = line.slice(12);
  }
  return { rows, kcare, checkedAt };
}

// Veredicto de un paquete: lt (vulnerable), ge (corregido), missing, conflict (los comparadores discrepan).
function verdictOf(row, fixed, rpm) {
  if (row.cmp === 'missing' || !row.installed) return 'missing';
  if (fixed === '0') return 'nofix';
  // El script imprime la época de rpm solo cuando existe: sin ella, la época es 0 en ambos lados.
  const evr = (v) => (rpm && !v.includes(':') ? '0:' + v : v);
  const ours = (rpm ? compareRpm : compareDpkg)(evr(row.installed), evr(fixed)) < 0 ? 'lt' : 'ge';
  if (row.cmp === 'unknown') return ours; // el servidor no tiene comparador: se usa el de Observatorio
  return row.cmp === ours ? ours : 'conflict';
}

function judge(finding, data, parsed) {
  const rpm = isRpm(finding);
  const cves = cvesOf(finding);
  const entries = data.index.filter((e) => e.finding === finding.key);
  const result = (status, reason, extra = {}) => ({ key: finding.key, status, reason, ...extra });
  if (!entries.length) return result('unconfirmed', 'Este tipo de hallazgo no se confirma con el script.');
  const packages = [];
  for (const entry of entries) {
    const rows = parsed.rows.filter((r) => r.key === entry.key);
    if (!rows.length) return result('unconfirmed', 'El servidor no devolvió datos de ' + entry.pkg + '.');
    for (const row of rows)
      packages.push({ ...row, fixed: entry.fixed, verdict: verdictOf(row, entry.fixed, rpm) });
  }
  const present = packages.filter((p) => p.verdict !== 'missing');
  if (!present.length) return result('dismissed', 'Los paquetes ya no están instalados.', { packages });
  if (present.some((p) => p.verdict === 'conflict'))
    return result(
      'unconfirmed',
      'El comparador del servidor y el de Observatorio no coinciden: revisar a mano.',
      {
        packages,
      },
    );
  const vulnerable = present.filter((p) => p.verdict === 'lt' || p.verdict === 'nofix');
  if (!vulnerable.length)
    return result('dismissed', 'La versión instalada ya es igual o posterior a la corregida.', { packages });
  // Registro de cambios: si el paquete instalado ya menciona todos los CVE, puede estar corregido por
  // un parche aplicado a la versión antigua.
  if (cves.length && vulnerable.every((p) => p.hasLog && cves.every((c) => p.found.includes(c))))
    return result(
      'unconfirmed',
      'La versión es anterior, pero el registro de cambios ya menciona estos CVE: revisar a mano.',
      { packages },
    );
  // KernelCare: el núcleo puede estar parcheado en caliente. Se decide por la versión efectiva que
  // informa KernelCare (kcarectl --uname), no por la lista de CVE: un núcleo puede tener más de mil y
  // al servidor solo se envían 60.
  const kernel = vulnerable.find((p) => p.pkg === '@kernel');
  // Sin versión corregida publicada no hay parche que KernelCare pueda aplicar: el fallo sigue abierto.
  if (kernel && kernel.verdict === 'nofix')
    return result('confirmed', 'Núcleo en uso ' + kernel.installed + ', sin corrección publicada.', {
      packages,
    });
  if (kernel && parsed.kcare.installed) {
    if (!parsed.kcare.uname)
      return result(
        'unconfirmed',
        'Tiene KernelCare, pero la cuenta no puede consultar su versión efectiva.',
        {
          packages,
        },
      );
    const effective = parsed.kcare.uname.replace(/\.(x86_64|aarch64|i686|noarch)$/, '');
    const patched = (rpm ? compareRpm : compareDpkg)(effective, kernel.fixed) >= 0;
    const others = [...new Set(vulnerable.filter((p) => p.pkg !== '@kernel').map((p) => p.pkg))];
    if (!patched)
      return result(
        'confirmed',
        'KernelCare eleva el núcleo en uso a ' +
          effective +
          ', pero la versión corregida es ' +
          kernel.fixed +
          '.',
        { packages },
      );
    if (!others.length)
      return result('dismissed', 'KernelCare ya eleva el núcleo en uso a ' + effective + '.', { packages });
    return result(
      'confirmed',
      'KernelCare ya parchea el núcleo en uso (' +
        effective +
        '); quedan sin actualizar: ' +
        others.join(', ') +
        '.',
      { packages, kernelPatched: true },
    );
  }
  if (kernel)
    return result(
      'confirmed',
      'Núcleo en uso ' + kernel.installed + ', anterior a la corregida ' + kernel.fixed + '.',
      { packages },
    );
  const nofix = vulnerable.every((p) => p.verdict === 'nofix');
  return result(
    'confirmed',
    finding.type === 'obsolete'
      ? 'Siguen instaladas: ' + [...new Set(vulnerable.map((p) => p.pkg))].join(', ') + '.'
      : nofix
        ? 'Paquete instalado y sin corrección publicada.'
        : 'Versión instalada anterior a la corregida según el servidor y Observatorio.',
    { packages },
  );
}

// Huella de lo que se comprobó: si cambia la versión corregida (aviso nuevo), la confirmación caduca.
function signatureOf(finding) {
  return checksOf(finding)
    .map((c) => c.pkg + '=' + c.fixed)
    .sort()
    .join(';');
}

module.exports = { buildData, parse, judge, checksOf, signatureOf, MAX_LINES };
