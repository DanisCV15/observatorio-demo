'use strict';
// Avisos estructurados de OSV (Debian, Ubuntu, AlmaLinux) descargados y filtrados en local.
// No se envía ningún dato del inventario: se descargan los volcados públicos por versión de
// sistema, se guardan solo los avisos de paquetes instalados y se comparan las versiones aquí.
const fs = require('node:fs'),
  path = require('node:path');
const { forEachEntry } = require('./zip.cjs');
const { compareDpkg, compareRpm } = require('./versions.cjs');
const download = require('./download.cjs');

const BASE = 'https://osv-vulnerabilities.storage.googleapis.com/';
const FULL_EVERY_MS = 7 * 24 * 3600e3;
const INCREMENTAL_EVERY_MS = 20 * 3600e3;
const MAX_INCREMENTAL = 1500;
// Formato del almacén local; al cambiar (2: se añade vector4 con CVSS 4.0) se fuerza una descarga
// completa para que los avisos ya guardados recojan los campos nuevos.
const STORE_FORMAT = 2;

// ---------- Sistema operativo → ecosistema de OSV ----------
function targetOf(os) {
  const s = String(os || '');
  let m;
  if ((m = s.match(/Debian GNU\/Linux (\d+)/))) {
    const v = Number(m[1]);
    return { family: 'deb', ecosystem: `Debian:${v}`, bucket: `Debian:${v}`, top: 'Debian', eol: v < 11 };
  }
  if ((m = s.match(/Ubuntu (\d+\.\d+)(?:\.\d+)? LTS/)))
    return { family: 'deb', ecosystem: `Ubuntu:${m[1]}:LTS`, bucket: `Ubuntu:${m[1]}:LTS`, top: 'Ubuntu' };
  if ((m = s.match(/AlmaLinux (\d+)/)))
    return { family: 'rpm', ecosystem: `AlmaLinux:${m[1]}`, bucket: 'AlmaLinux', top: 'AlmaLinux' };
  if (/CentOS Linux 7|CentOS Linux release 7/.test(s))
    return {
      family: 'rpm',
      ecosystem: null,
      eol: true,
      eolNote: 'CentOS 7 dejó de recibir actualizaciones de seguridad el 30-06-2024.',
    };
  return null;
}

// ---------- Paquete binario Debian/Ubuntu → paquete fuente que usa OSV ----------
// El inventario recoge nombres binarios; OSV publica por paquete fuente. Se prueban el propio
// nombre, una tabla de equivalencias conocidas y el nombre sin sufijos habituales.
const DEB_SOURCES = [
  [/^(openssl|libssl\d.*|libcrypto.*)$/, 'openssl'],
  [/^(libc6.*|libc-bin|libc-dev-bin|libc-l10n|locales|glibc.*)$/, 'glibc'],
  [/^openssh-(client|server|sftp-server|tests)$/, 'openssh'],
  [/^(apache2.*|libapache2-mod-.*)$/, 'apache2'],
  [/^(libgnutls.*|gnutls-bin)$/, 'gnutls28'],
  [/^(systemd.*|libsystemd\d|libudev\d|udev|libpam-systemd|libnss-systemd)$/, 'systemd'],
  [/^(bind9.*|libbind.*|dnsutils)$/, 'bind9'],
  [/^(nginx.*|libnginx-mod-.*)$/, 'nginx'],
  [/^(exim4.*)$/, 'exim4'],
  [/^(dovecot-.*)$/, 'dovecot'],
  [/^(postfix.*)$/, 'postfix'],
  [/^(proftpd.*)$/, 'proftpd-dfsg'],
  [/^(pure-ftpd.*)$/, 'pure-ftpd'],
  [/^(redis.*)$/, 'redis'],
  [/^(clamav.*|libclamav\d+)$/, 'clamav'],
  [/^(libnftables\d|nftables)$/, 'nftables'],
  [/^(iptables|libip4tc\d|libip6tc\d|libxtables\d+)$/, 'iptables'],
  [/^(libsudo.*|sudo.*)$/, 'sudo'],
  [/^(libcurl.*|curl)$/, 'curl'],
  [/^(libxml2.*)$/, 'libxml2'],
  [/^(libgs\d+.*|ghostscript.*)$/, 'ghostscript'],
];
const DEB_META =
  /^(linux-image-(generic|amd64|lowlatency|virtual|cloud-amd64)|linux-(generic|virtual|lowlatency)|php|php-.*)$/;
function debCandidates(name) {
  const base = name.replace(/:[a-z0-9]+$/, '');
  if (DEB_META.test(base)) return [];
  const out = new Set([base]);
  for (const [re, source] of DEB_SOURCES) if (re.test(base)) out.add(source);
  let m;
  if ((m = base.match(/^(?:lib)?(php\d+\.\d+)(?:-.*)?$/))) out.add(m[1]);
  if ((m = base.match(/^(?:libpython|python)(3\.\d+)(?:-.*)?$/))) out.add('python' + m[1]);
  if ((m = base.match(/^(?:mariadb|libmariadb)/))) out.add('mariadb').add('mariadb-10.5');
  if ((m = base.match(/^(?:mysql-.*|libmysqlclient\d+)$/))) out.add('mysql-8.0');
  if ((m = base.match(/^(postgresql-\d+)/))) out.add(m[1]);
  if ((m = base.match(/^(openjdk-\d+)-/))) out.add(m[1]);
  if ((m = base.match(/^linux-(?:image|modules)(?:-extra)?-(\d+\.\d+\.\d+-\d+)-(\w+)$/)))
    out.add('linux').add(m[2] === 'lowlatency' ? 'linux-lowlatency' : 'linux');
  const stripped = base.replace(
    /-(bin|common|data|utils|dev|doc|server|client|core|libs?|tools|daemon|runtime|modules?)$/,
    '',
  );
  if (stripped !== base) out.add(stripped);
  return [...out];
}

// ---------- Reglas rpm (AlmaLinux) ----------
// Familia de un paquete rpm, para agrupar en una sola acción ("actualizar php", "actualizar kernel").
function rpmFamily(name) {
  if (/^kernel(-.*)?$/.test(name)) return 'kernel';
  if (/^(httpd(-.*)?|mod_ssl|mod_ldap|mod_proxy_html|mod_session)$/.test(name)) return 'httpd';
  let base = name;
  for (let i = 0; i < 3; i++)
    base = base.replace(
      /-(libs|devel|common|core|modules|tools|filesystem|cli|fpm|utils|server|client|data|doc|clients|headers|lite|chroot|dnssec-utils|license)$/,
      '',
    );
  return base;
}
// Solo se evalúan paquetes de los repositorios de la distribución (release con .elN). Un paquete
// de terceros (nodesource, Plesk, cPanel EA, alt-php…) no se corrige con los avisos de AlmaLinux.
const fromDistro = (version) => /\.el\d+/.test(String(version).split('-').slice(1).join('-'));
const isModule = (version) => /\.module[_+]el\d/.test(version);
const streamOf = (version) =>
  String(version).replace(/^\d+:/, '').split('-')[0].split('.').slice(0, 2).join('.');
// Un aviso de un flujo de módulo (p. ej. php:8.3) no aplica a otra rama (php 8.0).
function sameStream(installed, fixed) {
  if (!fixed || (!isModule(installed) && !isModule(fixed))) return true;
  return streamOf(installed) === streamOf(fixed);
}

// Paquetes que quedaron de una versión anterior de Debian tras actualizar el sistema
// (p. ej. libssl0.9.8 de Debian 6 en un Debian 11). No reciben parches: hay que retirarlos.
const DEBIAN_OLD = {
  'Debian:11': /\+deb([5-9]|10)u\d|squeeze|wheezy|jessie|stretch|buster|~bpo([5-9]|10)\+/,
};
function obsoleteDeb(version, ecosystem) {
  return !!DEBIAN_OLD[ecosystem]?.test(version);
}
// Estado del núcleo: el que se ejecuta, el más nuevo instalado y si hay parcheo en caliente.
function kernelInfo(asset, target) {
  const running = String(asset.runningKernel || '').trim();
  const cmp = target.family === 'deb' ? compareDpkg : compareRpm;
  const kernels = (asset.packages || []).filter((p) =>
    target.family === 'deb' ? /^linux-image-\d/.test(p.name) : /^kernel(-core)?$/.test(p.name),
  );
  const newest = kernels.map((p) => String(p.version)).sort((a, b) => cmp(b, a))[0] || null;
  const kernelcare =
    (asset.packages || []).some((p) => /^(kernelcare|kcare)$/.test(p.name)) ||
    (asset.securityServices || asset.activeServices || []).some((s) => /kcare|kernelcare/i.test(s.unit));
  return { running, newest, kernelcare };
}

function packagesOf(asset, target) {
  // epoch (rpm) y source (deb) llegan del inventario desde que la consulta los recoge; los
  // inventarios anteriores no los tienen y se sigue usando la comparación aproximada y la tabla.
  const list = (asset.packages || []).map((p) => {
    const epoch = /^\d+$/.test(String(p.epoch ?? '')) ? String(p.epoch) : null;
    return {
      name: String(p.name).replace(/:[a-z0-9]+$/, ''),
      version: String(p.version),
      evr: epoch !== null && target.family === 'rpm' ? epoch + ':' + p.version : String(p.version),
      source:
        target.family === 'deb' && /^[a-z0-9][a-z0-9+.-]*$/.test(String(p.source || '')) ? p.source : null,
    };
  });
  const running = String(asset.runningKernel || '').trim();
  // Núcleo: importa el que está en ejecución, no los instalados de reserva.
  if (target.family === 'deb' && running)
    return list.filter(
      (p) =>
        (!/^linux-(image|modules)/.test(p.name) || p.name.includes(running)) &&
        !obsoleteDeb(p.version, target.ecosystem),
    );
  if (target.family === 'rpm' && running) {
    const runningVersion = running.replace(/\.(x86_64|aarch64|noarch)$/, '');
    return list.map((p) =>
      /^kernel(-core|-modules)?$/.test(p.name)
        ? { ...p, version: runningVersion, evr: '0:' + runningVersion, running: true }
        : p,
    );
  }
  return list;
}
// deb: el aviso usa el paquete fuente. Si el inventario lo trae, es el dato real; si no, se deduce.
function candidatesFor(name, family, source = null) {
  if (family !== 'deb') return [name];
  if (source) return DEB_META.test(name.replace(/:[a-z0-9]+$/, '')) ? [] : [source];
  return debCandidates(name);
}

// ---------- Qué hay que descargar ----------
function wanted(assets) {
  const buckets = new Map();
  for (const asset of assets) {
    const target = targetOf(asset.os);
    if (!target?.bucket) continue;
    const entry = buckets.get(target.bucket) || {
      bucket: target.bucket,
      top: target.top,
      ecosystems: new Set(),
      names: new Set(),
    };
    entry.ecosystems.add(target.ecosystem);
    for (const p of packagesOf(asset, target))
      for (const c of candidatesFor(p.name, target.family, p.source)) entry.names.add(c);
    buckets.set(target.bucket, entry);
  }
  return buckets;
}

// ---------- Registro OSV → versión compacta guardada ----------
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
function cvesOf(r) {
  return [...new Set([r.id, ...(r.aliases || []), ...(r.upstream || []), ...(r.related || [])])].filter((x) =>
    CVE_RE.test(x),
  );
}
function labelOf(r) {
  const m = String(r.summary || '').match(/^(Critical|Important|Moderate|Low)\b/i);
  if (m) return m[1].toLowerCase();
  const p =
    r.database_specific?.severity ||
    r.affected?.find((a) => a.ecosystem_specific?.ubuntu_priority)?.ecosystem_specific?.ubuntu_priority;
  return p ? String(p).toLowerCase() : null;
}
function compact(r, want) {
  if (r.withdrawn) return null;
  const affected = [];
  for (const a of r.affected || []) {
    if (!a.package || !want.ecosystems.has(a.package.ecosystem) || !want.names.has(a.package.name)) continue;
    const urgency = a.ecosystem_specific?.urgency || null;
    if (urgency === 'unimportant') continue;
    affected.push({
      e: a.package.ecosystem,
      n: a.package.name,
      r: (a.ranges || []).filter((x) => x.type === 'ECOSYSTEM').map((x) => x.events),
      v: Array.isArray(a.versions) && a.versions.length <= 300 ? a.versions : undefined,
      u: urgency || undefined,
    });
  }
  if (!affected.length) return null;
  return {
    id: r.id,
    cves: cvesOf(r),
    summary: String(r.summary || r.details || '').slice(0, 240),
    // Se guardan ambos vectores si el aviso los trae: priority.cjs prefiere v4 y cae a v3.
    vector: (r.severity || []).find((s) => s.type === 'CVSS_V3')?.score,
    vector4: (r.severity || []).find((s) => s.type === 'CVSS_V4')?.score,
    label: labelOf(r),
    published: r.published,
    modified: r.modified,
    affected,
  };
}

// ---------- Almacén local de avisos filtrados ----------
function storeFile(dir, bucket) {
  return path.join(dir, bucket.replace(/[^A-Za-z0-9.-]/g, '_') + '.json');
}
function loadStore(dir, bucket) {
  try {
    return JSON.parse(fs.readFileSync(storeFile(dir, bucket), 'utf8'));
  } catch {
    return null;
  }
}
function saveStore(dir, data) {
  fs.mkdirSync(dir, { recursive: true });
  const file = storeFile(dir, data.bucket);
  fs.writeFileSync(file + '.tmp', JSON.stringify(data));
  fs.renameSync(file + '.tmp', file);
}

async function fullSync(dir, want, { fetcher = download } = {}) {
  const zip = path.join(dir, want.bucket.replace(/[^A-Za-z0-9.-]/g, '_') + '.zip');
  fs.mkdirSync(dir, { recursive: true });
  try {
    await fetcher.toFile(BASE + encodeURIComponent(want.bucket) + '/all.zip', zip, { maxBytes: 600e6 });
    const records = [];
    let latest = '';
    forEachEntry(zip, (_name, read) => {
      const raw = JSON.parse(read());
      if (raw.modified > latest) latest = raw.modified;
      const c = compact(raw, want);
      if (c) records.push(c);
    });
    const data = {
      bucket: want.bucket,
      format: STORE_FORMAT,
      fullAt: new Date().toISOString(),
      incrementalAt: new Date().toISOString(),
      latestModified: latest,
      names: [...want.names].sort(),
      ecosystems: [...want.ecosystems].sort(),
      records,
    };
    saveStore(dir, data);
    return { bucket: want.bucket, mode: 'full', records: records.length };
  } finally {
    fs.rmSync(zip, { force: true });
    fs.rmSync(zip + '.part', { force: true });
  }
}

async function incrementalSync(dir, want, data, { fetcher = download } = {}) {
  const csv = await fetcher.text(BASE + encodeURIComponent(want.top) + '/modified_id.csv', {
    maxBytes: 40e6,
  });
  const changed = [];
  for (const line of csv.split('\n')) {
    const [modified, id] = line.trim().split(',');
    if (!modified || !id) continue;
    if (modified <= data.latestModified) break; // el índice va de más reciente a más antiguo
    changed.push({ modified, id });
    if (changed.length > MAX_INCREMENTAL) return fullSync(dir, want, { fetcher });
  }
  const byId = new Map(data.records.map((r) => [r.id, r]));
  let updated = 0,
    index = 0;
  const worker = async () => {
    while (index < changed.length) {
      const { id } = changed[index++];
      if (!/^[A-Za-z0-9:._-]{1,100}$/.test(id)) continue;
      try {
        const raw = JSON.parse(
          await fetcher.text(BASE + encodeURIComponent(want.top) + '/' + encodeURIComponent(id) + '.json', {
            maxBytes: 5e6,
          }),
        );
        const c = compact(raw, want);
        if (c) byId.set(c.id, c), updated++;
        else if (byId.delete(raw.id)) updated++;
      } catch (e) {
        if (e.status !== 404) throw e;
      }
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  data.records = [...byId.values()];
  if (changed.length) data.latestModified = changed[0].modified;
  data.incrementalAt = new Date().toISOString();
  saveStore(dir, data);
  return { bucket: want.bucket, mode: 'incremental', changed: changed.length, updated };
}

// Decide para cada versión de sistema si basta una actualización incremental o hace falta la completa
// (primera vez, una semana desde la última, o paquetes nuevos en el inventario).
async function sync(dir, assets, { force = false, fetcher = download, now = Date.now } = {}) {
  const results = [];
  for (const want of wanted(assets).values()) {
    const data = loadStore(dir, want.bucket);
    const names = new Set(data?.names || []),
      ecos = new Set(data?.ecosystems || []);
    const needsFull =
      !data ||
      force === 'full' ||
      data.format !== STORE_FORMAT ||
      now() - Date.parse(data.fullAt) > FULL_EVERY_MS ||
      [...want.names].some((n) => !names.has(n)) ||
      [...want.ecosystems].some((e) => !ecos.has(e));
    try {
      if (needsFull) results.push(await fullSync(dir, want, { fetcher }));
      else if (force || now() - Date.parse(data.incrementalAt) > INCREMENTAL_EVERY_MS)
        results.push(await incrementalSync(dir, want, data, { fetcher }));
      else results.push({ bucket: want.bucket, mode: 'skipped' });
    } catch (e) {
      results.push({ bucket: want.bucket, mode: 'error', error: e.message });
    }
  }
  return results;
}

// ---------- Cruce con el inventario ----------
function affectedBy(version, entry, cmp) {
  if (entry.v?.includes(version)) return { affected: true, fixed: null };
  for (const events of entry.r) {
    let introduced = null,
      fixed = null,
      last = null;
    for (const e of events) {
      if (e.introduced !== undefined) introduced = e.introduced;
      if (e.fixed !== undefined) fixed = e.fixed;
      if (e.last_affected !== undefined) last = e.last_affected;
    }
    if (introduced === null) continue;
    if (introduced !== '0' && cmp(version, introduced) < 0) continue;
    if (fixed !== null) {
      if (cmp(version, fixed) < 0) return { affected: true, fixed };
      continue;
    }
    if (last !== null) {
      if (cmp(version, last) <= 0) return { affected: true, fixed: null };
      continue;
    }
    return { affected: true, fixed: null };
  }
  return { affected: false };
}

function evaluate(dir, assets) {
  const stores = new Map(),
    indexes = new Map();
  const index = (bucket) => {
    if (indexes.has(bucket)) return indexes.get(bucket);
    const data = loadStore(dir, bucket);
    stores.set(bucket, data);
    const map = new Map();
    for (const r of data?.records || [])
      for (const a of r.affected) {
        const key = a.e + '|' + a.n;
        if (!map.has(key)) map.set(key, []);
        map.get(key).push({ record: r, entry: a });
      }
    indexes.set(bucket, map);
    return map;
  };
  const findings = [],
    coverage = [];
  for (const asset of assets) {
    const target = targetOf(asset.os);
    if (!target) {
      coverage.push({ alias: asset.alias, os: asset.os, status: 'unsupported' });
      continue;
    }
    if (target.eol && !target.bucket) {
      findings.push({
        key: `${asset.alias}|eol`,
        alias: asset.alias,
        type: 'eol',
        title: 'Sistema operativo sin soporte de seguridad',
        detail: target.eolNote,
        os: asset.os,
        cves: [],
        fixAvailable: false,
      });
      coverage.push({ alias: asset.alias, os: asset.os, status: 'eol' });
      continue;
    }
    const map = index(target.bucket),
      data = stores.get(target.bucket);
    if (!data) {
      coverage.push({ alias: asset.alias, os: asset.os, status: 'pending-sync', bucket: target.bucket });
      continue;
    }
    let approximate = false;
    const cmp =
      target.family === 'deb'
        ? compareDpkg
        : (a, b) => compareRpm(a, b, { onEpochIgnored: () => (approximate = true) });
    const groups = new Map(),
      strayLibs = new Map();
    const packages = packagesOf(asset, target);
    for (const p of packages) {
      if (target.family === 'rpm' && !fromDistro(p.version)) continue;
      for (const candidate of candidatesFor(p.name, target.family, p.source)) {
        for (const { record, entry } of map.get(target.ecosystem + '|' + candidate) || []) {
          approximate = false;
          const hit = affectedBy(p.evr, entry, cmp);
          if (!hit.affected) continue;
          if (target.family === 'rpm' && !sameStream(p.version, hit.fixed)) continue;
          // deb: si el paquete fuente se ha deducido por equivalencia y la rama no coincide
          // (libssl1.0.0 1.0.2 frente a openssl 3.0), no es el mismo paquete: no se compara.
          if (
            target.family === 'deb' &&
            candidate !== p.name &&
            hit.fixed &&
            streamOf(p.version) !== streamOf(hit.fixed)
          ) {
            if (/^lib/.test(p.name))
              strayLibs.set(p.name, { name: p.name, installed: p.version, fixed: null });
            continue;
          }
          // Una acción por paquete fuente (deb) o por familia de paquetes (rpm).
          const groupKey = target.family === 'deb' ? candidate : rpmFamily(p.name);
          const g = groups.get(groupKey) || {
            key: `${asset.alias}|${groupKey}`,
            alias: asset.alias,
            type: 'package',
            group: groupKey,
            packages: new Map(),
            advisories: new Map(),
            cves: new Set(),
            fixAvailable: false,
            approximate: false,
            kernelRunning: false,
          };
          // Versión corregida a la que hay que llegar: la más alta de todos los avisos que aplican.
          const prev = g.packages.get(p.name);
          const target_ =
            prev?.fixed && hit.fixed
              ? cmp(prev.fixed, hit.fixed) >= 0
                ? prev.fixed
                : hit.fixed
              : prev?.fixed || hit.fixed;
          g.packages.set(p.name, {
            name: p.name,
            installed: p.version,
            fixed: target_,
            running: !!p.running,
            // Desde cuándo consta como vulnerable: el aviso publicado más antiguo que le aplica.
            published:
              prev?.published && (!record.published || prev.published <= record.published)
                ? prev.published
                : record.published || prev?.published || null,
          });
          g.advisories.set(record.id, {
            id: record.id,
            summary: record.summary,
            vector: record.vector,
            vector4: record.vector4,
            label: record.label,
            urgency: entry.u,
            fixed: hit.fixed,
            published: record.published,
          });
          for (const c of record.cves) g.cves.add(c);
          if (hit.fixed) g.fixAvailable = true;
          if (approximate) g.approximate = true;
          if (p.running) g.kernelRunning = true;
          groups.set(groupKey, g);
        }
      }
    }
    const kernel = kernelInfo(asset, target);
    for (const g of groups.values()) {
      const finding = {
        ...g,
        packages: [...g.packages.values()],
        advisories: [...g.advisories.values()],
        cves: [...g.cves],
        os: asset.os,
      };
      if (['kernel', 'linux', 'linux-lowlatency'].includes(g.group)) {
        const needed = finding.packages.map((p) => p.fixed).filter(Boolean);
        finding.kernel = {
          ...kernel,
          // Ya hay instalado un núcleo que corrige todo: basta con reiniciar en él.
          rebootFixes:
            !!kernel.newest &&
            needed.length > 0 &&
            needed.every((f) => (target.family === 'deb' ? compareDpkg : compareRpm)(kernel.newest, f) >= 0),
        };
      }
      findings.push(finding);
    }
    if (target.family === 'deb') {
      const old = (asset.packages || [])
        .filter((p) => obsoleteDeb(String(p.version), target.ecosystem))
        .map((p) => ({ name: String(p.name).replace(/:[a-z0-9]+$/, ''), installed: p.version, fixed: null }));
      for (const lib of strayLibs.values()) if (!old.some((o) => o.name === lib.name)) old.push(lib);
      if (old.length)
        findings.push({
          key: `${asset.alias}|obsoletos`,
          alias: asset.alias,
          type: 'obsolete',
          group: 'paquetes obsoletos',
          title: 'Paquetes de versiones anteriores de Debian todavía instalados',
          detail:
            'Bibliotecas de una versión anterior del sistema que siguen instaladas. No reciben parches de seguridad. Comprueba si algún programa las usa (apt-cache rdepends --installed) y desinstálalas (apt-get purge).',
          packages: old,
          advisories: [],
          cves: [],
          fixAvailable: true,
          os: asset.os,
        });
    }
    coverage.push({
      alias: asset.alias,
      os: asset.os,
      status: 'checked',
      bucket: target.bucket,
      packages: packages.length,
      syncedAt: data.incrementalAt,
    });
  }
  return { findings, coverage };
}

module.exports = {
  targetOf,
  debCandidates,
  rpmFamily,
  sameStream,
  fromDistro,
  wanted,
  compact,
  sync,
  evaluate,
  affectedBy,
  cvesOf,
};
