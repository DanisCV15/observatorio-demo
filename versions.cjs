'use strict';
// Comparación de versiones de paquetes según los algoritmos de dpkg (Debian/Ubuntu) y rpm
// (AlmaLinux/RHEL). Devuelven <0, 0 o >0 como un comparador habitual.

// ---------- dpkg (deb-version(7), verrevcmp de dpkg/lib/dpkg/version.c) ----------
function dpkgOrder(c) {
  if (c === undefined) return 0;
  if (/[0-9]/.test(c)) return 0;
  if (/[A-Za-z]/.test(c)) return c.charCodeAt(0);
  if (c === '~') return -1;
  return c.charCodeAt(0) + 256;
}
function verrevcmp(a, b) {
  let i = 0,
    j = 0;
  while (i < a.length || j < b.length) {
    let firstDiff = 0;
    while ((i < a.length && !/[0-9]/.test(a[i])) || (j < b.length && !/[0-9]/.test(b[j]))) {
      const ac = dpkgOrder(i < a.length && !/[0-9]/.test(a[i]) ? a[i] : undefined);
      const bc = dpkgOrder(j < b.length && !/[0-9]/.test(b[j]) ? b[j] : undefined);
      if (ac !== bc) return ac - bc;
      if (i < a.length && !/[0-9]/.test(a[i])) i++;
      if (j < b.length && !/[0-9]/.test(b[j])) j++;
    }
    while (a[i] === '0') i++;
    while (b[j] === '0') j++;
    while (i < a.length && /[0-9]/.test(a[i]) && j < b.length && /[0-9]/.test(b[j])) {
      if (!firstDiff) firstDiff = a.charCodeAt(i) - b.charCodeAt(j);
      i++;
      j++;
    }
    if (i < a.length && /[0-9]/.test(a[i])) return 1;
    if (j < b.length && /[0-9]/.test(b[j])) return -1;
    if (firstDiff) return firstDiff;
  }
  return 0;
}
function parseDpkg(v) {
  v = String(v).trim();
  let epoch = 0;
  const colon = v.indexOf(':');
  if (colon > 0 && /^\d+$/.test(v.slice(0, colon))) {
    epoch = Number(v.slice(0, colon));
    v = v.slice(colon + 1);
  }
  const dash = v.lastIndexOf('-');
  return dash > 0
    ? { epoch, upstream: v.slice(0, dash), revision: v.slice(dash + 1) }
    : { epoch, upstream: v, revision: '' };
}
function compareDpkg(a, b) {
  const x = parseDpkg(a),
    y = parseDpkg(b);
  if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  return verrevcmp(x.upstream, y.upstream) || verrevcmp(x.revision, y.revision);
}

// ---------- rpm (rpmvercmp de rpm/rpmio/rpmvercmp.c) ----------
const isDigit = (c) => c !== undefined && c >= '0' && c <= '9';
const isAlpha = (c) => c !== undefined && /[A-Za-z]/.test(c);
const isAlnum = (c) => isDigit(c) || isAlpha(c);
function rpmvercmp(a, b) {
  if (a === b) return 0;
  let i = 0,
    j = 0;
  while (i < a.length || j < b.length) {
    while (i < a.length && !isAlnum(a[i]) && a[i] !== '~' && a[i] !== '^') i++;
    while (j < b.length && !isAlnum(b[j]) && b[j] !== '~' && b[j] !== '^') j++;
    if (a[i] === '~' || b[j] === '~') {
      if (a[i] !== '~') return 1;
      if (b[j] !== '~') return -1;
      i++;
      j++;
      continue;
    }
    if (a[i] === '^' || b[j] === '^') {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (a[i] !== '^') return 1;
      if (b[j] !== '^') return -1;
      i++;
      j++;
      continue;
    }
    if (!(i < a.length && j < b.length)) break;
    const si = i,
      sj = j;
    let numeric;
    if (isDigit(a[i])) {
      while (isDigit(a[i])) i++;
      while (isDigit(b[j])) j++;
      numeric = true;
    } else {
      while (isAlpha(a[i])) i++;
      while (isAlpha(b[j])) j++;
      numeric = false;
    }
    let sa = a.slice(si, i),
      sb = b.slice(sj, j);
    if (!sb.length) return numeric ? 1 : -1;
    if (numeric) {
      sa = sa.replace(/^0+/, '');
      sb = sb.replace(/^0+/, '');
      if (sa.length !== sb.length) return sa.length - sb.length;
    }
    if (sa !== sb) return sa < sb ? -1 : 1;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}
function parseRpm(v) {
  v = String(v).trim();
  let epoch = null;
  const colon = v.indexOf(':');
  if (colon > 0 && /^\d+$/.test(v.slice(0, colon))) {
    epoch = Number(v.slice(0, colon));
    v = v.slice(colon + 1);
  }
  const dash = v.lastIndexOf('-');
  return dash > 0 ? { epoch, version: v.slice(0, dash), release: v.slice(dash + 1) } : { epoch, version: v, release: '' };
}
// El inventario rpm no recoge la época (%{EPOCH}). Si a uno de los dos lados le falta, se
// compara sin época y se marca el resultado como aproximado.
function compareRpm(a, b, { onEpochIgnored } = {}) {
  const x = parseRpm(a),
    y = parseRpm(b);
  if (x.epoch !== null && y.epoch !== null) {
    if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  } else if ((x.epoch || 0) !== (y.epoch || 0) && onEpochIgnored) onEpochIgnored();
  const v = rpmvercmp(x.version, y.version);
  if (v) return v;
  if (!x.release || !y.release) return 0;
  return rpmvercmp(x.release, y.release);
}

module.exports = { compareDpkg, compareRpm, rpmvercmp, verrevcmp, parseDpkg, parseRpm };
