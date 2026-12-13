'use strict';
// Avisos dormidos (data/dormidos.json): se duerme un hallazgo concreto (findingKey) con motivo y
// caducidad. Despierta solo al caducar, si sube de prioridad, si aparece un CVE nuevo o si entra
// en KEV. Escritura atómica (tmp + rename). Si el archivo está dañado se empieza vacío, se
// conserva como .danado y se avisa en la consola.
const fs = require('node:fs'),
  path = require('node:path');
const { LEVELS } = require('./priority.cjs');

const DAY = 86400000;
const DEFAULT_DAYS = 90;
const MAX_DAYS = 366;
const REMIND_DAYS = 7;
const CAUSES = ['manual', 'expired', 'priority', 'cve', 'kev'];

function fail(status, message) {
  const e = new Error(message);
  e.status = status;
  return e;
}

// Claves de hallazgo: «alias|grupo». Exigir la barra descarta __proto__, constructor y similares.
const validKey = (k) => typeof k === 'string' && k.length <= 300 && k.includes('|');

function createSleepStore({ file, now = () => new Date() }) {
  let warned = false;
  function warnOnce(message) {
    if (warned) return;
    warned = true;
    try {
      fs.copyFileSync(file, file + '.danado');
    } catch {}
    console.warn(`[dormidos] ${file}: ${message}; copia en ${file}.danado.`);
  }
  // Entradas en un objeto sin prototipo y saneadas: una entrada mal formada se descarta.
  function read() {
    let data;
    try {
      data = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!data || typeof data.entries !== 'object' || Array.isArray(data.entries)) throw Error('Formato no válido');
    } catch (e) {
      if (e.code !== 'ENOENT') warnOnce(`no se podía leer (${e.message}). Se empieza vacío`);
      return { version: 1, entries: Object.create(null) };
    }
    const entries = Object.create(null);
    let dropped = 0;
    for (const [k, e] of Object.entries(data.entries)) {
      if (!validKey(k) || !e || typeof e !== 'object' || e.key !== k || !Number.isFinite(Date.parse(e.until))) {
        dropped++;
        continue;
      }
      if (!Array.isArray(e.history)) e.history = [];
      entries[k] = e;
    }
    if (dropped) warnOnce(`${dropped} entrada(s) no válidas se ignoran`);
    return { ...data, entries };
  }
  function write(data) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file + '.tmp', JSON.stringify(data, null, 1));
    fs.renameSync(file + '.tmp', file);
  }
  const asleep = (e) => !e.wokenAt;
  const days = (d) => {
    const v = d === undefined || d === null || d === '' ? DEFAULT_DAYS : Number(d);
    if (!Number.isInteger(v) || v < 1 || v > MAX_DAYS) throw fail(400, `Los días deben estar entre 1 y ${MAX_DAYS}.`);
    return v;
  };
  const untilFrom = (n) => new Date(now().getTime() + n * DAY).toISOString();

  function list() {
    const t = now().getTime();
    return Object.values(read().entries).map((e) =>
      asleep(e) && Date.parse(e.until) <= t ? { ...e, expired: true } : e,
    );
  }
  function active() {
    return new Map(
      Object.values(read().entries)
        .filter(asleep)
        .map((e) => [e.key, e]),
    );
  }
  function sleep({ key, alias, title, reason, mitigation, days: d, noMigration, snapshot }) {
    if (!validKey(key)) throw fail(400, 'Clave de aviso no válida.');
    reason = typeof reason === 'string' ? reason.trim() : '';
    if (!reason) throw fail(400, 'El motivo es obligatorio.');
    const n = days(d);
    const data = read();
    const prev = data.entries[key];
    if (prev && asleep(prev)) throw fail(409, 'Este aviso ya está dormido.');
    const at = now().toISOString();
    const entry = {
      key,
      alias: String(alias || ''),
      title: String(title || ''),
      reason: reason.slice(0, 2000),
      mitigation: typeof mitigation === 'string' && mitigation.trim() ? mitigation.trim().slice(0, 4000) : '',
      noMigration: noMigration === true,
      sleptAt: at,
      until: untilFrom(n),
      snapshot: {
        priority: snapshot?.priority || null,
        score: snapshot?.score ?? null,
        cves: Array.isArray(snapshot?.cves) ? [...snapshot.cves] : [],
        kev: snapshot?.kev === true,
      },
      history: [...(prev?.history || []), { at, type: 'sleep' }],
    };
    data.entries[key] = entry;
    write(data);
    return entry;
  }
  function wakeIn(data, key, cause) {
    if (!validKey(key)) throw fail(400, 'Clave de aviso no válida.');
    const e = data.entries[key];
    if (!e || !asleep(e)) throw fail(409, 'Este aviso no está dormido.');
    if (!CAUSES.includes(cause)) throw fail(400, 'Causa no válida.');
    const at = now().toISOString();
    e.wokenAt = at;
    e.cause = cause;
    delete e.missing;
    e.history.push({ at, type: 'wake', cause });
    return e;
  }
  function wake(key, cause = 'manual') {
    const data = read();
    const e = wakeIn(data, key, cause);
    write(data);
    return e;
  }
  function renew(key, d) {
    if (!validKey(key)) throw fail(400, 'Clave de aviso no válida.');
    const n = days(d);
    const data = read();
    const e = data.entries[key];
    if (!e || !asleep(e)) throw fail(409, 'Este aviso no está dormido.');
    e.until = untilFrom(n);
    e.history.push({ at: now().toISOString(), type: 'renew' });
    write(data);
    return e;
  }
  function causeOf(e, f, t) {
    if (Date.parse(e.until) <= t) return 'expired';
    if (!f) return null;
    const s = e.snapshot || {};
    if (LEVELS.indexOf(f.priority) > LEVELS.indexOf(s.priority)) return 'priority';
    const known = new Set(s.cves || []);
    if ((f.cves || []).some((c) => !known.has(c))) return 'cve';
    if (f.kev === true && s.kev !== true) return 'kev';
    return null;
  }
  // findings: los hallazgos de la última evaluación ({key, priority, cves, kev}).
  function evaluate(findings = []) {
    const data = read();
    const before = JSON.stringify(data);
    const byKey = new Map(findings.map((f) => [f.key, f]));
    const t = now().getTime();
    const woken = [],
      expiring = [];
    for (const e of Object.values(data.entries)) {
      if (!asleep(e)) continue;
      const f = byKey.get(e.key);
      if (f) delete e.missing;
      else e.missing = true;
      const cause = causeOf(e, f, t);
      if (cause) woken.push({ entry: wakeIn(data, e.key, cause), cause });
      else if (Date.parse(e.until) - t <= REMIND_DAYS * DAY) expiring.push(e);
    }
    if (JSON.stringify(data) !== before) write(data);
    return { woken, expiring };
  }
  return { file, now, list, active, sleep, wake, renew, evaluate };
}

const RECENT_DAYS = 7;
// Una pasada de avisos con dormidos (la llama vulns.cjs tras evaluar):
//  1. evalúa los dormidos con los hallazgos actuales (despierta y guarda);
//  2. avisa de lo confirmado que no duerme (notifier.run, con su umbral y su registro);
//  3. avisa de los despertados (los de esta pasada y los recientes cuyo aviso falló) y de los
//     que caducan pronto. runEvents deduplica, así que repetirlos no reenvía nada.
// Los despertados a mano no se avisan: los despertó alguien desde el panel.
async function notifySleep({ store, notifier, findings = [] }) {
  // Un fallo de los dormidos no debe impedir avisar de lo confirmado.
  let woken = [],
    expiring = [];
  try {
    ({ woken, expiring } = store.evaluate(
      findings.map((f) => ({
        key: f.key,
        priority: f.priority,
        cves: f.cves || [],
        kev: Array.isArray(f.kev) ? f.kev.length > 0 : f.kev === true,
      })),
    ));
  } catch (e) {
    console.warn(`[dormidos] no se pudieron evaluar: ${e.message}`);
  }
  const asleep = store.active();
  const result = await notifier.run(
    findings.filter((f) => f.confirmation?.status === 'confirmed' && !asleep.has(f.key)),
  );
  const t = store.now().getTime();
  const recent = store
    .list()
    .filter((e) => e.wokenAt && e.cause !== 'manual' && t - Date.parse(e.wokenAt) <= RECENT_DAYS * DAY);
  const events = await notifier.runEvents([
    ...recent.map((entry) => ({ type: 'woken', entry, cause: entry.cause })),
    ...expiring.map((entry) => ({ type: 'expiring', entry })),
  ]);
  return { ...result, events, woken: woken.length, expiring: expiring.length };
}

module.exports = { createSleepStore, notifySleep, DEFAULT_DAYS, MAX_DAYS, REMIND_DAYS };
