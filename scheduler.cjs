'use strict';
// Inventario total programado: ejecuta una revisión completa a la hora configurada (zona horaria incluida).
const fs = require('node:fs'),
  path = require('node:path');

const RETRY_MS = 10 * 60 * 1000,
  MAX_RETRIES = 3;

function parts(ms, timeZone) {
  const f = new Intl.DateTimeFormat('en-US', {
    timeZone,
    hourCycle: 'h23',
    year: 'numeric',
    month: 'numeric',
    day: 'numeric',
    hour: 'numeric',
    minute: 'numeric',
    second: 'numeric',
  });
  const o = {};
  for (const p of f.formatToParts(new Date(ms))) o[p.type] = Number(p.value);
  return o;
}
function offsetAt(ms, timeZone) {
  const p = parts(ms, timeZone);
  return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second) - Math.floor(ms / 1000) * 1000;
}
// Instante UTC en que la hora local de timeZone es hour:00 del día y/m/d (d puede desbordar).
function localToUtc(y, m, d, hour, timeZone) {
  const guess = Date.UTC(y, m - 1, d, hour);
  let t = guess - offsetAt(guess, timeZone);
  t = guess - offsetAt(t, timeZone);
  return t;
}
function nextRunAfter(nowMs, hour, timeZone) {
  const p = parts(nowMs, timeZone);
  for (let k = 0; k < 3; k++) {
    const t = localToUtc(p.year, p.month, p.day + k, hour, timeZone);
    if (t > nowMs) return new Date(t);
  }
  throw Error('No se pudo calcular la próxima ejecución.');
}

function remoteAliases(config, triage, ipExcluded) {
  return triage
    .inventory()
    .filter((a) => a.account === config.sshUser && !ipExcluded(config, a.ip))
    .map((a) => a.alias);
}

function createScheduler({
  config,
  verifier,
  aliases,
  now = () => Date.now(),
  setTimer = setTimeout,
  clearTimer = clearTimeout,
  file,
  busy = () => !!verifier.status().active,
}) {
  const cfg = config.schedule?.fullInventory || {};
  let timer = null,
    target = 0,
    stopped = true;
  const read = () => {
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8')) || {};
    } catch {
      return {};
    }
  };
  const save = (data) => {
    if (!file) return;
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, JSON.stringify(data, null, 2));
    } catch {
      console.error('No se pudo guardar el estado del inventario programado.');
    }
  };
  const nextRun = () => nextRunAfter(now(), cfg.hour, cfg.timeZone);
  function arm(ms, fn) {
    timer = setTimer(fn, ms);
    timer?.unref?.();
  }
  function scheduleNext() {
    if (stopped) return;
    target = nextRunAfter(Math.max(now(), target) + 1000, cfg.hour, cfg.timeZone).getTime();
    arm(Math.max(0, target - now()), fire);
  }
  function fire() {
    if (stopped) return;
    // Un temporizador puede saltar unos ms antes: solo reprograma el resto.
    if (now() < target) return arm(target - now(), fire);
    attempt(0);
  }
  function attempt(n) {
    if (stopped) return;
    const at = new Date(now()).toISOString();
    if (busy()) {
      if (n < MAX_RETRIES) return arm(RETRY_MS, () => attempt(n + 1));
      save({
        lastRun: read().lastRun || null,
        lastAttempt: at,
        lastStatus: 'skipped',
        reason: 'revisión activa',
      });
      return scheduleNext();
    }
    try {
      verifier.start(null, aliases ? aliases() : undefined);
      save({ lastRun: at, lastAttempt: at, lastStatus: 'started' });
    } catch (e) {
      save({
        lastRun: read().lastRun || null,
        lastAttempt: at,
        lastStatus: 'error',
        reason: String(e.message || e),
      });
    }
    scheduleNext();
  }
  return {
    start() {
      if (!cfg.enabled || !stopped) return;
      stopped = false;
      scheduleNext();
    },
    stop() {
      stopped = true;
      if (timer) clearTimer(timer);
      timer = null;
    },
    nextRun,
  };
}
module.exports = { createScheduler, nextRunAfter, remoteAliases };
