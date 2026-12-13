'use strict';
// Configuración local de Observatorio. config.local.json no se sube a Git; si falta, se usan
// valores por defecto seguros (sin servidores autorizados, sin correo ni confirmación automática).
const fs = require('node:fs'),
  path = require('node:path');

const defaults = {
  port: 8765,
  sshUser: 'inventario_ro',
  maxConcurrentSessions: 3,
  excludeIpPrefixes: ['192.168.0.0/16'],
  approvedHosts: [],
  criticality: {},
  notifications: { windows: true, email: false, minPriority: 'alta' },
  confirmation: { auto: false },
};

// Dirección IPv4 o IPv6 como { bits, value } (value es BigInt), o null si no es válida.
function parseIp(text) {
  const s = String(text ?? '').trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const parts = s.split('.').map(Number);
    if (parts.some((n) => n > 255)) return null;
    return { bits: 32, value: parts.reduce((acc, n) => (acc << 8n) | BigInt(n), 0n) };
  }
  if (!s.includes(':') || !/^[0-9a-f:]+$/i.test(s)) return null;
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const groups = (h) => (h === '' ? [] : h.split(':'));
  const head = groups(halves[0]),
    tail = halves.length === 2 ? groups(halves[1]) : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const all = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  if (all.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return null;
  return { bits: 128, value: all.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g, 16)), 0n) };
}

// Regla de exclusión: CIDR (192.168.0.0/16, fd00::/8) o prefijo de octetos completos terminado en
// punto (192.168.). Devuelve una función ip → boolean, o null si la regla no es válida.
function parseExclusion(rule) {
  if (typeof rule !== 'string') return null;
  const r = rule.trim();
  if (/^(\d{1,3}\.){1,3}$/.test(r)) {
    if (
      r
        .split('.')
        .slice(0, -1)
        .some((n) => Number(n) > 255)
    )
      return null;
    return (ip) =>
      String(ip ?? '')
        .trim()
        .startsWith(r);
  }
  const m = /^([^/]+)\/(\d{1,3})$/.exec(r);
  const net = m && parseIp(m[1]);
  const len = m ? Number(m[2]) : NaN;
  if (!net || len > net.bits) return null;
  const shift = BigInt(net.bits - len);
  return (ip) => {
    const a = parseIp(ip);
    return !!a && a.bits === net.bits && a.value >> shift === net.value >> shift;
  };
}

// ¿Está la IP excluida por alguna regla de config.excludeIpPrefixes?
function ipExcluded(config, ip) {
  return (config.excludeIpPrefixes || []).some((rule) => parseExclusion(rule)?.(ip));
}

const isBool = (v) => typeof v === 'boolean';

function validate(config) {
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(config.sshUser)) throw Error('sshUser no válido en config.local.json');
  if (!Array.isArray(config.excludeIpPrefixes))
    throw Error('excludeIpPrefixes en config.local.json debe ser una lista, p. ej. ["192.168.0.0/16"].');
  for (const rule of config.excludeIpPrefixes)
    if (!parseExclusion(rule))
      throw Error(
        `excludeIpPrefixes no válido en config.local.json: ${JSON.stringify(rule)}. ` +
          'Usa notación CIDR ("10.1.0.0/16") o octetos completos terminados en punto ("192.168.").',
      );
  const { confirmation, notifications } = config;
  if (!isBool(confirmation.auto))
    throw Error('confirmation.auto en config.local.json debe ser true o false (sin comillas).');
  if (!isBool(notifications.windows))
    throw Error('notifications.windows en config.local.json debe ser true o false (sin comillas).');
  const email = notifications.email;
  if (email !== null && !isBool(email) && (typeof email !== 'object' || Array.isArray(email)))
    throw Error('notifications.email en config.local.json debe ser false o un objeto de correo.');
  if (email && typeof email === 'object' && email.enabled !== undefined && !isBool(email.enabled))
    throw Error('notifications.email.enabled en config.local.json debe ser true o false (sin comillas).');
}

const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStr = (v) => typeof v === 'string' && v.trim() !== '';
const isWinPath = (v) => typeof v === 'string' && /^[a-z]:[\\/]/i.test(v.trim());

// ¿Se ejecuta en Windows? El argumento permite probar las reglas de Linux desde Windows.
function isWindows(platform = process.platform) {
  return platform === 'win32';
}

// Valores por defecto que dependen de la plataforma o de otros campos.
function platformDefaults(local, platform) {
  const port = local.port ?? defaults.port;
  return {
    workspaceRoot: path.resolve(__dirname, '../..'),
    listen: { host: '127.0.0.1', port },
    tls: null,
    auth: { enabled: false, passwordHash: null, sessionHours: 12 },
    schedule: { fullInventory: { enabled: false, hour: 3, timeZone: 'Europe/Madrid' } },
    // mode: codex-queue (Codex de escritorio, solo Windows) o api (API de Claude; clave en data/claude-api-key).
    ai: { enabled: true, mode: 'codex-queue', api: {} },
    ssh: {
      // Windows sigue con el .ps1 hasta validar el ejecutor en Node; Linux usa el de Node.
      executor: isWindows(platform) ? 'powershell' : 'node',
      binary: isWindows(platform) ? 'C:\\WINDOWS\\System32\\OpenSSH\\ssh.exe' : '/usr/bin/ssh',
      knownHosts: null,
    },
  };
}

function validatePlatform(config, platform) {
  const { listen, tls, auth, schedule, ai, ssh } = config;
  if (!isStr(config.workspaceRoot))
    throw Error('workspaceRoot en config.local.json debe ser una ruta (texto no vacío).');
  if (!isStr(listen.host)) throw Error('listen.host en config.local.json debe ser un texto no vacío.');
  if (!Number.isInteger(listen.port) || listen.port < 1 || listen.port > 65535)
    throw Error('listen.port en config.local.json debe ser un puerto entre 1 y 65535.');
  if (tls !== null && !(isObj(tls) && isStr(tls.cert) && isStr(tls.key)))
    throw Error('tls en config.local.json debe ser null o un objeto con cert y key (rutas).');
  if (!isBool(auth.enabled))
    throw Error('auth.enabled en config.local.json debe ser true o false (sin comillas).');
  if (auth.passwordHash !== null && !isStr(auth.passwordHash))
    throw Error('auth.passwordHash en config.local.json debe ser null o un texto.');
  if (!Number.isFinite(auth.sessionHours) || auth.sessionHours <= 0)
    throw Error('auth.sessionHours en config.local.json debe ser un número de horas mayor que 0.');
  if (auth.enabled && !auth.passwordHash)
    throw Error('auth.enabled necesita passwordHash en config.local.json.');
  if (auth.enabled && !tls) throw Error('auth.enabled necesita tls (HTTPS) en config.local.json.');
  if (!['127.0.0.1', 'localhost', '::1'].includes(listen.host) && !auth.enabled)
    throw Error('listen.host distinto de 127.0.0.1 exige auth.enabled en config.local.json.');
  if (!Array.isArray(config.allowedHosts) || !config.allowedHosts.every(isStr))
    throw Error('allowedHosts en config.local.json debe ser una lista de textos, p. ej. ["host:8765"].');
  const full = schedule.fullInventory;
  if (!isBool(full.enabled))
    throw Error('schedule.fullInventory.enabled en config.local.json debe ser true o false (sin comillas).');
  if (!Number.isInteger(full.hour) || full.hour < 0 || full.hour > 23)
    throw Error('schedule.fullInventory.hour en config.local.json debe ser un entero entre 0 y 23.');
  if (!isStr(full.timeZone))
    throw Error('schedule.fullInventory.timeZone en config.local.json debe ser una zona horaria.');
  if (!isBool(ai.enabled))
    throw Error('ai.enabled en config.local.json debe ser true o false (sin comillas).');
  if (!['codex-queue', 'api'].includes(ai.mode))
    throw Error('ai.mode en config.local.json debe ser "codex-queue" o "api".');
  if (!isObj(ai.api)) throw Error('ai.api en config.local.json debe ser un objeto.');
  if (ai.api.model !== undefined && !/^claude-[a-z0-9.-]{1,60}$/.test(ai.api.model))
    throw Error('ai.api.model en config.local.json debe ser un modelo de Claude, p. ej. "claude-opus-5-5".');
  if (ai.api.effort !== undefined && !['low', 'medium', 'high', 'xhigh', 'max'].includes(ai.api.effort))
    throw Error('ai.api.effort en config.local.json debe ser low, medium, high, xhigh o max.');
  for (const k of ['maxSearches', 'maxFetches'])
    if (ai.api[k] !== undefined && !(Number.isInteger(ai.api[k]) && ai.api[k] >= 0 && ai.api[k] <= 20))
      throw Error(`ai.api.${k} en config.local.json debe ser un entero entre 0 y 20.`);
  if (!['node', 'powershell'].includes(ssh.executor))
    throw Error('ssh.executor en config.local.json debe ser "node" o "powershell".');
  if (!isStr(ssh.binary)) throw Error('ssh.binary en config.local.json debe ser una ruta.');
  if (ssh.knownHosts !== null && !isStr(ssh.knownHosts))
    throw Error('ssh.knownHosts en config.local.json debe ser null o una ruta.');
  if (!isWindows(platform)) {
    const email = config.notifications?.email;
    if (email && typeof email === 'object') {
      const pf = email.passwordFile;
      if (pf !== undefined && !isStr(pf))
        throw Error('notifications.email.passwordFile en config.local.json debe ser una ruta.');
      if (email.enabled === true && pf === undefined)
        throw Error(
          'notifications.email.passwordFile es obligatorio en Linux cuando el correo está activo (ruta del archivo con la contraseña SMTP; créalo con node tools/fijar-correo.cjs).',
        );
      if (pf !== undefined && !path.isAbsolute(pf))
        throw Error('notifications.email.passwordFile debe ser una ruta absoluta en Linux (' + pf + ').');
    }
  }
  if (!isWindows(platform)) {
    for (const [name, value] of [
      ['ssh.binary', ssh.binary],
      ['credentialsFile', config.credentialsFile],
      ['ssh.knownHosts', ssh.knownHosts],
      ['tls.cert', tls?.cert],
      ['tls.key', tls?.key],
    ])
      if (isWinPath(value)) throw Error(`${name}: ruta de Windows en un servidor Linux (${value}).`);
  }
}

function loadConfig(file = path.join(__dirname, 'config.local.json'), platform = process.platform) {
  let local = {};
  try {
    local = JSON.parse(fs.readFileSync(file, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    if (e.code !== 'ENOENT') throw Error('config.local.json no es un JSON válido: ' + e.message);
  }
  const base = { ...defaults, ...platformDefaults(local, platform) };
  const config = { ...base, ...local };
  // Objetos anidados: se fusionan con los valores por defecto (schedule, un nivel más).
  for (const key of ['notifications', 'confirmation', 'listen', 'auth', 'schedule', 'ai', 'ssh']) {
    if (local[key] !== undefined && !isObj(local[key]))
      throw Error(`${key} en config.local.json debe ser un objeto.`);
    config[key] = { ...base[key], ...(local[key] || {}) };
  }
  if (local.schedule?.fullInventory !== undefined && !isObj(local.schedule.fullInventory))
    throw Error('schedule.fullInventory en config.local.json debe ser un objeto.');
  config.schedule.fullInventory = {
    ...base.schedule.fullInventory,
    ...(local.schedule?.fullInventory || {}),
  };
  if (local.allowedHosts === undefined)
    config.allowedHosts = [`127.0.0.1:${config.listen.port}`, `localhost:${config.listen.port}`];
  validate(config);
  validatePlatform(config, platform);
  return config;
}

// Criticidad declarada de un servidor: alta | media | baja (media por defecto).
// Criticidad por alias o, si no lo hay, por IP (el config.local.json real la guarda por IP).
function criticalityOf(config, alias, ip) {
  const map = config.criticality || {};
  const value = Object.hasOwn(map, alias) ? map[alias] : ip && Object.hasOwn(map, ip) ? map[ip] : undefined;
  return ['alta', 'media', 'baja'].includes(value) ? value : 'media';
}

module.exports = { loadConfig, isWindows, criticalityOf, defaults, parseIp, parseExclusion, ipExcluded };
