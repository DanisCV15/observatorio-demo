#!/usr/bin/env node
'use strict';
// Da de alta, renombra o pasa a clave un servidor en los sitios que ssh-runner.cjs exige que coincidan:
//   inventario base (inventoryBaseline), data/inventory.js, approvedHosts/criticality/passwordHosts de
//   config.local.json. Solo «alta» y «asistente», en el servidor Linux, escriben además ssh_config y
//   known_hosts; nunca credenciales.txt del PC. El resto solo dice qué falta en ellos, sin mostrar su contenido.
// Sin --aplicar solo muestra el plan. Con --aplicar guarda antes una copia de cada archivo que cambia
// (<archivo>.antes-<orden>-<fecha>) y escribe en el mismo archivo (conserva propietario y permisos).
//
// Uso: node tools/anadir-servidor.cjs comprobar <alias>
//      node tools/anadir-servidor.cjs anadir --alias <alias> --ip <ip> --so <texto> [--puerto 22] [--criticidad alta]
//      node tools/anadir-servidor.cjs renombrar --de <alias actual> --a <alias nuevo>
//      node tools/anadir-servidor.cjs usar-clave <alias>
//   Solo en el servidor Linux (también escribe ssh_config y known_hosts; guía: docs/Alta-de-servidores.md):
//      node tools/anadir-servidor.cjs asistente          (preguntas paso a paso; recomendado)
//      node tools/anadir-servidor.cjs alta --alias <a> [--ip <ip> --so <texto> --puerto 22 --criticidad alta]
//                                          [--clave-host "ssh-ed25519 AAAA…"] [--aplicar]
//   Opciones comunes: [--aplicar] [--config <config.local.json>] [--inventario <inventory.js>] [--known-hosts <archivo>]
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadConfig, parseIp, ipExcluded } = require('../config.cjs');
const { parseHostBlock } = require('../ssh-runner.cjs');
const { realFile } = require('../inventory-file.cjs');
const { selectKnownHosts, LINUX_IDENTITY } = require('./exportar-ssh.cjs');

const APP_DIR = path.resolve(__dirname, '..');
const ALIAS = /^[A-Za-z0-9._-]+$/;
const CRITICALITY = ['alta', 'media', 'baja'];
const USAGE =
  'Uso: anadir-servidor.cjs comprobar <alias> | anadir --alias <a> --ip <ip> --so <texto> [--puerto 22] [--criticidad alta]' +
  ' | renombrar --de <alias> --a <alias> | usar-clave <alias> | asistente | alta --alias <a> [--clave-host <clave>]  [--aplicar] [--config <archivo>] [--inventario <archivo>] [--known-hosts <archivo>]';

function parseArgs(argv) {
  const [command, ...rest] = argv;
  if (!['comprobar', 'anadir', 'renombrar', 'usar-clave', 'alta', 'asistente'].includes(command)) throw Error(USAGE);
  const names = {
    '--alias': 'alias',
    '--ip': 'ip',
    '--so': 'os',
    '--puerto': 'port',
    '--criticidad': 'criticality',
    '--de': 'from',
    '--a': 'to',
    '--config': 'config',
    '--inventario': 'inventory',
    '--known-hosts': 'knownHosts',
    '--clave-host': 'hostKey',
  };
  const opts = { command, apply: false, config: path.join(APP_DIR, 'config.local.json') };
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === '--aplicar') {
      opts.apply = true;
      continue;
    }
    const key = names[rest[i]];
    if (!key) {
      if (rest[i].startsWith('--') || opts.alias !== undefined) throw Error(`Argumento desconocido: ${rest[i]}. ${USAGE}`);
      opts.alias = rest[i];
      continue;
    }
    if (rest[i + 1] === undefined) throw Error(`Falta el valor de ${rest[i]}.`);
    opts[key] = rest[++i];
  }
  for (const k of ['config', 'inventory', 'knownHosts']) if (opts[k]) opts[k] = path.resolve(opts[k]);
  return opts;
}

// --- Lectura y escritura de los tres archivos, conservando su formato ---

const SERVERS_START = 'const servers=[';
const SERVERS_END = '\n];\n';

function readInventory(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw Error(`No se puede leer el inventario de la app (${e.code || e.message}): ${file}`);
  }
  const start = text.indexOf(SERVERS_START);
  const end = start < 0 ? -1 : text.indexOf(SERVERS_END, start);
  if (start < 0 || end < 0) throw Error('inventory.js no tiene el formato esperado (const servers=[ … ];).');
  const servers = JSON.parse(text.slice(start + SERVERS_START.length - 1, end + 2));
  return {
    servers,
    render: (list) =>
      text.slice(0, start) + 'const servers=' + JSON.stringify(list, null, 2) + ';\n' + text.slice(end + SERVERS_END.length),
  };
}

function readJson(file, label) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw Error(`No se puede leer ${label} (${e.code || e.message}): ${file}`);
  }
  const bom = raw.startsWith('﻿') ? '﻿' : '';
  const eol = raw.includes('\r\n') ? '\r\n' : '\n';
  const trailing = /\r?\n$/.test(raw) ? eol : '';
  return {
    data: JSON.parse(raw.slice(bom.length)),
    render: (data) => bom + JSON.stringify(data, null, 2).replace(/\n/g, eol) + trailing,
  };
}

function load(opts) {
  const config = loadConfig(opts.config);
  const root = config.workspaceRoot;
  const paths = {
    config: opts.config,
    baseline: path.resolve(root, config.inventoryBaseline || ''),
    inventory: opts.inventory || realFile,
    credentials: config.credentialsFile ? path.resolve(root, config.credentialsFile) : null,
    knownHosts: opts.knownHosts || config.ssh?.knownHosts || path.join(os.homedir(), '.ssh', 'known_hosts'),
  };
  if (!config.inventoryBaseline) throw Error('Falta inventoryBaseline en config.local.json.');
  return {
    config,
    paths,
    raw: readJson(paths.config, 'config.local.json'),
    base: readJson(paths.baseline, 'el inventario base'),
    inv: readInventory(paths.inventory),
  };
}

// --- Comprobación de los 4 sitios (sin mostrar valores del archivo de acceso SSH) ---

function check(ctx, alias) {
  const { config, paths } = ctx;
  const out = [];
  const add = (ok, text, hint = '') => out.push({ ok, text, hint });
  add(ALIAS.test(alias), 'Alias sin espacios ni caracteres raros', 'Usa solo letras, números, punto, guion y guion bajo; cámbialo con «renombrar».');
  const assets = (ctx.base.data.assets || []).filter((a) => a?.alias === alias);
  add(assets.length === 1, 'Inventario base: una entrada con ese alias', assets.length ? 'Hay alias repetidos.' : 'Añádelo con «anadir».');
  const asset = assets[0];
  add(
    ctx.inv.servers.filter((s) => s.name === alias).length === 1,
    'inventory.js: una ficha con ese nombre',
    'Añádelo con «anadir» o corrige el nombre con «renombrar».',
  );
  if (!asset) return out;
  const approved = Array.isArray(config.approvedHosts) ? config.approvedHosts : [];
  add(approved.includes(asset.ip), 'IP en approvedHosts', 'Se añade con «anadir».');
  add(!ipExcluded(config, asset.ip), 'IP fuera de excludeIpPrefixes', 'La IP está en un rango excluido; no se consultará.');
  add(
    !Object.hasOwn(config.passwordHosts || {}, alias),
    'Entra con clave (no está en passwordHosts)',
    'Cuando el servidor admita la clave, ejecuta «usar-clave».',
  );
  const crit = config.criticality || {};
  add(
    [alias, asset.ip].some((k) => Object.hasOwn(crit, k) && CRITICALITY.includes(crit[k])),
    'Criticidad fijada (por alias o IP)',
    'Sin criticidad la app usa «media».',
  );

  let block = null;
  let credentialsRead = false;
  try {
    block = parseHostBlock(fs.readFileSync(paths.credentials, 'utf8'), alias);
    credentialsRead = true;
  } catch {
    // Se informa abajo.
  }
  const where = 'archivo de acceso SSH (credentialsFile)';
  if (!credentialsRead) add(false, `Se puede leer el ${where}`, 'Revisa credentialsFile en config.local.json.');
  else if (!block) add(false, `Bloque «Host ${alias}» en el ${where}`, `Añade un bloque Host ${alias} con HostName, User, Port e IdentityFile.`);
  else {
    add(true, `Bloque «Host ${alias}» en el ${where}`);
    add(block.hostname === asset.ip, 'HostName igual a la IP del inventario', `Pon HostName ${asset.ip}.`);
    add(Number(block.port) === Number(asset.sshPort), 'Port igual al puerto del inventario', `Pon Port ${asset.sshPort}.`);
    add(block.user === config.sshUser, 'User igual a sshUser', `Pon User ${config.sshUser}.`);
    add(!!block.identityfile, 'IdentityFile indicado', 'Añade IdentityFile con la clave del inventario.');
  }
  let known = '';
  try {
    known = fs.readFileSync(paths.knownHosts, 'utf8');
  } catch {
    // Sin archivo: no hay huella.
  }
  add(
    selectKnownHosts(known, [{ ip: asset.ip, port: Number(asset.sshPort) }]).length > 0,
    'Huella en known_hosts',
    'Añade la huella verificada por un canal de confianza (fallaría con host_key).',
  );
  return out;
}

// --- Cambios ---

const today = (now) =>
  `${String(now.getDate()).padStart(2, '0')}/${String(now.getMonth() + 1).padStart(2, '0')}/${now.getFullYear()}`;

function newAsset({ alias, ip, port, os: osName, account }) {
  return {
    alias,
    ip,
    sshPort: port,
    account,
    checkedAt: '',
    serverUtc: '',
    identity: '',
    hostname: '',
    runningKernel: '',
    os: osName,
    panel: [],
    packages: [],
    corePackages: [],
    phpRuntimes: [],
    activePhp: [],
    activeServices: [],
    securityServices: [],
    failedUnits: [],
    listeners: [],
    disks: [],
    rebootMarker: false,
    sshConfigPartial: '',
    webConfigPartial: '',
    observations: [],
    limitations: ['Servidor añadido con tools/anadir-servidor.cjs; pendiente de la primera revisión completa.'],
    changesSincePrevious: {},
    evidence: {},
  };
}

function newServer({ id, alias, os: osName, account, now }) {
  return {
    id,
    name: alias,
    os: osName,
    status: 'observed',
    date: today(now),
    evidence: 'Pendiente de la primera revisión completa.',
    finding: 'Servidor añadido; todavía sin inventario.',
    next: 'Lanzar una revisión completa desde el panel.',
    nginx: 'Pendiente de inventario.',
    php: 'Pendiente de inventario.',
    access: `SSH de solo lectura · ${account}`,
    inventory: {},
  };
}

function exists(ctx, alias) {
  const lower = alias.toLowerCase();
  return (
    (ctx.base.data.assets || []).some((a) => String(a?.alias).toLowerCase() === lower) ||
    ctx.inv.servers.some((s) => String(s.name).toLowerCase() === lower) ||
    Object.keys(ctx.raw.data.criticality || {}).some((k) => k.toLowerCase() === lower)
  );
}

// Devuelve { alias, changes: [texto], files: { config?, baseline?, inventory? } con los datos nuevos }.
function plan(ctx, opts, now = new Date()) {
  const raw = structuredClone(ctx.raw.data);
  const base = structuredClone(ctx.base.data);
  const servers = structuredClone(ctx.inv.servers);
  const changes = [];
  const touched = new Set();

  if (opts.command === 'anadir') {
    const alias = opts.alias;
    if (!alias || !ALIAS.test(alias)) throw Error('Alias no válido: solo letras, números, punto, guion y guion bajo.');
    if (exists(ctx, alias)) throw Error(`Ya existe un servidor llamado ${alias} (sin distinguir mayúsculas).`);
    const ip = String(opts.ip || '').trim();
    if (!parseIp(ip)) throw Error('IP no válida.');
    if (ipExcluded(ctx.config, ip)) throw Error('La IP está en excludeIpPrefixes: la app no la consultaría.');
    const port = Number(opts.port ?? 22);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Puerto no válido.');
    const osName = String(opts.os || '').trim();
    if (!osName) throw Error('Indica el sistema operativo con --so (p. ej. "AlmaLinux 9.6").');
    const criticality = opts.criticality ?? 'alta';
    if (!CRITICALITY.includes(criticality)) throw Error('Criticidad no válida: alta, media o baja.');
    const same = (base.assets || []).filter((a) => a?.ip === ip).map((a) => a.alias);
    if (same.length) changes.push(`AVISO: la IP ya la usa ${same.join(', ')}.`);
    const account = ctx.config.sshUser;
    base.assets.push(newAsset({ alias, ip, port, os: osName, account }));
    changes.push(`Inventario base: nueva entrada ${alias} (${ip}:${port}).`);
    const id = Math.max(0, ...servers.map((s) => Number(s.id) || 0)) + 1;
    servers.push(newServer({ id, alias, os: osName, account, now }));
    changes.push(`inventory.js: nueva ficha ${alias} (id ${id}).`);
    raw.approvedHosts = Array.isArray(raw.approvedHosts) ? raw.approvedHosts : [];
    if (!raw.approvedHosts.includes(ip)) {
      raw.approvedHosts.push(ip);
      changes.push(`config: ${ip} añadida a approvedHosts.`);
    }
    // Por IP, como el resto del config.local.json real; así no depende del alias.
    raw.criticality = { ...raw.criticality, [ip]: criticality };
    changes.push(`config: criticidad ${criticality} para ${ip}.`);
    touched.add('baseline').add('inventory').add('config');
    return { alias, changes, files: pick({ config: raw, baseline: base, inventory: servers }, touched) };
  }

  if (opts.command === 'renombrar') {
    const from = opts.from,
      to = opts.to;
    if (!from || !to) throw Error('Indica --de <alias actual> y --a <alias nuevo>.');
    if (!ALIAS.test(to)) throw Error('Alias nuevo no válido: solo letras, números, punto, guion y guion bajo.');
    if (from.toLowerCase() !== to.toLowerCase() && exists(ctx, to)) throw Error(`Ya existe un servidor llamado ${to}.`);
    const assets = (base.assets || []).filter((a) => a?.alias === from);
    const cards = servers.filter((s) => s.name === from);
    if (assets.length > 1 || cards.length > 1) throw Error(`${from} está repetido; corrígelo a mano.`);
    if (!assets.length && !cards.length) throw Error(`No hay ningún servidor llamado «${from}».`);
    if (assets.length) {
      assets[0].alias = to;
      touched.add('baseline');
      changes.push(`Inventario base: «${from}» → ${to}.`);
    }
    if (cards.length) {
      cards[0].name = to;
      touched.add('inventory');
      changes.push(`inventory.js: «${from}» → ${to}.`);
    }
    for (const key of ['criticality', 'passwordHosts'])
      if (raw[key] && Object.hasOwn(raw[key], from)) {
        raw[key] = Object.fromEntries(Object.entries(raw[key]).map(([k, v]) => [k === from ? to : k, v]));
        touched.add('config');
        changes.push(`config: clave de ${key} renombrada.`);
      }
    return { alias: to, changes, files: pick({ config: raw, baseline: base, inventory: servers }, touched) };
  }

  if (opts.command === 'usar-clave') {
    const alias = opts.alias;
    if (!alias) throw Error('Indica el alias.');
    if (!raw.passwordHosts || !Object.hasOwn(raw.passwordHosts, alias))
      return { alias, changes: [`${alias} no está en passwordHosts: ya entra con clave.`], files: {} };
    delete raw.passwordHosts[alias];
    changes.push(`config: ${alias} quitado de passwordHosts (su entrada se elimina de config.local.json).`);
    return { alias, changes, files: { config: raw } };
  }

  return { alias: opts.alias, changes, files: {} };
}

function pick(all, keys) {
  return Object.fromEntries(Object.entries(all).filter(([k]) => keys.has(k)));
}

// Copia de seguridad y escritura en el mismo archivo (sin renombrar: conserva propietario y permisos).
function apply(ctx, result, command, now = new Date()) {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\..*$/, '');
  const text = {
    config: (d) => ctx.raw.render(d),
    baseline: (d) => ctx.base.render(d),
    inventory: (d) => ctx.inv.render(d),
    credentials: (d) => d,
    knownHosts: (d) => d,
  };
  const written = [];
  for (const [key, data] of Object.entries(result.files)) {
    const file = ctx.paths[key];
    let backup = `${file}.antes-${command}-${stamp}`;
    for (let n = 2; fs.existsSync(backup); n++) backup = `${file}.antes-${command}-${stamp}-${n}`;
    if (fs.existsSync(file)) fs.copyFileSync(file, backup, fs.constants.COPYFILE_EXCL);
    fs.writeFileSync(file, text[key](data));
    written.push({ file, backup: fs.existsSync(backup) ? backup : '(archivo nuevo)' });
  }
  return written;
}

function report(checks) {
  for (const c of checks) console.log(`  ${c.ok ? 'OK ' : 'FALTA'} ${c.text}${c.ok || !c.hint ? '' : ' → ' + c.hint}`);
  return checks.every((c) => c.ok);
}

// --- Alta completa en el servidor Linux (también ssh_config y known_hosts) ---

const HOST_KEY_TYPES = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'ssh-rsa',
];

// Una clave pública de host («tipo base64 [comentario]», con o sin IP delante, como la da
// /etc/ssh/ssh_host_*_key.pub o ssh-keyscan) → { type, key, fingerprint }. Lanza si no es válida.
function parseHostKey(text) {
  const words = String(text || '').trim().split(/\s+/);
  const i = words.findIndex((w) => HOST_KEY_TYPES.includes(w));
  if (i < 0 || !words[i + 1]) throw Error(`Clave del host no válida: debe empezar por ${HOST_KEY_TYPES.join(', ')}.`);
  const [type, key] = [words[i], words[i + 1]];
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(key)) throw Error('Clave del host no válida: base64 incorrecto.');
  const blob = Buffer.from(key, 'base64');
  const len = blob.length >= 4 ? blob.readUInt32BE(0) : 0;
  if (blob.subarray(4, 4 + len).toString('latin1') !== type)
    throw Error('Clave del host no válida: el contenido no corresponde al tipo indicado.');
  const fingerprint = 'SHA256:' + require('node:crypto').createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  return { type, key, fingerprint };
}

const knownName = (ip, port) => (Number(port) === 22 ? ip : `[${ip}]:${port}`);

// Solo en Linux y nunca sobre credenciales.txt (en el PC lleva contraseñas y lo edita el usuario).
function sshWritable(paths, platform = process.platform) {
  return platform !== 'win32' && !!paths.credentials && !/credenciales/i.test(path.basename(paths.credentials));
}

// Sustituye los bloques «Host <alias>» exactos por uno nuevo, o lo añade al final. El resto queda igual.
function setHostBlock(text, alias, { hostname, port, user, identityfile }) {
  const block = [`Host ${alias}`, `  HostName ${hostname}`, `  User ${user}`, `  Port ${port}`, `  IdentityFile ${identityfile}`];
  const out = [];
  let skipping = false,
    placed = false;
  for (const line of String(text).split(/\r?\n/)) {
    const m = /^\s*(Host|Match)\s+(.*?)\s*$/i.exec(line);
    if (m) {
      skipping = m[1].toLowerCase() === 'host' && m[2] === alias;
      if (skipping && !placed) {
        out.push(...block);
        placed = true;
      }
    }
    if (!skipping) out.push(line);
  }
  while (out.length && out.at(-1) === '') out.pop();
  if (!placed) out.push(...(out.length ? [''] : []), ...block);
  return out.join('\n') + '\n';
}

// Deja un servidor listo en los 4 sitios: si no existe lo da de alta; si existe, lo autoriza
// (approvedHosts y criticidad) y corrige su bloque Host. La huella solo se añade si se pasa la clave.
function planAlta(ctx, opts, now = new Date(), platform = opts.platform || process.platform) {
  if (!sshWritable(ctx.paths, platform))
    throw Error('«alta» solo se usa en el servidor Linux: en el PC el acceso SSH está en credenciales.txt, que no se toca.');
  const alias = opts.alias;
  if (!alias || !ALIAS.test(alias)) throw Error('Alias no válido: solo letras, números, punto, guion y guion bajo.');
  const current = (ctx.base.data.assets || []).filter((a) => a?.alias === alias);
  if (current.length > 1) throw Error(`${alias} está repetido en el inventario base; corrígelo a mano.`);
  let result;
  if (current.length) {
    const a = current[0];
    if (opts.ip && opts.ip !== a.ip) throw Error(`${alias} ya existe con otra IP (${a.ip}).`);
    if (opts.port && Number(opts.port) !== Number(a.sshPort)) throw Error(`${alias} ya existe con otro puerto (${a.sshPort}).`);
    if (!ctx.inv.servers.some((s) => s.name === alias)) throw Error(`${alias} está en el inventario base pero no en inventory.js.`);
    result = { alias, changes: [], files: {} };
    opts = { ...opts, ip: a.ip, port: a.sshPort };
  } else {
    if (ctx.inv.servers.some((s) => s.name === alias)) throw Error(`${alias} está en inventory.js pero no en el inventario base.`);
    result = plan(ctx, { ...opts, command: 'anadir' }, now);
  }
  const ip = String(opts.ip).trim();
  const port = Number(opts.port ?? 22);

  // Autorización y criticidad, si faltan.
  const raw = result.files.config || structuredClone(ctx.raw.data);
  raw.approvedHosts = Array.isArray(raw.approvedHosts) ? raw.approvedHosts : [];
  let configChanged = !!result.files.config;
  if (!raw.approvedHosts.includes(ip)) {
    raw.approvedHosts.push(ip);
    result.changes.push(`config: ${ip} añadida a approvedHosts.`);
    configChanged = true;
  }
  const crit = raw.criticality || {};
  if (![alias, ip].some((k) => Object.hasOwn(crit, k) && CRITICALITY.includes(crit[k]))) {
    const level = opts.criticality ?? 'alta';
    if (!CRITICALITY.includes(level)) throw Error('Criticidad no válida: alta, media o baja.');
    raw.criticality = { ...crit, [ip]: level };
    result.changes.push(`config: criticidad ${level} para ${ip}.`);
    configChanged = true;
  }
  if (Object.hasOwn(raw.passwordHosts || {}, alias)) {
    delete raw.passwordHosts[alias];
    result.changes.push(`config: ${alias} quitado de passwordHosts (entra con clave).`);
    configChanged = true;
  }
  if (configChanged) result.files.config = raw;

  // Bloque Host.
  const sshText = fs.existsSync(ctx.paths.credentials) ? fs.readFileSync(ctx.paths.credentials, 'utf8') : '';
  const want = { hostname: ip, port, user: ctx.config.sshUser, identityfile: LINUX_IDENTITY };
  const have = parseHostBlock(sshText, alias);
  if (
    !have ||
    have.hostname !== want.hostname ||
    Number(have.port) !== port ||
    have.user !== want.user ||
    have.identityfile !== want.identityfile
  ) {
    result.files.credentials = setHostBlock(sshText, alias, want);
    result.changes.push(`ssh_config: bloque Host ${alias} ${have ? 'corregido' : 'añadido'} (User ${want.user}, Port ${port}).`);
  }

  // Huella.
  let known = '';
  try {
    known = fs.readFileSync(ctx.paths.knownHosts, 'utf8');
  } catch {
    // Sin archivo todavía.
  }
  const present = selectKnownHosts(known, [{ ip, port }]).length > 0;
  if (opts.hostKey) {
    const k = parseHostKey(opts.hostKey);
    const line = `${knownName(ip, port)} ${k.type} ${k.key}`;
    if (known.split(/\r?\n/).includes(line)) result.changes.push(`known_hosts: la clave ${k.fingerprint} ya estaba.`);
    else {
      result.files.knownHosts = known + (known && !known.endsWith('\n') ? '\n' : '') + line + '\n';
      result.changes.push(`known_hosts: añadida la clave ${k.type} ${k.fingerprint}.`);
    }
  } else if (!present)
    throw Error(
      `Falta la huella de ${alias}. En ese servidor ejecuta «cat /etc/ssh/ssh_host_ed25519_key.pub» y pásala con --clave-host "ssh-ed25519 AAAA…".`,
    );
  if (!result.changes.length) result.changes.push(`${alias} ya estaba completo: no hay nada que cambiar.`);
  return result;
}

// Conexión de prueba con la cuenta y los archivos del servicio; solo ejecuta «true» en el remoto.
function testSsh(paths, alias) {
  const { spawnSync } = require('node:child_process');
  const r = spawnSync(
    'runuser',
    ['-u', 'observatorio', '--', 'ssh', '-F', paths.credentials, '-o', `UserKnownHostsFile=${paths.knownHosts}`,
      '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', alias, 'true'],
    { encoding: 'utf8', timeout: 30000 },
  );
  if (r.status === 0) return { ok: true, text: 'Conexión SSH correcta.' };
  const err = String(r.stderr || r.error?.message || '');
  const hint = /Permission denied/i.test(err)
    ? 'la clave del servicio no está en authorized_keys de la cuenta de inventario, o su from= no admite la IP de salida.'
    : /Host key verification failed|REMOTE HOST IDENTIFICATION/i.test(err)
      ? 'la huella de known_hosts no corresponde a ese servidor.'
      : /timed out|No route|refused/i.test(err)
        ? 'no hay red hasta el servidor o su cortafuegos no deja entrar a la IP de la oficina.'
        : err.trim().split('\n').at(-1) || 'error desconocido.';
  return { ok: false, text: 'La conexión SSH falla: ' + hint };
}

async function wizard(opts) {
  const readline = require('node:readline/promises');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const ask = async (q, def = '') => (await rl.question(def ? `${q} [${def}]: ` : `${q}: `)).trim() || def;
    let ctx = load(opts);
    console.log('Alta o reparación de un servidor en Observatorio. Ctrl+C para salir sin cambios.\n');
    const alias = await ask('Alias (sin espacios, p. ej. cloud12-reina)');
    const known = (ctx.base.data.assets || []).find((a) => a?.alias === alias);
    const o = { ...opts, command: 'alta', alias };
    if (known) console.log(`Ya existe en el inventario: ${known.ip}:${known.sshPort}. Se completará lo que falte.`);
    else {
      o.ip = await ask('IP');
      o.port = await ask('Puerto SSH', '22');
      o.os = await ask('Sistema operativo (p. ej. AlmaLinux 9.6)');
      o.criticality = await ask('Criticidad (alta/media/baja)', 'alta');
    }
    console.log('\nClave del host: en ese servidor ejecuta «cat /etc/ssh/ssh_host_ed25519_key.pub» y pega la línea.');
    o.hostKey = await ask('Clave del host (Intro si ya está en known_hosts)');
    if (o.hostKey) console.log(`Huella: ${parseHostKey(o.hostKey).fingerprint}`);
    const result = planAlta(ctx, o);
    console.log('\nPlan:');
    for (const c of result.changes) console.log('  - ' + c);
    if (!Object.keys(result.files).length) return finish(o, ctx, ask);
    if (!/^s/i.test(await ask('\n¿Aplicar estos cambios? (s/n)', 'n'))) {
      console.log('Sin cambios.');
      return 0;
    }
    for (const w of apply(ctx, result, 'alta')) console.log(`  Escrito ${w.file}\n    copia: ${w.backup}`);
    ctx = load(opts);
    return finish(o, ctx, ask);
  } finally {
    rl.close();
  }
}

async function finish(o, ctx, ask) {
  console.log(`\nComprobación de ${o.alias}:`);
  let ok = report(check(ctx, o.alias));
  const t = testSsh(ctx.paths, o.alias);
  console.log(`  ${t.ok ? 'OK ' : 'FALTA'} ${t.text}`);
  ok = ok && t.ok;
  if (ok && /^s/i.test(await ask('\n¿Reiniciar observatorio para que lo use ya? (s/n)', 's'))) {
    const r = require('node:child_process').spawnSync('systemctl', ['restart', 'observatorio'], { stdio: 'inherit' });
    console.log(r.status === 0 ? 'Servicio reiniciado. Lanza la revisión completa desde el panel.' : 'No se pudo reiniciar.');
  }
  return ok ? 0 : 1;
}

async function main(argv) {
  const opts = parseArgs(argv);
  if (opts.command === 'asistente') return wizard(opts);
  const ctx = load(opts);
  if (opts.command === 'comprobar') {
    if (!opts.alias) throw Error('Indica el alias.');
    console.log(`Comprobación de ${opts.alias}:`);
    return report(check(ctx, opts.alias)) ? 0 : 1;
  }
  const result = opts.command === 'alta' ? planAlta(ctx, opts) : plan(ctx, opts);
  console.log(opts.apply ? 'Cambios:' : 'Plan (no se ha escrito nada; repite con --aplicar):');
  for (const c of result.changes) console.log('  - ' + c);
  if (!opts.apply || !Object.keys(result.files).length) return 0;
  for (const w of apply(ctx, result, opts.command)) console.log(`  Escrito ${w.file}\n    copia: ${w.backup}`);
  if (opts.command === 'renombrar') {
    const dataDir = path.dirname(ctx.paths.inventory);
    const left = fs
      .readdirSync(dataDir, { recursive: true })
      .filter((f) => /\.json$/.test(f))
      .filter((f) => {
        try {
          return fs.readFileSync(path.join(dataDir, f), 'utf8').includes(JSON.stringify(opts.from));
        } catch {
          return false;
        }
      }).length;
    if (left)
      console.log(
        `  Nota: ${left} archivo(s) de datos derivados aún citan «${opts.from}»; se rehacen con la próxima revisión.`,
      );
  }
  console.log(`\nComprobación de ${result.alias}:`);
  let ok = report(check(load(opts), result.alias));
  if (opts.command === 'alta') {
    const t = testSsh(ctx.paths, result.alias);
    console.log(`  ${t.ok ? 'OK ' : 'FALTA'} ${t.text}`);
    ok = ok && t.ok;
  }
  console.log('\nReinicia el servicio (systemctl restart observatorio) y lanza una revisión completa desde el panel.');
  return ok ? 0 : 1;
}

if (require.main === module) {
  main(process.argv.slice(2)).then(
    (code) => (process.exitCode = code),
    (e) => {
      console.error(e.message);
      process.exitCode = 2;
    },
  );
}
module.exports = {
  parseArgs,
  readInventory,
  readJson,
  load,
  check,
  plan,
  planAlta,
  apply,
  main,
  parseHostKey,
  setHostBlock,
  sshWritable,
};
