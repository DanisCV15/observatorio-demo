#!/usr/bin/env node
'use strict';
// Prepara el acceso SSH del servidor Plesk a partir del PC Windows del usuario, sin copiar nunca
// credenciales.txt. Escribe en una carpeta nueva:
//   ssh_config   un bloque Host por alias autorizado (IP en approvedHosts, no excluida y que no entra con
//                contraseña) con solo HostName, User, Port e IdentityFile /var/lib/observatorio/.ssh/id_inventario
//   known_hosts  las líneas del known_hosts del usuario que corresponden a esas IP y puertos, tal cual
//                (incluidas las cifradas «|1|sal|hmac» de HashKnownHosts)
// Solo muestra recuentos: ni alias, ni IP, ni claves, ni contraseñas.
//
// Uso: node tools/exportar-ssh.cjs --salida <carpeta nueva> [--config <config.local.json>]
//                                  [--known-hosts <archivo>]   (por defecto %USERPROFILE%\.ssh\known_hosts)
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadConfig, ipExcluded } = require('../config.cjs');

const LINUX_IDENTITY = '/var/lib/observatorio/.ssh/id_inventario';
const APP_DIR = path.resolve(__dirname, '..');

function parseArgs(argv) {
  const opts = {
    config: path.join(APP_DIR, 'config.local.json'),
    knownHosts: path.join(os.homedir(), '.ssh', 'known_hosts'),
    out: null,
  };
  const names = { '--config': 'config', '--known-hosts': 'knownHosts', '--salida': 'out' };
  for (let i = 0; i < argv.length; i++) {
    const key = names[argv[i]];
    if (!key)
      throw Error(
        `Argumento desconocido: ${argv[i]}. Uso: exportar-ssh.cjs --salida <carpeta> [--config <archivo>] [--known-hosts <archivo>]`,
      );
    if (!argv[i + 1]) throw Error(`Falta el valor de ${argv[i]}.`);
    opts[key] = path.resolve(argv[++i]);
  }
  if (!opts.out) throw Error('Indica la carpeta de salida con --salida <carpeta>.');
  return opts;
}

// Bloques Host de un archivo con formato ssh_config. Solo se guardan HostName, User y Port: cualquier
// otra línea (contraseñas, notas, ProxyCommand…) se descarta sin leerla más allá de su primera palabra.
function hostBlocks(text) {
  const blocks = [];
  let current = null;
  for (const line of String(text).split(/\r\n|\n|\r/)) {
    let m = /^\s*Host\s+(.+?)\s*$/i.exec(line);
    if (m) {
      const alias = m[1];
      // Un solo alias, sin comodines ni negaciones: es lo que usa ssh-runner.cjs.
      current = /^[A-Za-z0-9._-]+$/.test(alias) ? { alias, port: '22' } : null;
      if (current) blocks.push(current);
      continue;
    }
    if (/^\s*Match\s/i.test(line)) {
      current = null;
      continue;
    }
    m = current && /^\s*(HostName|User|Port)\s+(\S+)\s*$/i.exec(line);
    if (m) current[m[1].toLowerCase()] = m[2];
  }
  return blocks;
}

// Nombres con los que OpenSSH guarda una IP y puerto en known_hosts.
function knownHostNames(ip, port) {
  return Number(port) === 22 ? [ip, `[${ip}]:22`] : [`[${ip}]:${port}`];
}

// ¿Coincide un patrón del campo de hosts (texto o «|1|sal|hmac») con alguno de los nombres?
function patternMatches(pattern, names) {
  const hashed = /^\|1\|([A-Za-z0-9+/=]+)\|([A-Za-z0-9+/=]+)$/.exec(pattern);
  if (!hashed) return names.includes(pattern);
  const salt = Buffer.from(hashed[1], 'base64');
  const expected = Buffer.from(hashed[2], 'base64');
  return names.some((name) => {
    const mac = crypto.createHmac('sha1', salt).update(name).digest();
    return mac.length === expected.length && crypto.timingSafeEqual(mac, expected);
  });
}

// Líneas del known_hosts que corresponden a alguno de los destinos ({ ip, port }), sin modificarlas.
function selectKnownHosts(text, targets) {
  const names = targets.flatMap((t) => knownHostNames(t.ip, t.port));
  const selected = [];
  for (const raw of String(text).split(/\r\n|\n|\r/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const fields = line.split(/\s+/);
    // Marcadores @revoked y @cert-authority: el campo de hosts es el segundo. Una CA con comodines no
    // coincide con nombres concretos y no se exporta.
    const hosts = fields[0].startsWith('@') ? fields[1] : fields[0];
    if (!hosts) continue;
    // Patrones negados (!host) o con comodines no se interpretan: no se exportan.
    const patterns = hosts.split(',');
    if (patterns.some((p) => p.startsWith('!'))) continue;
    if (patterns.some((p) => !/[*?]/.test(p) && patternMatches(p, names))) selected.push(line);
  }
  return selected;
}

function exportSsh(opts) {
  const config = loadConfig(opts.config);
  if (typeof config.credentialsFile !== 'string' || !config.credentialsFile.trim())
    throw Error('Falta credentialsFile en la configuración.');
  const credentials = path.resolve(config.workspaceRoot, config.credentialsFile);
  const approved = new Set(Array.isArray(config.approvedHosts) ? config.approvedHosts : []);
  const passwordHosts =
    config.passwordHosts && typeof config.passwordHosts === 'object' ? config.passwordHosts : {};
  const outConfig = path.join(opts.out, 'ssh_config');
  const outKnown = path.join(opts.out, 'known_hosts');
  for (const file of [outConfig, outKnown])
    if (fs.existsSync(file))
      throw Error(`${file} ya existe. Usa una carpeta de salida nueva; no se sobrescribe nada.`);

  let text;
  try {
    text = fs.readFileSync(credentials, 'utf8');
  } catch (e) {
    throw Error('No se puede leer credentialsFile (' + (e.code || e.message) + ').');
  }
  const all = hostBlocks(text);
  // IP de los servidores que entran con contraseña: quedan fuera también si otro alias apunta a ellas.
  const passwordIps = new Set(
    all.filter((b) => Object.hasOwn(passwordHosts, b.alias) && b.hostname).map((b) => b.hostname),
  );
  const seen = new Set();
  let skipped = 0;
  const blocks = [];
  for (const b of all) {
    const ok =
      !passwordIps.has(b.hostname) &&
      !seen.has(b.alias) &&
      /^[0-9A-Fa-f.:]+$/.test(b.hostname || '') &&
      /^[a-z_][a-z0-9_-]{0,31}$/.test(b.user || '') &&
      /^[0-9]{1,5}$/.test(b.port) &&
      approved.has(b.hostname) &&
      !ipExcluded(config, b.hostname) &&
      !Object.hasOwn(passwordHosts, b.alias);
    seen.add(b.alias);
    if (ok) blocks.push(b);
    else skipped++;
  }
  const sshConfig = blocks
    .map((b) =>
      [
        `Host ${b.alias}`,
        `  HostName ${b.hostname}`,
        `  User ${b.user}`,
        `  Port ${Number(b.port)}`,
        `  IdentityFile ${LINUX_IDENTITY}`,
        '',
      ].join('\n'),
    )
    .join('\n');

  let knownText = '';
  try {
    knownText = fs.readFileSync(opts.knownHosts, 'utf8');
  } catch (e) {
    throw Error('No se puede leer el known_hosts de origen (' + (e.code || e.message) + ').');
  }
  const targets = blocks.map((b) => ({ ip: b.hostname, port: Number(b.port) }));
  const known = selectKnownHosts(knownText, targets);
  const missing = targets.filter((t) => selectKnownHosts(known.join('\n'), [t]).length === 0).length;

  fs.mkdirSync(opts.out, { recursive: true });
  fs.writeFileSync(outConfig, sshConfig, { mode: 0o600, flag: 'wx' });
  fs.writeFileSync(outKnown, known.length ? known.join('\n') + '\n' : '', { mode: 0o600, flag: 'wx' });
  return { blocks: blocks.length, skipped, known: known.length, missing, outConfig, outKnown };
}

if (require.main === module) {
  try {
    const r = exportSsh(parseArgs(process.argv.slice(2)));
    console.log(
      `ssh_config: ${r.blocks} bloque(s) Host exportados; ${r.skipped} descartado(s) (no autorizados, excluidos o con contraseña).`,
    );
    console.log(`known_hosts: ${r.known} línea(s) exportadas.`);
    if (r.missing)
      console.log(
        `AVISO: ${r.missing} servidor(es) exportados no tienen entrada en known_hosts; desde el servidor fallarán con host_key hasta añadir su huella verificada.`,
      );
    console.log('Archivos escritos:\n  ' + r.outConfig + '\n  ' + r.outKnown);
    console.log(
      'No contienen contraseñas. Cópialos al servidor junto con la clave privada (ver docs/Despliegue-Plesk.md).',
    );
  } catch (e) {
    console.error(e.message);
    process.exitCode = 2;
  }
}
module.exports = { exportSsh, hostBlocks, selectKnownHosts, patternMatches, LINUX_IDENTITY };
