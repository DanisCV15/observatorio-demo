'use strict';
// Ejecutor SSH de solo lectura en Node. Reproduce las garantías de verify-readonly.ps1 y falla cerrado:
// destino = inventario autorizado y approvedHosts; consultas fijas con huella SHA256 registrada; datos de
// confirmación con un patrón estricto; ssh con lista de argumentos fija (sin shell, solo clave pública,
// StrictHostKeyChecking=yes). Nunca devuelve ni registra el contenido de credentialsFile.
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path'),
  crypto = require('node:crypto'),
  { spawn } = require('node:child_process');
const { ipExcluded, isWindows } = require('./config.cjs');

// Listas permitidas copiadas literalmente de verify-readonly.ps1 (líneas 33-49).
const ALLOWED_LOOKUPS = Object.freeze([
  'site-import',
  'nodejs-toolkit',
  'ruby-extension',
  'rest-api-extension',
  'ghostscript',
  'php-internal',
  'php-packages',
  'nginx-packages',
  'apache-packages',
  'openssl-packages',
  'kernel-packages',
  'plesk-packages',
  'cpanel-version',
]);
const PHP_LOOKUP = /^php-(52|53|54|55|56|70|71|72|73|74|80|81|82|83|84|85|86)$/;
const PACKAGE_PATTERNS = Object.freeze({
  nginx: '^(sw-nginx|nginx|ea-nginx)',
  php: '^(php|plesk-php|alt-php|ea-php|sw-engine)',
  apache: '^(httpd|apache2|mod_http2|mod_ssl|ea-apache24)',
  plesk: '^(plesk|psa|sw-cp-server|sw-engine)',
  cpanel: '^(cpanel|ea-apache24)',
  openssh: '^openssh',
  openssl: '^(openssl|libssl)',
  database: 'mariadb|mysql|postgres',
  redis: 'redis',
  exim: 'exim',
  dovecot: 'dovecot',
  roundcube: 'roundcube',
  docker: '^(docker|containerd|runc)',
  kernel: '^(kernel|linux-image|kernelcare|kcare)',
});
const SERVICE_PATTERNS = Object.freeze({
  nginx: 'nginx',
  php: 'php.*fpm|sw-engine',
  apache: 'httpd|apache2',
  plesk: 'psa|sw-cp-server|sw-engine',
  cpanel: 'cpanel|cpsrvd|cphulk|httpd',
  openssh: '^ssh(d)?[.]service$',
  openssl: 'a^',
  database: 'mariadb|mysql|postgres',
  redis: 'redis',
  exim: 'exim',
  dovecot: 'dovecot',
  roundcube: 'a^',
  docker: 'docker|containerd',
  kernel: 'kcare|kernelcare',
});
// Cada línea de confirmación: clave|paquete|versión corregida|CVE,CVE,... (sin espacios, comillas ni shell).
const LINE_PATTERN =
  /^[0-9]{1,4}\|(@kernel|[A-Za-z0-9][A-Za-z0-9+._-]{0,99})\|[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,99}\|(CVE-[0-9]{4}-[0-9]{4,7}(,CVE-[0-9]{4}-[0-9]{4,7}){0,59})?$/;
const MAX_CONFIRM_LINES = 400;
// Bloque nginx y cierre de la consulta parcial, idénticos al .ps1.
const NGINX_BLOCK = String.raw`printf '\n=== WEB CONFIG PARCIAL ===\n'; awk '/^[[:space:]]*(http2|http3|listen|ssl_protocols|server_tokens)[[:space:]]/ {sub(/#.*/, ""); print FILENAME ":" $0}' /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf`;
const FIN_LINE = String.raw`printf '\n=== FIN ===\n'`;
const EXPECTED_SECTION = Object.freeze({
  full: '=== COMPONENTES PANEL ===',
  partial: '=== SERVICIOS PARCIALES ===',
  specific: '=== BUSQUEDA CONCRETA ===',
  confirm: '=== KERNELCARE ===',
});
const LOOKUP_DIR = path.join(__dirname, 'lookup-queries');
const MAX_OUTPUT_BYTES = 32 * 1024 * 1024;
// El alcance acordado fija un máximo de tres conexiones SSH simultáneas en todo el proceso.
const MAX_CONNECTIONS = 3;

function fail(code, message) {
  return Object.assign(new Error(message), { code });
}
const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');

// Bloque `Host <alias>` de un archivo con formato ssh_config: { hostname, user, port, identityfile } o null.
// Mismas reglas que el .ps1: palabras clave sin distinguir mayúsculas, alias exacto, Port 22 por defecto
// y, si el alias aparece varias veces, prevalece el último bloque.
function parseHostBlock(text, alias) {
  let target = null,
    inTarget = false;
  for (const line of String(text).split(/\r\n|\n|\r/)) {
    let m = /^\s*Host\s+([^#\r\n]+?)\s*$/i.exec(line);
    if (m) {
      inTarget = m[1].trim() === alias;
      if (inTarget) target = { port: '22' };
      continue;
    }
    m = inTarget && /^\s*(HostName|User|Port|IdentityFile)\s+([^#\r\n]+?)\s*$/i.exec(line);
    if (m) target[m[1].toLowerCase()] = m[2].trim();
  }
  return target;
}

// Argumentos fijos de ssh. La consulta va como último argumento, tras el destino; sin shell local.
function buildSshArgs(target, query, config) {
  const host = String(target?.hostname ?? ''),
    port = String(target?.port ?? ''),
    user = String(config?.sshUser ?? '');
  if (
    !/^[A-Za-z0-9][A-Za-z0-9.:-]*$/.test(host) ||
    !/^[0-9]{1,5}$/.test(port) ||
    !/^[a-z_][a-z0-9_-]{0,31}$/.test(user) ||
    typeof target.identityfile !== 'string' ||
    !target.identityfile ||
    typeof query !== 'string'
  )
    throw fail('config', 'Destino, puerto, usuario o identidad SSH no válidos.');
  const args = [
    '-T',
    '-F',
    'none',
    '-i',
    target.identityfile,
    '-p',
    port,
    '-o',
    'BatchMode=yes',
    '-o',
    'IdentitiesOnly=yes',
    '-o',
    'PreferredAuthentications=publickey',
    '-o',
    'StrictHostKeyChecking=yes',
    '-o',
    'ConnectTimeout=12',
    '-o',
    'ConnectionAttempts=1',
    '-o',
    'ServerAliveInterval=10',
    '-o',
    'ServerAliveCountMax=2',
  ];
  if (config.ssh?.knownHosts) args.push('-o', `UserKnownHostsFile=${config.ssh.knownHosts}`);
  args.push(`${user}@${host}`, query);
  return args;
}

// Clave lógica de las consultas propias de la app (lookup-queries/<nombre>): la misma estés donde estés
// instalado, equivalente a la ruta relativa a la raíz del espacio de trabajo en Windows.
const lookupKey = (name) => `apps/inventario-servidores/lookup-queries/${name}`;

// Lee una consulta fija solo si su huella SHA256 coincide con la registrada. Clave: la indicada en
// `key` (consultas de la app) o la ruta relativa a workspaceRoot con '/'. Sin huella, distinta o
// archivo ausente → integrity.
function readApprovedQuery(config, fullPath, key) {
  const rel = key || path.relative(config.workspaceRoot, fullPath).split(path.sep).join('/');
  const hashes = config.queryHashes && typeof config.queryHashes === 'object' ? config.queryHashes : {};
  const expected =
    Object.hasOwn(hashes, rel) && typeof hashes[rel] === 'string' ? hashes[rel].toLowerCase() : '';
  let data = null;
  try {
    data = fs.readFileSync(fullPath);
  } catch {}
  if (!expected || !data || expected !== sha256(data))
    throw fail('integrity', `Integridad: la consulta ${rel} no coincide con su huella registrada.`);
  return data.toString('utf8').replace(/^﻿/, '');
}

const expandHome = (p) => (/^~[\\/]/.test(p) ? path.join(os.homedir(), p.slice(2)) : p);

// Clasificación de fallos de ssh: mismo orden y expresiones que el .ps1.
const FAILURES = [
  [
    'host_key',
    /host key|hostkey|fingerprint/i,
    'La clave del servidor no está en known_hosts o no coincide; no se acepta automáticamente. ' +
      'Siguiente paso: obtener la huella del servidor por un canal de confianza (su administrador o el ' +
      'panel), comprobarla y añadirla al archivo known_hosts configurado (ssh.knownHosts) antes de reintentar.',
  ],
  [
    'authentication',
    /Permission denied \(|authentication|autenticaci|Access denied|No supported authentication/i,
    'El servidor rechazó la autenticación con la clave SSH de la cuenta de inventario.',
  ],
  [
    'timeout',
    /timed out|timeout|Tiempo m.ximo|time.*out/i,
    'Tiempo de conexión agotado al contactar con el servidor.',
  ],
  ['refused', /Connection refused/i, 'El servidor rechazó la conexión SSH.'],
  [
    'network',
    /No route|unreachable|Could not resolve|Name or service not known/i,
    'No se alcanza el servidor por red o no se resuelve su nombre.',
  ],
  ['identity', /Identidad SSH no disponible/i, 'Identidad SSH no disponible.'],
  [
    'permissions',
    /permission denied|not permitted/i,
    'La cuenta de inventario no tiene permiso para leer parte de la información.',
  ],
];
function classify(diagnostic) {
  for (const [code, re, message] of FAILURES) if (re.test(diagnostic)) return fail(code, message);
  return fail('incomplete', 'Lectura incompleta. Revisar acceso, permisos o conectividad.');
}

// Cola sencilla: como máximo `max` tareas a la vez.
function createLimiter(max) {
  let active = 0;
  const queue = [];
  const next = () => {
    if (active >= max || !queue.length) return;
    active++;
    const { fn, resolve, reject } = queue.shift();
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => {
        active--;
        next();
      });
  };
  return {
    run: (fn) =>
      new Promise((resolve, reject) => {
        queue.push({ fn, resolve, reject });
        next();
      }),
  };
}
const sshLimiter = createLimiter(MAX_CONNECTIONS);

// Sin shell: el binario recibe la lista de argumentos tal cual. stdin cerrado (equivale a ssh -n).
function defaultExec(binary, args) {
  return spawn(binary, args, { windowsHide: true, shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
}

function execute(exec, binary, args, timeoutMs) {
  return new Promise((resolve, reject) => {
    let child,
      done = false,
      size = 0;
    const out = [],
      err = [];
    const spawnError = (e) =>
      e?.code === 'ENOENT'
        ? fail('config', 'No se encuentra el cliente SSH (ssh.binary en config.local.json).')
        : fail('unknown', 'No se pudo iniciar el cliente SSH.');
    const stop = () => {
      try {
        child.kill();
      } catch {}
    };
    const finish = (fn) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      fn();
    };
    const timer = setTimeout(
      () =>
        finish(() => {
          stop();
          reject(fail('timeout', 'Tiempo máximo de lectura superado.'));
        }),
      timeoutMs,
    );
    try {
      child = exec(binary, args);
    } catch (e) {
      return finish(() => reject(spawnError(e)));
    }
    const collect = (chunks) => (chunk) => {
      size += chunk.length;
      if (size > MAX_OUTPUT_BYTES)
        return finish(() => {
          stop();
          reject(fail('incomplete', 'Lectura incompleta: la salida supera el tamaño máximo.'));
        });
      chunks.push(Buffer.from(chunk));
    };
    child.stdout?.on('data', collect(out));
    child.stderr?.on('data', collect(err));
    child.on('error', (e) => finish(() => reject(spawnError(e))));
    child.on('close', (code) =>
      finish(() =>
        resolve({
          code,
          stdout: Buffer.concat(out).toString('utf8'),
          stderr: Buffer.concat(err).toString('utf8'),
        }),
      ),
    );
  });
}

async function runQuery(
  { alias, mode = 'full', profiles = [], lookup = '', data = [], dryRun = false } = {},
  deps = {},
) {
  const {
    config,
    exec = defaultExec,
    now = () => new Date(),
    platform = process.platform,
    lookupDir = LOOKUP_DIR,
    timeoutMs = mode === 'confirm' ? 150000 : 85000,
  } = deps;
  if (!config || typeof config.workspaceRoot !== 'string')
    throw fail('config', 'Falta la configuración (config.local.json).');
  if (!Object.hasOwn(EXPECTED_SECTION, mode)) throw fail('config', 'Modo de consulta no autorizado.');
  if (typeof alias !== 'string' || !alias) throw fail('config', 'Destino fuera de los remotos autorizados.');
  if (!config.sshUser) throw fail('config', 'Falta sshUser en config.local.json.');
  const root = config.workspaceRoot;
  const local = (name) => {
    if (typeof config[name] !== 'string' || !config[name].trim())
      throw fail('config', `Falta ${name} en config.local.json.`);
    return path.resolve(root, config[name]);
  };

  // 1. Inventario autorizado: alias único, IP en approvedHosts y no excluida.
  let baseline;
  try {
    baseline = JSON.parse(fs.readFileSync(local('inventoryBaseline'), 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    if (e.code === 'config') throw e;
    throw fail(
      'config',
      'No se puede leer el inventario autorizado (inventoryBaseline en config.local.json).',
    );
  }
  const assets = (Array.isArray(baseline?.assets) ? baseline.assets : []).filter((a) => a?.alias === alias);
  const approved = Array.isArray(config.approvedHosts) ? config.approvedHosts : [];
  if (assets.length !== 1 || !approved.includes(assets[0].ip) || ipExcluded(config, assets[0].ip))
    throw fail('config', 'Destino fuera de los remotos autorizados.');
  const asset = assets[0];
  if (
    config.passwordHosts &&
    typeof config.passwordHosts === 'object' &&
    Object.hasOwn(config.passwordHosts, alias)
  )
    throw fail(
      'config',
      `${alias} entra con contraseña y el ejecutor en Node solo admite clave SSH. ` +
        'Pásalo a clave o usa ssh.executor "powershell" en Windows.',
    );

  // 2. Bloque Host del alias: HostName, Port y User deben coincidir con el inventario.
  let target;
  try {
    target = parseHostBlock(fs.readFileSync(local('credentialsFile'), 'utf8'), alias);
  } catch (e) {
    if (e.code === 'config') throw e;
    throw fail('config', 'No se puede leer el archivo de acceso SSH (credentialsFile en config.local.json).');
  }
  if (
    !target ||
    target.hostname !== asset.ip ||
    !/^[0-9]{1,5}$/.test(target.port) ||
    Number(target.port) !== Number(asset.sshPort) ||
    target.user !== config.sshUser
  )
    throw fail('config', 'El destino o usuario no coinciden con el inventario autorizado.');
  const identity = expandHome(target.identityfile || '');
  if (!isWindows(platform) && /^[a-z]:[\\/]/i.test(identity))
    throw fail(
      'config',
      `IdentityFile de ${alias} es una ruta de Windows; en este servidor debe apuntar a la clave copiada en Linux.`,
    );

  // 3. Consulta fija con huella, según el modo.
  const queryDir = local('queryDir');
  let query =
    readApprovedQuery(config, path.join(queryDir, 'consulta-lectura.txt')) +
    '\n' +
    readApprovedQuery(config, path.join(queryDir, 'complemento-paquetes.txt'));
  let profileKeys = [];
  if (mode === 'specific') {
    if (typeof lookup !== 'string' || !(ALLOWED_LOOKUPS.includes(lookup) || PHP_LOOKUP.test(lookup)))
      throw fail('config', 'Búsqueda concreta no autorizada.');
    query = readApprovedQuery(config, path.join(lookupDir, `${lookup}.sh`), lookupKey(`${lookup}.sh`));
  }
  if (mode === 'confirm') {
    const template = readApprovedQuery(
      config,
      path.join(lookupDir, 'confirmar.sh'),
      lookupKey('confirmar.sh'),
    );
    if (!Array.isArray(data)) throw fail('config', 'Faltan los datos de confirmación.');
    const lines = data.filter((line) => line !== '');
    if (
      !lines.length ||
      lines.length > MAX_CONFIRM_LINES ||
      lines.some((line) => typeof line !== 'string' || !LINE_PATTERN.test(line))
    )
      throw fail('config', 'Datos de confirmación no válidos.');
    query = template.split('__DATOS__').join(lines.join('\n'));
  }
  if (mode === 'partial') {
    const list = Array.isArray(profiles) ? profiles : String(profiles).split(',');
    profileKeys = [...new Set(list)].sort();
    if (
      !profileKeys.length ||
      profileKeys.some((key) => typeof key !== 'string' || !Object.hasOwn(PACKAGE_PATTERNS, key))
    )
      throw fail('config', 'Perfil parcial no autorizado.');
    const packagePattern = profileKeys.map((key) => `(${PACKAGE_PATTERNS[key]})`).join('|');
    const servicePattern = profileKeys.map((key) => `(${SERVICE_PATTERNS[key]})`).join('|');
    query = readApprovedQuery(config, path.join(lookupDir, 'parcial.sh'), lookupKey('parcial.sh'))
      .split('__PACKAGES__')
      .join(packagePattern)
      .split('__SERVICES__')
      .join(servicePattern);
    if (profileKeys.includes('nginx')) query += '\n' + NGINX_BLOCK;
    query += '\n' + FIN_LINE + '\n';
  }

  // 4. Ensayo: valida destino, huellas y datos sin conectar.
  if (dryRun)
    return {
      alias,
      mode,
      dryRun: true,
      user: config.sshUser,
      port: asset.sshPort,
      queryLength: query.length,
      queryHash: sha256(Buffer.from(query, 'utf8')),
    };

  // 5. Conexión: identidad presente, argumentos fijos, tiempo máximo y secciones esperadas.
  if (!identity || !fs.existsSync(identity)) throw fail('identity', 'Identidad SSH no disponible.');
  const args = buildSshArgs({ ...target, identityfile: identity }, query, config);
  const binary = config.ssh?.binary;
  if (typeof binary !== 'string' || !binary) throw fail('config', 'Falta ssh.binary en config.local.json.');
  const result = await sshLimiter.run(() => execute(exec, binary, args, timeoutMs));
  const body = result.stdout;
  if (result.code !== 0 || !body.includes('=== FIN ===') || !body.includes(EXPECTED_SECTION[mode]))
    throw classify(result.stderr);
  return {
    alias,
    checkedAt: now().toISOString(),
    body,
    mode,
    lookup,
    profiles: profileKeys,
    limited: result.stderr.length > 0,
  };
}

module.exports = {
  runQuery,
  buildSshArgs,
  parseHostBlock,
  ALLOWED_LOOKUPS,
  PHP_LOOKUP,
  PACKAGE_PATTERNS,
  SERVICE_PATTERNS,
  LINE_PATTERN,
  NGINX_BLOCK,
  MAX_CONNECTIONS,
};
