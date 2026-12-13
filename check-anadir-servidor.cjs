'use strict';
// Pruebas de tools/anadir-servidor.cjs con archivos temporales: alta, renombrado, paso a clave,
// comprobación de los 4 sitios y conservación del formato de los archivos.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const tool = require('./tools/anadir-servidor.cjs');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-anadir-'));
const file = (name) => path.join(dir, name);
const asset = (alias, ip) => ({ alias, ip, sshPort: 22, account: 'inventario', os: 'AlmaLinux 9', packages: [] });
const server = (id, name) => ({ id, name, os: 'AlmaLinux 9', status: 'attention', inventory: { system: {} } });

function setup() {
  for (const f of fs.readdirSync(dir)) fs.rmSync(file(f));
  const config = {
    workspaceRoot: dir,
    sshUser: 'inventario',
    inventoryBaseline: 'base.json',
    credentialsFile: 'ssh_config',
    excludeIpPrefixes: ['192.168.0.0/16'],
    approvedHosts: ['203.0.113.10', '203.0.113.20'],
    passwordHosts: { 'web dos': { entrada: 'x' } },
    criticality: { web1: 'alta', 'web dos': 'alta' },
    ssh: { knownHosts: file('known_hosts') },
  };
  fs.writeFileSync(file('config.json'), JSON.stringify(config, null, 2) + '\n');
  fs.writeFileSync(
    file('base.json'),
    JSON.stringify({ schema: 1, assets: [asset('web1', '203.0.113.10'), asset('web dos', '203.0.113.20')] }, null, 2),
  );
  fs.writeFileSync(
    file('inventory.js'),
    "'use strict';\nconst states={};\nconst servers=" +
      JSON.stringify([server(1, 'web1'), server(7, 'web dos')], null, 2) +
      ';\nconst count=s=>servers.length;\n',
  );
  fs.writeFileSync(
    file('ssh_config'),
    'Host web1\n  HostName 203.0.113.10\n  User inventario\n  IdentityFile ~/.ssh/id\n  Password secreto\n',
  );
  fs.writeFileSync(file('known_hosts'), '203.0.113.10 ssh-ed25519 AAAA\n');
}
const opts = (args) =>
  tool.parseArgs([...args, '--config', file('config.json'), '--inventario', file('inventory.js')]);
const run = (args) => {
  const o = opts(args);
  const ctx = tool.load(o);
  const result = tool.plan(ctx, o, new Date(2026, 11, 1));
  if (o.apply) tool.apply(ctx, result, o.command, new Date(2026, 11, 1, 10));
  return result;
};
const failing = (alias) =>
  tool
    .check(tool.load(opts(['comprobar', alias])), alias)
    .filter((c) => !c.ok)
    .map((c) => c.text);
const backups = () => fs.readdirSync(dir).filter((f) => f.includes('.antes-'));

try {
  // Formato: leer y volver a escribir sin cambios deja los archivos idénticos.
  setup();
  {
    const inv = tool.readInventory(file('inventory.js'));
    assert.equal(inv.render(inv.servers), fs.readFileSync(file('inventory.js'), 'utf8'));
    const cfg = tool.readJson(file('config.json'));
    assert.equal(cfg.render(cfg.data), fs.readFileSync(file('config.json'), 'utf8'));
  }

  // Comprobación: web1 completo; sin mostrar valores del archivo de acceso.
  assert.deepEqual(failing('web1'), []);
  const checks = tool.check(tool.load(opts(['comprobar', 'web dos'])), 'web dos');
  assert.ok(!JSON.stringify(checks).includes('secreto'));
  assert.deepEqual(
    checks.filter((c) => !c.ok).map((c) => c.text),
    [
      'Alias sin espacios ni caracteres raros',
      'Entra con clave (no está en passwordHosts)',
      'Bloque «Host web dos» en el archivo de acceso SSH (credentialsFile)',
      'Huella en known_hosts',
    ],
  );

  // Sin --aplicar no se escribe nada.
  const before = fs.readFileSync(file('config.json'), 'utf8');
  run(['anadir', '--alias', 'web3', '--ip', '203.0.113.30', '--so', 'Debian 12']);
  assert.equal(fs.readFileSync(file('config.json'), 'utf8'), before);
  assert.deepEqual(backups(), []);

  // Alta: los tres archivos, con copia previa de cada uno.
  run(['anadir', '--alias', 'web3', '--ip', '203.0.113.30', '--so', 'Debian 12', '--puerto', '2222', '--aplicar']);
  assert.equal(backups().length, 3);
  const cfg = JSON.parse(fs.readFileSync(file('config.json'), 'utf8'));
  assert.ok(cfg.approvedHosts.includes('203.0.113.30'));
  assert.equal(cfg.criticality['203.0.113.30'], 'alta');
  const base = JSON.parse(fs.readFileSync(file('base.json'), 'utf8'));
  assert.deepEqual(
    [base.assets[2].alias, base.assets[2].ip, base.assets[2].sshPort, base.assets[2].account],
    ['web3', '203.0.113.30', 2222, 'inventario'],
  );
  const inv = tool.readInventory(file('inventory.js'));
  assert.deepEqual([inv.servers[2].id, inv.servers[2].name, inv.servers[2].date], [8, 'web3', '01/12/2026']);
  assert.ok(fs.readFileSync(file('inventory.js'), 'utf8').endsWith('const count=s=>servers.length;\n'));
  assert.deepEqual(failing('web3'), [
    'Bloque «Host web3» en el archivo de acceso SSH (credentialsFile)',
    'Huella en known_hosts',
  ]);
  // Con el bloque Host y la huella (puerto no estándar) queda completo.
  fs.appendFileSync(file('ssh_config'), 'Host web3\n  HostName 203.0.113.30\n  Port 2222\n  User inventario\n  IdentityFile ~/.ssh/id\n');
  fs.appendFileSync(file('known_hosts'), '[203.0.113.30]:2222 ssh-ed25519 BBBB\n');
  assert.deepEqual(failing('web3'), []);
  // Un Port distinto del inventario se detecta.
  fs.appendFileSync(file('ssh_config'), 'Host web3\n  HostName 203.0.113.30\n  User inventario\n  IdentityFile ~/.ssh/id\n');
  assert.deepEqual(failing('web3'), ['Port igual al puerto del inventario']);

  // Rechazos del alta.
  const rejects = (args, re) => assert.throws(() => run(args), re);
  rejects(['anadir', '--alias', 'WEB1', '--ip', '203.0.113.40', '--so', 'x'], /Ya existe/);
  rejects(['anadir', '--alias', 'con espacio', '--ip', '203.0.113.40', '--so', 'x'], /Alias no válido/);
  rejects(['anadir', '--alias', 'web4', '--ip', '192.168.1.5', '--so', 'x'], /excludeIpPrefixes/);
  rejects(['anadir', '--alias', 'web4', '--ip', '999.1.1.1', '--so', 'x'], /IP no válida/);
  rejects(['anadir', '--alias', 'web4', '--ip', '203.0.113.40'], /--so/);
  rejects(['anadir', '--alias', 'web4', '--ip', '203.0.113.40', '--so', 'x', '--criticidad', 'max'], /Criticidad/);
  assert.throws(() => opts(['anadir', '--raro']), /Argumento desconocido/);

  // Renombrado: base, ficha y claves de config; el resto intacto.
  setup();
  run(['renombrar', '--de', 'web dos', '--a', 'web-dos', '--aplicar']);
  const cfg2 = JSON.parse(fs.readFileSync(file('config.json'), 'utf8'));
  assert.deepEqual(Object.keys(cfg2.criticality), ['web1', 'web-dos']);
  assert.deepEqual(cfg2.passwordHosts, { 'web-dos': { entrada: 'x' } });
  assert.deepEqual(
    JSON.parse(fs.readFileSync(file('base.json'), 'utf8')).assets.map((a) => a.alias),
    ['web1', 'web-dos'],
  );
  assert.deepEqual(
    tool.readInventory(file('inventory.js')).servers.map((s) => [s.id, s.name]),
    [
      [1, 'web1'],
      [7, 'web-dos'],
    ],
  );
  assert.throws(() => run(['renombrar', '--de', 'web-dos', '--a', 'Web1']), /Ya existe/);
  assert.throws(() => run(['renombrar', '--de', 'nadie', '--a', 'otro']), /No hay ningún servidor/);

  // Paso a clave: solo sale de passwordHosts; repetirlo no cambia nada.
  run(['usar-clave', 'web-dos', '--aplicar']);
  assert.deepEqual(JSON.parse(fs.readFileSync(file('config.json'), 'utf8')).passwordHosts, {});
  assert.deepEqual(run(['usar-clave', 'web-dos']).files, {});

  // --- alta (servidor Linux): también ssh_config y known_hosts ---
  const crypto = require('node:crypto');
  const sshString = (b) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    return Buffer.concat([len, b]);
  };
  const raw = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
  const blob = Buffer.concat([sshString(Buffer.from('ssh-ed25519')), sshString(raw)]);
  const hostKey = `ssh-ed25519 ${blob.toString('base64')} root@web`;
  const expectedFp = 'SHA256:' + crypto.createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
  assert.equal(tool.parseHostKey(hostKey).fingerprint, expectedFp);
  assert.equal(tool.parseHostKey('203.0.113.9 ' + hostKey).type, 'ssh-ed25519');
  assert.throws(() => tool.parseHostKey('ssh-ed25519 AAAAB3NzaC1yc2E='), /no corresponde/);
  assert.throws(() => tool.parseHostKey('hola'), /debe empezar/);

  // setHostBlock: sustituye solo el bloque exacto y conserva el resto.
  const sshText = 'Host a\n  HostName 198.51.100.1\n\nHost web dos\n  User root\n  Port 2200\nHost b\n  HostName 198.51.100.2\n';
  const replaced = tool.setHostBlock(sshText, 'web dos', { hostname: '198.51.100.9', port: 22, user: 'u', identityfile: '/k' });
  assert.match(replaced, /Host a\n {2}HostName 198.51.100.1\n\nHost web dos\n {2}HostName 198.51.100.9\n {2}User u\n {2}Port 22\n {2}IdentityFile \/k\nHost b\n/);
  assert.ok(!replaced.includes('User root'));
  assert.match(tool.setHostBlock('Host a\n', 'c', { hostname: 'h', port: 2, user: 'u', identityfile: '/k' }), /^Host a\n\nHost c\n/);

  const alta = (args, platform = 'linux') => {
    const o = { ...opts(['alta', ...args]), platform };
    const ctx = tool.load(o);
    const result = tool.planAlta(ctx, o, new Date(2026, 11, 1));
    if (o.apply) tool.apply(ctx, result, 'alta', new Date(2026, 11, 1, 11));
    return result;
  };
  setup();
  assert.throws(() => alta(['--alias', 'web1'], 'win32'), /solo se usa en el servidor Linux/);
  // Existente con User equivocado, sin autorizar y sin huella: pide la clave; con ella, lo deja completo.
  fs.writeFileSync(file('ssh_config'), 'Host web1\n  HostName 203.0.113.10\n  User root\n  IdentityFile ~/.ssh/id\n');
  fs.writeFileSync(file('known_hosts'), '');
  const c0 = JSON.parse(fs.readFileSync(file('config.json'), 'utf8'));
  c0.approvedHosts = [];
  c0.criticality = {};
  fs.writeFileSync(file('config.json'), JSON.stringify(c0, null, 2) + '\n');
  assert.throws(() => alta(['--alias', 'web1']), /Falta la huella/);
  assert.throws(() => alta(['--alias', 'web1', '--ip', '203.0.113.99']), /otra IP/);
  alta(['--alias', 'web1', '--clave-host', hostKey, '--aplicar']);
  const c1 = JSON.parse(fs.readFileSync(file('config.json'), 'utf8'));
  assert.deepEqual([c1.approvedHosts, c1.criticality], [['203.0.113.10'], { '203.0.113.10': 'alta' }]);
  assert.match(fs.readFileSync(file('ssh_config'), 'utf8'), /User inventario\n {2}Port 22\n {2}IdentityFile \/var\/lib\/observatorio\/\.ssh\/id_inventario/);
  assert.equal(fs.readFileSync(file('known_hosts'), 'utf8'), `203.0.113.10 ssh-ed25519 ${blob.toString('base64')}\n`);
  assert.deepEqual(failing('web1'), []);
  // Repetirlo no cambia nada.
  assert.deepEqual(alta(['--alias', 'web1', '--clave-host', hostKey]).files, {});
  // Nuevo con puerto no estándar: alta en los 5 archivos.
  const r = alta(['--alias', 'web9', '--ip', '203.0.113.90', '--so', 'Debian 12', '--puerto', '2222', '--clave-host', hostKey, '--aplicar']);
  assert.deepEqual(Object.keys(r.files).sort(), ['baseline', 'config', 'credentials', 'inventory', 'knownHosts']);
  assert.ok(fs.readFileSync(file('known_hosts'), 'utf8').includes('[203.0.113.90]:2222 ssh-ed25519'));
  assert.deepEqual(failing('web9'), []);
  // Nunca sobre credenciales.txt.
  assert.equal(tool.sshWritable({ credentials: '/x/credenciales.txt' }, 'linux'), false);
  assert.equal(tool.sshWritable({ credentials: '/var/lib/observatorio/.ssh/ssh_config' }, 'linux'), true);

  // Primera revisión completa de un servidor recién dado de alta: su ficha no tiene nombre aún.
  {
    const { parseSnapshot } = require('./verification.cjs');
    const body = (host) =>
      '=== IDENTIDAD ===\n2026-12-03T10:00:00Z\nuid=1118(inventario_ro) gid=1120(inventario_ro)\n' +
      host +
      '\n4.18\nPRETTY_NAME="AlmaLinux 8.10"\n=== PAQUETES SEGURIDAD ===\nopenssl\t1:1.1.1k\tx86_64\tinstalled\tepoch=1\n' +
      '=== COMPONENTES PANEL ===\n\n=== FIN ===\n';
    const raw = (host) => ({ alias: 'nuevo', checkedAt: '2026-12-03T10:00:00Z', body: body(host) });
    const fresh = parseSnapshot(raw('nuevo.example.com'), { alias: 'nuevo', hostname: '', packages: [] });
    assert.equal(fresh.hostname, 'nuevo.example.com', 'la primera revisión guarda el nombre del servidor');
    assert.equal(parseSnapshot(raw('nuevo.example.com'), fresh).hostname, 'nuevo.example.com');
    assert.throws(() => parseSnapshot(raw('otro.example.com'), fresh), /identidad del servidor cambi/);
    assert.throws(
      () => parseSnapshot(raw(''), { alias: 'nuevo', hostname: '', packages: [] }),
      /identidad del servidor cambi/,
      'sin nombre en la respuesta no se acepta',
    );
  }

  console.log('check-anadir-servidor: OK');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
