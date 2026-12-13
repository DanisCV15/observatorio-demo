'use strict';
// Inventario de EJEMPLO con datos ficticios (IPs de documentación RFC 5737).
// El inventario real vive en data/inventory.js (no versionado); sin él la app muestra este ejemplo.
const source = 'ejemplo/Inventario%20seguridad%20-%20Consolidado.md';
const summary = 'ejemplo/Informes%20de%20servidores%20-%20Estado%20y%20acceso%20de%20inventario.md';
const states = {
  attention: { label: 'Revisar observaciones', tone: 'amber' },
  observed: { label: 'Inventariado · alcance limitado', tone: 'blue' },
};
const exampleInventory = (hostname, ip, panel, php) => ({
  system: {
    hostname,
    kernelEnEjecucion: '5.14.0-427.13.1.el9_4.x86_64',
    discos: [
      {
        kind: 'disco',
        device: '/dev/vda1',
        total: '80000000',
        used: '32000000',
        available: '48000000',
        percent: 40,
        mount: '/',
      },
    ],
  },
  network: {
    ip,
    puertoSSH: 22,
    escuchas: [
      { protocol: 'tcp', state: 'LISTEN', local: '0.0.0.0:22', port: 22, scope: 'public' },
      { protocol: 'tcp', state: 'LISTEN', local: '0.0.0.0:443', port: 443, scope: 'public' },
      { protocol: 'tcp', state: 'LISTEN', local: '127.0.0.1:3306', port: 3306, scope: 'local' },
    ],
    limite: 'Ejemplo: solo puertos en escucha.',
  },
  services: {
    activos: [
      { unit: 'nginx.service', load: 'loaded', active: 'active', sub: 'running' },
      { unit: 'sshd.service', load: 'loaded', active: 'active', sub: 'running' },
    ],
    unidadesFallidas: [],
  },
  runtimes: {
    phpInstalado: [
      { name: 'php' + php.replace('.', '') + '-cli', version: php + '.0-1', architecture: 'x86_64' },
    ],
    phpFpmActivo: [
      {
        unit: 'php' + php.replace('.', '') + '-fpm.service',
        load: 'loaded',
        active: 'active',
        sub: 'running',
      },
    ],
    limite: 'Ejemplo: versiones de paquete, no configuración.',
  },
  packages: [
    { name: 'nginx', version: '1:1.20.1-14.el9', architecture: 'x86_64' },
    { name: 'openssl', version: '1:3.0.7-27.el9', architecture: 'x86_64' },
    { name: 'kernel', version: '5.14.0-427.13.1.el9_4', architecture: 'x86_64' },
  ],
  web: { panel: [panel], configuracionParcial: 'Ejemplo: configuración web no revisada.' },
  databases: [{ name: 'mariadb-server', version: '3:10.5.22-1.el9', architecture: 'x86_64' }],
  containers: { paquetes: [], limite: 'Ejemplo: sin contenedores.' },
  security: {
    servicios: [{ unit: 'firewalld.service', load: 'loaded', active: 'active', sub: 'running' }],
    sshParcial: 'Ejemplo: PasswordAuthentication no',
    avisoReinicio: false,
    observaciones: [{ kind: 'nota-ejemplo', text: 'Servidor ficticio para pruebas y demostración.' }],
    limites: ['Datos ficticios.'],
  },
  backups: 'Ejemplo: copia diaria declarada, no verificada.',
  monitoring: 'Ejemplo: sin monitorización declarada.',
  other: {
    cambiosDesde19Noviembre: {
      reference: '2026-11-19',
      panelPrevious: panel,
      changedPackageCount: 1,
      changedPackages: [{ name: 'openssl', previous: '1:3.0.7-25.el9', current: '1:3.0.7-27.el9' }],
    },
    evidencia: {
      main: 'ejemplo.txt',
      sha256: '0000000000000000000000000000000000000000000000000000000000000000',
      supplement: '',
      clientDiagnostics: '',
      supplementDiagnostics: '',
      complete: true,
      authentication: 'Ejemplo',
    },
    fechaUTC: '2026-11-23T10:00:00.0000000Z',
  },
});
const servers = [
  {
    id: 1,
    name: 'DemoWeb1',
    os: 'AlmaLinux 9.4 (Seafoam Ocelot)',
    status: 'attention',
    date: '23/11/2026',
    evidence: 'Ejemplo: inventario ficticio.',
    finding: 'Ejemplo: observaciones ficticias pendientes de revisar.',
    next: 'Ejemplo: revisar las observaciones.',
    nginx: 'Ejemplo: NGINX 1.20.1 del repositorio de la distribución.',
    php: 'Ejemplo: php83-cli 8.3.0-1.',
    access: 'SSH de solo lectura · usuario_ejemplo',
    inventory: exampleInventory('demoweb1.example.test', '203.0.113.10', 'Plesk Obsidian 18.0.60', '8.3'),
  },
  {
    id: 2,
    name: 'DemoWeb2',
    os: 'AlmaLinux 8.10 (Cerulean Leopard)',
    status: 'attention',
    date: '23/11/2026',
    evidence: 'Ejemplo: inventario ficticio.',
    finding: 'Ejemplo: observaciones ficticias pendientes de revisar.',
    next: 'Ejemplo: revisar las observaciones.',
    nginx: 'Ejemplo: NGINX 1.20.1 del repositorio de la distribución.',
    php: 'Ejemplo: php74-cli 7.4.0-1.',
    access: 'SSH de solo lectura · usuario_ejemplo',
    inventory: exampleInventory('demoweb2.example.test', '203.0.113.20', 'cPanel 118.0.12', '7.4'),
  },
  {
    id: 3,
    name: 'DemoBD',
    os: 'Ubuntu 22.04.4 LTS (Jammy Jellyfish)',
    status: 'observed',
    date: '23/11/2026',
    evidence: 'Ejemplo: inventario ficticio.',
    finding: 'Ejemplo: alcance limitado.',
    next: 'Ejemplo: completar el inventario.',
    nginx: 'Ejemplo: sin NGINX.',
    php: 'Ejemplo: php81-cli 8.1.0-1.',
    access: 'SSH de solo lectura · usuario_ejemplo',
    inventory: exampleInventory('demobd.example.test', '198.51.100.30', 'Sin panel', '8.1'),
  },
];
const esc = (v) =>
  String(v).replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
const badge = (s) => `<span class="pill ${states[s].tone}">${states[s].label}</span>`;
const count = (s) => servers.filter((x) => x.status === s).length;
