'use strict';
// Datos sintéticos para las pruebas de interfaz: tres servidores del inventario de ejemplo
// (DemoWeb1, DemoWeb2, DemoBD) y unos pocos más inventados para que haya una ficha larga.
// Nada procede de data/ ni de servidores reales.
const fs = require('node:fs');
const path = require('node:path');

const ALMA9 = 'AlmaLinux 9.4 (Seafoam Ocelot)';
const ALMA8 = 'AlmaLinux 8.10 (Cerulean Leopard)';
const UBUNTU = 'Ubuntu 22.04.4 LTS (Jammy Jellyfish)';
const CHECKED = '2026-11-20T10:00:00Z';

const confirmation = (status, reason) => ({ status, reason, checkedAt: CHECKED, packages: [] });

function finding(alias, os, group, status, extra = {}) {
  return {
    key: alias + '|' + group,
    alias,
    type: 'package',
    group,
    os,
    packages: [{ name: group, installed: '1.0-1', fixed: '1.0-2' }],
    advisories: [
      { id: 'ALSA-' + group, label: 'moderate', summary: group, fixed: '1.0-2', published: '2026-11-01' },
    ],
    advisoryCount: 1,
    cves: ['CVE-2026-1' + group.length + '00'],
    cveCount: 1,
    fixAvailable: true,
    priority: 'media',
    score: 50,
    reasons: ['Motivo sintético de prueba.'],
    criticality: 'media',
    confirmation: confirmation(status, 'Prueba: ' + status),
    ...extra,
  };
}

// Núcleo: muchos servidores y paquetes para que la ficha supere la altura estándar.
const kernelPackages = Array.from({ length: 14 }, (_, i) => ({
  name: i === 0 ? 'kernel-core' : 'kernel-extra-' + i,
  installed: '5.14.0-427.13.1.el9_4',
  fixed: '5.14.0-503.1.1.el9_5',
}));
const kernelAliases = [
  ['DemoWeb1', ALMA9],
  ['DemoWeb2', ALMA8],
  ['demo-extra-1', ALMA9],
  ['demo-extra-2', ALMA9],
  ['demo-extra-3', ALMA9],
  ['demo-extra-4', ALMA9],
  ['demo-extra-5', ALMA9],
];
const kernelFindings = kernelAliases.map(([alias, os]) =>
  finding(alias, os, 'kernel', 'confirmed', {
    packages: kernelPackages,
    advisories: Array.from({ length: 6 }, (_, i) => ({
      id: 'ALSA-2026:90' + i,
      label: i ? 'important' : 'critical',
      summary: 'Actualización del núcleo ' + i,
      fixed: '5.14.0-503.1.1.el9_5',
      published: '2026-11-0' + (i + 1),
    })),
    advisoryCount: 6,
    cves: ['CVE-2024-1086', 'CVE-2026-0001', 'CVE-2026-0002'],
    cveCount: 3,
    kernel: { running: '5.14.0-427.13.1.el9_4.x86_64', newest: '5.14.0-427.13.1.el9_4', kernelcare: false, rebootFixes: false },
    priority: 'crítica',
    score: 120,
    kev: [{ cve: 'CVE-2024-1086', added: '2024-05-30', ransomware: true }],
    reasons: ['Explotado activamente.'],
  }),
);

const vulnsResult = {
  generatedAt: '2026-11-20T09:00:00Z',
  coverage: [
    { alias: 'DemoWeb1', os: ALMA9, status: 'checked', packages: 3 },
    { alias: 'DemoWeb2', os: ALMA8, status: 'checked', packages: 3 },
    { alias: 'DemoBD', os: UBUNTU, status: 'checked', packages: 3 },
  ],
  findings: [
    ...kernelFindings,
    // A actuar, con corrección y unida a una noticia por CVE.
    finding('DemoBD', UBUNTU, 'openssl', 'confirmed', {
      cves: ['CVE-2026-5000'],
      priority: 'alta',
      score: 80,
    }),
    // A actuar, sin corrección publicada.
    finding('DemoWeb1', ALMA9, 'nginx', 'confirmed', { fixAvailable: false, priority: 'baja', score: 20 }),
    // Sistema sin soporte (eol): a actuar, sin corrección.
    {
      key: 'DemoWeb2|eol',
      alias: 'DemoWeb2',
      type: 'eol',
      title: 'Sistema operativo sin soporte de seguridad',
      detail: 'Sistema de ejemplo sin soporte.',
      os: ALMA8,
      cves: [],
      fixAvailable: false,
      priority: 'crítica',
      score: 95,
      confirmation: confirmation('confirmed', 'Sistema sin soporte (prueba).'),
    },
    finding('DemoBD', UBUNTU, 'curl', 'unconfirmed', { priority: 'alta', score: 70 }),
    finding('DemoWeb2', ALMA8, 'sudo', 'pending'),
    finding('DemoWeb1', ALMA9, 'zlib', 'dismissed', { priority: 'baja', score: 10 }),
  ],
};

const news = [
  {
    id: 'news-0123456789abcdef0123',
    title: 'OpenSSL publica correcciones (prueba)',
    url: 'https://openssl.example/aviso',
    sourceIds: ['src-1'],
    published: '2026-11-18T00:00:00Z',
    firstSeen: '2026-11-18T08:00:00Z',
    lastSeen: '2026-11-18T08:00:00Z',
    cves: ['CVE-2026-5000'],
    status: 'pending',
    // Noticia ya conservada en el histórico (coincidió en una pasada anterior).
    retainedForMatch: true,
    firstMatchedAt: '2026-11-18T09:00:00Z',
    events: [],
    comparison: { association: 'informational', products: ['OpenSSL'], matches: [] },
  },
  {
    id: 'news-fedcba9876543210fedc',
    title: 'Aviso informativo sin servidores (prueba)',
    url: 'https://cpanel.example/aviso',
    sourceIds: ['src-2'],
    firstSeen: '2026-11-17T08:00:00Z',
    lastSeen: '2026-11-17T08:00:00Z',
    cves: [],
    status: 'pending',
    // Noticia ya conservada en el histórico (coincidió en una pasada anterior).
    retainedForMatch: true,
    firstMatchedAt: '2026-11-18T09:00:00Z',
    events: [],
    comparison: { association: 'informational', products: ['cPanel'], matches: [] },
  },
];

// Prepara la carpeta temporal: estado (semilla del repositorio + noticias), resultado OSV y configuración.
function prepare(dir, appDir) {
  const stateDir = path.join(dir, 'estado');
  fs.mkdirSync(path.join(stateDir, 'osv'), { recursive: true });
  const seed = JSON.parse(fs.readFileSync(path.join(appDir, 'seed-state.json'), 'utf8'));
  fs.writeFileSync(path.join(stateDir, 'state.json'), JSON.stringify({ revision: 1, state: { ...seed, news } }));
  fs.writeFileSync(path.join(stateDir, 'osv', 'result.json'), JSON.stringify(vulnsResult));
  const configFile = path.join(dir, 'config.json');
  fs.writeFileSync(configFile, '{}\n');
  return { stateFile: path.join(stateDir, 'state.json'), configFile };
}

module.exports = { prepare, vulnsResult, news };
