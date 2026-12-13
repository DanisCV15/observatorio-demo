'use strict';
// Capturas para la documentación (README de GitHub), hechas con Edge sobre el servidor de prueba de
// e2e: inventario de ejemplo (inventory.example.js), avisos y noticias sintéticos de fixtures.cjs y
// sin red. No usan el puerto 8765, ni data/, ni ningún dato real de servidores o clientes.
//
// Uso: node e2e/capturas.cjs [carpeta de salida]   (por defecto docs/capturas)
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright-core');
const fixtures = require('./fixtures.cjs');

const appDir = path.join(__dirname, '..');
const outDir = path.resolve(process.argv[2] || path.join(appDir, 'docs', 'capturas'));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-capturas-'));
const fail = async () => {
  throw Error('Desactivado en las capturas.');
};

async function startServer() {
  const { createServer } = require(path.join(appDir, 'preview.cjs'));
  const { stateFile, configFile } = fixtures.prepare(tmp, appDir);
  const server = createServer(stateFile, {
    inventoryFile: path.join(appDir, 'inventory.example.js'),
    triageOptions: { inventoryProvider: () => [] },
    collectorOptions: { fetcher: async () => ({ status: 403, body: '' }) },
    bridgeOptions: { exec: fail, configFile: path.join(tmp, 'chat-config.json') },
    verifierOptions: { exec: fail, powershell: 'no-disponible', config: {} },
    vulnOptions: { configFile, fetcher: fail, exec: fail, powershell: 'no-disponible' },
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return { server, base: 'http://127.0.0.1:' + server.address().port };
}

async function ready(page) {
  await page.waitForFunction(
    () =>
      !/Iniciando/.test(document.getElementById('storage-mode')?.textContent || 'Iniciando') &&
      document.querySelector('#content h1'),
  );
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(300);
}

// Consultas de ejemplo (solo en la página, no se guardan): una respondida y otra pensando.
function demoConsultations() {
  const now = Date.now();
  state.consultations.push(
    {
      id: 'consulta-demo-1',
      title: 'OpenSSL · ¿afecta a DemoWeb1?',
      created: new Date(now - 3600e3).toISOString(),
      question: 'Caso de ejemplo.',
      delivery: { status: 'delivered' },
      answer: {
        summary:
          'La versión instalada ya incluye la corrección del proveedor. No hace falta actuar; conviene reiniciar los servicios que usan OpenSSL si no se ha hecho.',
      },
    },
    {
      id: 'consulta-demo-2',
      title: 'nginx · contraste con el aviso del fabricante',
      created: new Date(now - 120e3).toISOString(),
      question: 'Caso de ejemplo.',
      answer: null,
      delivery: { status: 'queued' },
    },
  );
  render();
}

const shots = [
  { file: 'prioridades.png', hash: '#prioridades', note: 'Prioridades: casos por problema' },
  {
    file: 'prioridades-ficha.png',
    hash: '#prioridades',
    note: 'Ficha de caso desplegada',
    async prepare(page) {
      const card = page.locator('#vuln-results article.case-card').first();
      await card
        .locator('[data-case-fold]')
        .click()
        .catch(() => {});
      await card
        .locator('details.case-server-detail summary')
        .first()
        .click()
        .catch(() => {});
      await card.scrollIntoViewIfNeeded();
      return card;
    },
  },
  { file: 'vista-general.png', hash: '#overview', note: 'Vista general' },
  { file: 'servidores.png', hash: '#servers', note: 'Inventario de servidores' },
  { file: 'fuentes.png', hash: '#sources', note: 'Fuentes de noticias' },
  {
    file: 'consultas-ia.png',
    hash: '#consult',
    note: 'Consultas con IA, con una pensando',
    async prepare(page) {
      await page.evaluate(demoConsultations);
    },
  },
  { file: 'informes.png', hash: '#reports', note: 'Informes' },
];

(async () => {
  const { server, base } = await startServer();
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  // Sin red: solo el servidor de prueba.
  await ctx.route('**/*', (route) =>
    route.request().url().startsWith(base) ? route.continue() : route.abort(),
  );
  fs.mkdirSync(outDir, { recursive: true });
  try {
    for (const s of shots) {
      const page = await ctx.newPage();
      await page.goto(base + '/' + s.hash);
      await ready(page);
      const target = s.prepare ? await s.prepare(page) : null;
      await page.waitForTimeout(400);
      const file = path.join(outDir, s.file);
      if (target) await target.screenshot({ path: file });
      else await page.screenshot({ path: file });
      console.log('OK ' + s.file + ' · ' + s.note);
      await page.close();
    }
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  console.log('Capturas en ' + outDir);
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
