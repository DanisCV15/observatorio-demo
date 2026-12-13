'use strict';
// Pruebas de interfaz de Observatorio con Microsoft Edge (playwright-core, sin descargar navegadores).
// Levanta su propio servidor (createServer de preview.cjs) en un puerto libre, con estado y
// resultados OSV sintéticos en una carpeta temporal. No usa el puerto 8765, ni data/, ni la red:
// cualquier petición que no vaya al servidor de prueba se bloquea y cuenta como fallo.
//
// Uso: node e2e/run.cjs [--app <carpeta de la app>] [--solo <texto>] [--headed] [--estricto]
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright-core');
const fixtures = require('./fixtures.cjs');

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const appDir = path.resolve(opt('--app') || path.join(__dirname, '..'));
const only = opt('--solo');
const headed = args.includes('--headed');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-e2e-'));
const shotsDir = path.join(tmp, 'capturas');
const fail = async () => {
  throw Error('Desactivado en las pruebas de interfaz.');
};

// extra: opciones adicionales de createServer (p. ej. tls y auth); dir: carpeta de datos propia.
async function startServer(extra = {}, dir = tmp) {
  const { createServer } = require(path.join(appDir, 'preview.cjs'));
  const { stateFile, configFile } = fixtures.prepare(dir, appDir);
  const server = createServer(stateFile, {
    ...extra,
    inventoryFile: path.join(appDir, 'inventory.example.js'),
    // Sin inventario de seguridad real: el contraste trabaja con una lista vacía.
    triageOptions: { inventoryProvider: () => [] },
    // Sin red ni procesos externos: recogida, chat, SSH y avisos quedan anulados.
    collectorOptions: { fetcher: async () => ({ status: 403, body: '' }) },
    bridgeOptions: { exec: fail, configFile: path.join(tmp, 'chat-config.json') },
    verifierOptions: { exec: fail, powershell: 'no-disponible', config: {} },
    vulnOptions: { configFile, fetcher: fail, exec: fail, powershell: 'no-disponible' },
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return { server, base: (extra.tls ? 'https' : 'http') + '://127.0.0.1:' + server.address().port };
}

// ---- Utilidades de página ----
async function openPage(ctx, base, hash = '') {
  const page = await ctx.newPage();
  page.problems = [];
  page.on('pageerror', (e) => page.problems.push('pageerror: ' + e.message));
  page.on('console', (m) => {
    if (m.type() === 'error') page.problems.push('console.error: ' + m.text());
  });
  await page.goto(base + '/' + hash);
  await ready(page);
  return page;
}
async function ready(page) {
  await page.waitForFunction(
    () =>
      !/Iniciando/.test(document.getElementById('storage-mode')?.textContent || 'Iniciando') &&
      document.querySelector('#content h1'),
  );
  await page.waitForLoadState('networkidle');
}
const activeView = (page) =>
  page.evaluate(() => document.querySelector('nav [data-view][aria-current="page"]')?.dataset.view || null);
const pressed = (loc) => loc.getAttribute('aria-pressed');
async function cardIds(page) {
  return page.$$eval('#vuln-results article.case-card', (els) => els.map((e) => e.dataset.case));
}
// Espera a que el número de fichas sea el esperado (la lista se redibuja al filtrar).
async function expectCards(page, ids, what) {
  const want = [...ids].sort();
  try {
    await page.waitForFunction(
      (n) => document.querySelectorAll('#vuln-results article.case-card').length === n,
      want.length,
      { timeout: 3000 },
    );
  } catch {}
  assert.deepEqual((await cardIds(page)).sort(), want, what);
}
async function goView(page, name) {
  const button = page.locator(`nav [data-view="${name}"]`);
  const group = page.locator(`nav details:has([data-view="${name}"])`);
  if ((await group.count()) && !(await group.evaluate((d) => d.open))) await group.locator('summary').click();
  await button.click();
  await page.waitForFunction(
    (v) => document.querySelector(`nav [data-view="${v}"]`)?.classList.contains('active'),
    name,
  );
  await page.waitForLoadState('networkidle');
}
async function openPrioridades(page) {
  await goView(page, 'prioridades');
  await page.locator('[data-vuln-state]').first().waitFor();
}

// ---- Pruebas ----
const tests = [];
// known: fallo ya conocido de la interfaz actual. Se informa como «FALLO CONOCIDO» sin cambiar el código
// de salida, salvo con --estricto; si empieza a pasar, se avisa para quitar la marca.
const test = (name, fn, known) => tests.push({ name, fn, known });
const strict = args.includes('--estricto');

const VIEWS = ['overview', 'servers', 'prioridades', 'sources', 'consult', 'searches', 'reports'];

test('Vistas: cada vista del menú carga sin errores de consola ni pageerror', async ({ page }) => {
  const listed = await page.$$eval('nav [data-view]', (els) => els.map((e) => e.dataset.view));
  assert.deepEqual([...listed].sort(), [...VIEWS].sort(), 'el menú tiene exactamente estas vistas');
  for (const v of listed) {
    await goView(page, v);
    if (v === 'prioridades') await page.locator('[data-vuln-state]').first().waitFor();
    assert.equal(await activeView(page), v, 'vista activa ' + v);
    const h1 = (await page.locator('#content h1').first().textContent()).trim();
    assert.ok(h1, 'la vista ' + v + ' tiene título');
    assert.doesNotMatch(
      await page.locator('#content').textContent(),
      /Requiere el servicio local|no está disponible en este servicio/,
      v,
    );
    assert.deepEqual(page.problems, [], 'sin errores en la vista ' + v);
  }
});

test('Vistas: el enlace directo #prioridades abre Prioridades', async ({ page, ctx, base }) => {
  const deep = await openPage(ctx, base, '#prioridades');
  await deep.locator('[data-vuln-state]').first().waitFor();
  assert.equal(await activeView(deep), 'prioridades');
  assert.deepEqual(deep.problems, []);
  await deep.close();
});

// «Noticias contrastadas» (#alerts) y «Noticias y seguimiento» (#history) se retiraron: sus enlaces
// guardados abren Prioridades, sin avisos de consola.
test('Vistas: los enlaces antiguos #alerts y #history abren Prioridades', async ({ ctx, base }) => {
  for (const hash of ['#alerts', '#history']) {
    const old = await ctx.newPage();
    old.problems = [];
    const warnings = [];
    old.on('pageerror', (e) => old.problems.push('pageerror: ' + e.message));
    old.on('console', (m) => {
      if (m.type() === 'error') old.problems.push('console.error: ' + m.text());
      if (m.type() === 'warning') warnings.push(m.text());
    });
    await old.goto(base + '/' + hash);
    await ready(old);
    await old.locator('[data-vuln-state]').first().waitFor();
    assert.equal(await activeView(old), 'prioridades', hash);
    assert.equal(await old.evaluate(() => location.hash), '#prioridades', 'el hash se corrige en ' + hash);
    assert.deepEqual(old.problems, [], hash);
    assert.deepEqual(
      warnings.filter((w) => /Vista no registrada/.test(w)),
      [],
      hash,
    );
    // También al cambiar el hash con la app ya abierta.
    await old.evaluate(() => (location.hash = '#servers'));
    await old.waitForFunction(() => location.hash === '#servers');
    await old.evaluate((h) => (location.hash = h), hash);
    await old.waitForFunction(() => location.hash === '#prioridades');
    assert.equal(await activeView(old), 'prioridades', hash + ' con la app abierta');
    await old.close();
  }
});

test('Prioridades: las pestañas de estado cambian la lista y marcan aria-pressed', async ({
  page,
  casos,
}) => {
  await openPrioridades(page);
  const tabs = page.locator('[data-vuln-state]');
  const states = await tabs.evaluateAll((els) => els.map((e) => e.dataset.vulnState));
  assert.deepEqual(states, ['confirmed', 'unconfirmed', 'pending', 'dismissed', 'dormant', 'informational']);
  // Por defecto, «A actuar».
  assert.equal(await pressed(page.locator('[data-vuln-state="confirmed"]')), 'true');
  for (const st of [...states.slice(1), states[0]]) {
    await page.locator(`[data-vuln-state="${st}"]`).click();
    const expected = casos.cases.filter((c) => c.state === st).map((c) => c.id);
    if (st !== 'dormant') assert.ok(expected.length, 'hay datos sintéticos para ' + st);
    await expectCards(page, expected, 'fichas en ' + st);
    for (const other of states)
      assert.equal(
        await pressed(page.locator(`[data-vuln-state="${other}"]`)),
        String(other === st),
        `aria-pressed de ${other} con ${st}`,
      );
    const label = await page.locator(`[data-vuln-state="${st}"]`).textContent();
    assert.match(label, new RegExp('· ' + expected.length + '$'), 'recuento en la pestaña ' + st);
  }
  assert.deepEqual(page.problems, []);
});

test('Prioridades: búsqueda, servidor, prioridad, fuente y «Solo con corrección» filtran', async ({
  page,
  casos,
}) => {
  await openPrioridades(page);
  const confirmed = casos.cases.filter((c) => c.state === 'confirmed');
  const ids = (f) => confirmed.filter(f).map((c) => c.id);
  assert.ok(confirmed.length >= 4, 'datos suficientes');
  await expectCards(
    page,
    ids(() => true),
    'sin filtros',
  );

  await page.fill('#vuln-q', 'openssl');
  await expectCards(page, ['osv:openssl'], 'búsqueda openssl');
  await page.fill('#vuln-q', 'CVE-2024-1086');
  await expectCards(page, ['osv:kernel'], 'búsqueda por CVE');
  await page.fill('#vuln-q', 'no-existe-nada');
  await expectCards(page, [], 'búsqueda sin resultados');
  await page.locator('#vuln-results', { hasText: 'Sin casos con estos filtros' }).waitFor();
  await page.fill('#vuln-q', '');
  await expectCards(
    page,
    ids(() => true),
    'búsqueda vacía',
  );

  await page.selectOption('#vuln-alias', 'DemoBD');
  await expectCards(
    page,
    ids((c) => c.servers.some((s) => s.alias === 'DemoBD')),
    'servidor DemoBD',
  );
  await page.selectOption('#vuln-alias', '');
  await expectCards(
    page,
    ids(() => true),
    'todos los servidores',
  );

  await page.selectOption('#vuln-level', 'crítica');
  const crit = ids((c) => c.priority === 'crítica');
  assert.ok(crit.length && crit.length < confirmed.length);
  await expectCards(page, crit, 'prioridad crítica');
  assert.deepEqual(
    [...new Set(await page.$$eval('#vuln-results article.case-card', (e) => e.map((x) => x.dataset.level)))],
    ['crítica'],
  );
  await page.selectOption('#vuln-level', '');

  await page.selectOption('#vuln-source', 'news');
  await expectCards(
    page,
    ids((c) => c.sources.some((s) => s.type === 'news')),
    'fuente noticias',
  );
  await page.selectOption('#vuln-source', 'osv');
  await expectCards(
    page,
    ids((c) => c.sources.some((s) => s.type === 'osv')),
    'fuente OSV',
  );
  await page.selectOption('#vuln-source', '');

  await page.check('#vuln-fix');
  const fix = ids((c) => c.servers.some((s) => s.fixAvailable));
  assert.ok(fix.length && fix.length < confirmed.length);
  await expectCards(page, fix, 'solo con corrección');
  await page.uncheck('#vuln-fix');
  await expectCards(
    page,
    ids(() => true),
    'sin «Solo con corrección»',
  );
  assert.deepEqual(page.problems, []);
});

test('Prioridades: Lista / Por día cambia la vista', async ({ page }) => {
  await openPrioridades(page);
  const list = page.locator('[data-vuln-mode="list"]'),
    day = page.locator('[data-vuln-mode="day"]');
  assert.equal(await pressed(list), 'true');
  assert.equal(await page.locator('#vuln-results h3.case-day').count(), 0);
  const before = (await cardIds(page)).sort();
  await day.click();
  await page.locator('#vuln-results h3.case-day').first().waitFor();
  assert.equal(await pressed(page.locator('[data-vuln-mode="day"]')), 'true');
  assert.equal(await pressed(page.locator('[data-vuln-mode="list"]')), 'false');
  assert.match(await page.locator('#vuln-results .statusline').textContent(), /Agrupados por el día/);
  assert.deepEqual((await cardIds(page)).sort(), before, 'mismas fichas agrupadas por día');
  await page.locator('[data-vuln-mode="list"]').click();
  await page.waitForFunction(() => !document.querySelector('#vuln-results h3.case-day'));
  assert.match(await page.locator('#vuln-results .statusline').textContent(), /Ordenados por prioridad/);
  assert.deepEqual(page.problems, []);
});

test('Prioridades: ficha larga contraída con «Mostrar todo», se abre y se contrae', async ({ page }) => {
  await openPrioridades(page);
  const card = page.locator('#vuln-results article.case-card[data-case="osv:kernel"]');
  const fold = card.locator('[data-case-fold]');
  assert.ok(
    await card.evaluate((e) => e.classList.contains('is-clipped')),
    'la ficha larga empieza contraída',
  );
  assert.ok(await fold.isVisible(), 'botón visible');
  assert.equal((await fold.textContent()).trim(), 'Mostrar todo');
  assert.equal(await fold.getAttribute('aria-expanded'), 'false');
  const clippedHeight = await card.locator('.case-body').evaluate((e) => e.clientHeight);
  await fold.click();
  assert.ok(
    await card.evaluate((e) => e.classList.contains('is-open') && !e.classList.contains('is-clipped')),
  );
  assert.equal((await fold.textContent()).trim(), 'Contraer');
  assert.equal(await fold.getAttribute('aria-expanded'), 'true');
  assert.ok(
    (await card.locator('.case-body').evaluate((e) => e.clientHeight)) > clippedHeight,
    'se ve más contenido',
  );
  await fold.click();
  assert.ok(
    await card.evaluate((e) => e.classList.contains('is-clipped') && !e.classList.contains('is-open')),
  );
  assert.equal((await fold.textContent()).trim(), 'Mostrar todo');
  assert.equal(await fold.getAttribute('aria-expanded'), 'false');
  assert.deepEqual(page.problems, []);
});

// El chat de Codex está simulado y falla: aquí solo se comprueba que la consulta se crea y se abre.
test('Prioridades: «Consultar con IA» crea la consulta del caso y abre Consultas', async ({ page }) => {
  await openPrioridades(page);
  const card = page.locator('#vuln-results article.case-card[data-case="osv:kernel"]');
  await card.locator('[data-case-consult]').click();
  await page.waitForFunction(() => location.hash === '#consult');
  const row = await page.evaluate(() => state.consultations.find((c) => c.caseId === 'osv:kernel'));
  assert.ok(row, 'consulta guardada con caseId');
  assert.match(row.question, /"title":/);
  assert.match(row.question, /Servidor 1/);
  assert.doesNotMatch(row.question, /DemoWeb|DemoBD/, 'sin alias de servidores');
});

test('Consultas: una consulta pensando muestra el punto verde en el menú y en la lista', async ({
  page,
  base,
}) => {
  await page.goto(base + '/#consult');
  await page.locator('.nav [data-view="consult"]').waitFor();
  const navDots = page.locator('.nav [data-view="consult"] .thinking-badge');
  assert.equal(await navDots.count(), 0, 'sin consultas pensando no hay punto');
  await page.evaluate(() => {
    state.consultations.push({
      id: 'consulta-pensando',
      title: 'Consulta de prueba pensando',
      created: new Date().toISOString(),
      answer: null,
      question: 'x',
      delivery: { status: 'queued' },
    });
    render();
  });
  assert.equal(await navDots.count(), 1, 'punto en «Consultas con IA» del menú');
  assert.equal(
    await page.locator('[data-view="consult"] .thinking-badge').getAttribute('aria-label'),
    '1 consulta pensando',
  );
  assert.match(await page.locator('[data-view="consult"] .thinking-badge').textContent(), /Pensando/);
  assert.ok((await page.locator('main .thinking-dot').count()) >= 1, 'punto en la lista');
  // Fuera de Consultas, el distintivo sigue en el menú lateral.
  await page.locator('[data-view="servers"]').click();
  assert.equal(await navDots.count(), 1, 'sigue visible en otra vista');
  await page.evaluate(() => {
    state.consultations.find((c) => c.id === 'consulta-pensando').answer = { summary: 'hecho' };
    render();
  });
  assert.equal(await navDots.count(), 0, 'con respuesta desaparece');
});

test('Prioridades: una ficha corta no muestra el botón «Mostrar todo»', async ({ page }) => {
  await openPrioridades(page);
  const short = page.locator('#vuln-results article.case-card[data-case="osv:nginx"]');
  assert.ok(!(await short.evaluate((e) => e.classList.contains('is-clipped'))));
  const info = await short
    .locator('[data-case-fold]')
    .evaluate((b) => ({ hidden: b.hidden, display: getComputedStyle(b).display, text: b.textContent }));
  assert.equal(info.hidden, true, 'la ficha corta marca el botón como oculto');
  assert.equal(info.display, 'none', 'la ficha corta no debe mostrar el botón: ' + JSON.stringify(info));
  assert.deepEqual(page.problems, []);
});

test('Prioridades: abrir un <details> de una ficha contraída abre la ficha', async ({ page }) => {
  await openPrioridades(page);
  const card = page.locator('#vuln-results article.case-card[data-case="osv:kernel"]');
  assert.ok(await card.evaluate((e) => e.classList.contains('is-clipped')));
  await card.locator('.case-body details > summary').first().click();
  await page.waitForFunction(() =>
    document.querySelector('article.case-card[data-case="osv:kernel"]')?.classList.contains('is-open'),
  );
  const fold = card.locator('[data-case-fold]');
  assert.equal((await fold.textContent()).trim(), 'Contraer');
  assert.equal(await fold.getAttribute('aria-expanded'), 'true');
  // Sigue abierta al cambiar un filtro (se redibuja la lista).
  await page.fill('#vuln-q', 'kernel');
  await page.waitForTimeout(100);
  assert.ok(
    await card.evaluate((e) => e.classList.contains('is-open')),
    'la ficha abierta sigue abierta al redibujar',
  );
  assert.deepEqual(page.problems, []);
});

test('Prioridades: la acción propuesta cabe en la ficha sin cortarse', async ({ page }) => {
  await page.setViewportSize({ width: 900, height: 900 });
  await openPrioridades(page);
  const card = page.locator('#vuln-results article.case-card[data-case="osv:kernel"]');
  await card.locator('[data-case-fold]').click();
  await card.evaluate((e) => e.querySelectorAll('.case-server-detail').forEach((d) => (d.open = true)));
  const sizes = await card.evaluate((e) =>
    [...e.querySelectorAll('.case-servers, .case-servers pre.evidence')].map((el) => ({
      el: el.className,
      scroll: el.scrollWidth,
      client: el.clientWidth,
    })),
  );
  assert.ok(sizes.some((s) => s.el === 'evidence'), 'la ficha del núcleo muestra una acción propuesta');
  for (const s of sizes) assert.ok(s.scroll <= s.client + 1, 'se sale de la ficha: ' + JSON.stringify(s));
  assert.deepEqual(page.problems, []);
});

// ---- Dormidos y mitigación ----
// El servidor es compartido: cada prueba deja DemoWeb2|eol despierto al terminar.
const sleepApi = (page, route, body) =>
  page.evaluate(
    async ([route, body]) => {
      const r = await fetch('api/dormidos/' + route, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
        body: JSON.stringify(body),
      });
      return r.status;
    },
    [route, body],
  );
const EOL_CASE = 'osv:eol';

test('Dormidos: dormir DemoWeb2 sin motivo no deja enviar; con motivo sale de A actuar y aparece en Dormidos con su motivo', async ({ page }) => {
  await openPrioridades(page);
  const card = page.locator(`#vuln-results article[data-case="${EOL_CASE}"]`);
  await card.locator('[data-sleep="DemoWeb2|eol"]').click();
  const dialog = page.locator('#sleep-dialog');
  await dialog.waitFor();
  assert.equal(await dialog.evaluate((d) => d.open), true);
  assert.equal(await page.locator('#sleep-days').inputValue(), '90');
  await dialog.locator('button[type="submit"]').click();
  assert.equal(await dialog.evaluate((d) => d.open), true, 'sin motivo no se envía');
  await page.locator('#sleep-reason').fill('CentOS necesario (prueba)');
  await page.locator('#sleep-mitigation').fill('Solo 443 abierto');
  await dialog.locator('button[type="submit"]').click();
  await page.waitForFunction(() => !document.getElementById('sleep-dialog')?.open);
  await page.waitForFunction(
    (id) => !document.querySelector(`#vuln-results article[data-case="${id}"]`),
    EOL_CASE,
  );
  const tab = page.locator('[data-vuln-state="dormant"]');
  assert.match(await tab.textContent(), /Dormidos · 1$/);
  await tab.click();
  await page.locator(`#vuln-results article[data-case="${EOL_CASE}"]`).waitFor();
  const list = page.locator('#vuln-results .sleep-list');
  assert.match(await list.textContent(), /CentOS necesario \(prueba\)/);
  assert.match(await list.textContent(), /Solo 443 abierto/);
  assert.deepEqual(page.problems, []);
  assert.equal(await sleepApi(page, 'despertar', { key: 'DemoWeb2|eol' }), 200);
});

test('Dormidos: Despertar lo devuelve a A actuar', async ({ page }) => {
  assert.equal(await sleepApi(page, 'dormir', { key: 'DemoWeb2|eol', reason: 'Prueba' }), 200);
  await openPrioridades(page);
  await page.locator('[data-vuln-state="dormant"]').click();
  await page.locator('#vuln-results [data-wake="DemoWeb2|eol"]').first().click();
  await page.waitForFunction(() => /Dormidos · 0$/.test(document.querySelector('[data-vuln-state="dormant"]').textContent));
  await page.locator('[data-vuln-state="confirmed"]').click();
  await page.locator(`#vuln-results article[data-case="${EOL_CASE}"]`).waitFor();
  assert.deepEqual(page.problems, []);
});

test('Dormidos: la vista general muestra «1 aviso dormido»', async ({ page }) => {
  assert.equal(await sleepApi(page, 'dormir', { key: 'DemoWeb2|eol', reason: 'Prueba' }), 200);
  try {
    await goView(page, 'overview');
    const link = page.locator('#urgent-cases [data-vuln-state-go="dormant"]');
    await link.waitFor();
    assert.match(await link.textContent(), /1 aviso dormido\b/);
    await link.click();
    await page.locator('[data-vuln-state="dormant"][aria-pressed="true"]').waitFor();
    assert.deepEqual(page.problems, []);
  } finally {
    await sleepApi(page, 'despertar', { key: 'DemoWeb2|eol' });
  }
});

test('Mitigación: el caso eol de DemoWeb2 muestra «Pautas generales» y un caso con corrección no muestra el bloque', async ({ page, casos }) => {
  await openPrioridades(page);
  const eol = page.locator(`#vuln-results article[data-case="${EOL_CASE}"]`);
  assert.match(await eol.locator('.mitigation').first().textContent(), /Pautas generales[\s\S]*Plan de migración con fecha/);
  const fixed = casos.cases.find((c) => c.state === 'confirmed' && c.servers.every((s) => s.fixAvailable));
  assert.ok(fixed, 'hay un caso con corrección');
  assert.equal(await page.locator(`#vuln-results article[data-case="${fixed.id}"] .mitigation`).count(), 0);
  assert.deepEqual(page.problems, []);
});

test('Menú: «Búsquedas y resultados» y «Consultas con IA» son entradas separadas', async ({ page }) => {
  await goView(page, 'overview');
  assert.equal(await page.locator('.nav details').count(), 0, 'sin grupos plegables en el menú');
  for (const v of ['searches', 'consult']) {
    await page.locator(`.nav > [data-view="${v}"]`).click();
    await page.waitForLoadState('networkidle');
    assert.equal(await activeView(page), v);
  }
  assert.equal(await page.locator('[data-consult-tab]').count(), 0, 'Consultas ya no tiene pestañas');
  await goView(page, 'searches');
  assert.match(await page.locator('.page-head h1').textContent(), /Búsquedas y resultados/);
  assert.deepEqual(page.problems, []);
});

test('Menú: el hash de la URL cambia con la vista', async ({ page }) => {
  const seen = [];
  for (const v of ['prioridades', 'servers', 'consult', 'searches']) {
    await goView(page, v);
    seen.push([v, await page.evaluate(() => location.hash)]);
  }
  const unchanged = seen.filter(([v, h]) => !h.includes(v));
  assert.deepEqual(unchanged, [], 'vistas cuyo hash no cambia: ' + JSON.stringify(seen));
});

test('Vista general: «Lo más urgente ahora» sale de Prioridades y no tiene textos fijos', async ({ page }) => {
  await goView(page, 'overview');
  await page.waitForFunction(() => !/Cargando/.test(document.querySelector('#urgent-cases')?.textContent || 'Cargando'));
  const text = await page.locator('main').textContent();
  assert.ok(!/Último contraste|20\/11\/2026|17 remotos|23\/11\/2026/.test(text), 'sin textos fijos antiguos');
  const items = await page.locator('#urgent-cases li').count();
  assert.ok(items >= 1 && items <= 3, 'entre 1 y 3 casos urgentes con los datos de prueba: ' + items);
  assert.deepEqual(page.problems, []);
});

test('Inventario: el estado de cada servidor se calcula solo y no usa «alcance limitado»', async ({ page }) => {
  await goView(page, 'servers');
  await page.locator('#results tbody tr').first().waitFor();
  const labels = await page.$$eval('#results tbody tr .pill', (els) => els.map((e) => e.textContent.trim()));
  assert.ok(labels.length >= 3, 'cada servidor muestra su estado');
  for (const l of labels)
    assert.ok(
      ['Revisar observaciones', 'Sin observaciones', 'Pendiente de revisión'].includes(l),
      'estado inesperado: ' + l,
    );
  const options = await page.$$eval('#status option', (els) => els.map((e) => e.textContent.trim()));
  assert.ok(!options.some((o) => /alcance limitado/.test(o)), 'el filtro no ofrece «alcance limitado»');
  assert.deepEqual(page.problems, []);
});

test('Inventario: muestra los 3 servidores del ejemplo y filtra por sistema', async ({ page }) => {
  await goView(page, 'servers');
  const names = () => page.$$eval('#results tbody tr td.name', (els) => els.map((e) => e.textContent.trim()));
  const status = () => page.locator('#results .statusline').textContent();
  const expectRows = async (want, line) => {
    await page.waitForFunction(
      (l) => document.querySelector('#results .statusline')?.textContent.startsWith(l),
      line,
    );
    assert.deepEqual((await names()).sort(), want.sort());
  };
  await expectRows(['DemoBD', 'DemoWeb1', 'DemoWeb2'], '3 de 3');
  await page.selectOption('#os', 'AlmaLinux');
  await expectRows(['DemoWeb1', 'DemoWeb2'], '2 de 3');
  await page.selectOption('#os', 'Ubuntu');
  await expectRows(['DemoBD'], '1 de 3');
  await page.selectOption('#os', 'Debian');
  await expectRows([], '0 de 3');
  await page.locator('#results .empty').waitFor();
  await page.click('#reset');
  await expectRows(['DemoBD', 'DemoWeb1', 'DemoWeb2'], '3 de 3');
  assert.match(await status(), /3 de 3/);
  assert.deepEqual(page.problems, []);
});

test('Tema: el cambio de tema se aplica y persiste al recargar', async ({ page }) => {
  const theme = () => page.evaluate(() => document.documentElement.dataset.theme);
  const toggle = page.locator('#theme-toggle');
  assert.equal(await theme(), 'cyber');
  assert.equal(await pressed(toggle), 'true');
  await toggle.click();
  assert.equal(await theme(), 'classic');
  assert.equal(await pressed(toggle), 'false');
  assert.equal(await page.evaluate(() => localStorage.getItem('observatorio-theme')), 'classic');
  await page.reload();
  await ready(page);
  assert.equal(await theme(), 'classic', 'persiste tras recargar');
  assert.equal(await pressed(page.locator('#theme-toggle')), 'false');
  await page.locator('#theme-toggle').click();
  assert.equal(await theme(), 'cyber');
  await page.reload();
  await ready(page);
  assert.equal(await theme(), 'cyber');
  assert.deepEqual(page.problems, []);
});

// Servidor propio con HTTPS y contraseña común; reloj de sesión controlado por la prueba.
test('Sesión: pide contraseña, entra, cierra sesión y al caducar vuelve a /login sin errores', async ({
  browser,
  page: plain,
}) => {
  // Sin inicio de sesión (servidor general de las pruebas) no aparece «Cerrar sesión».
  assert.equal(await plain.locator('#logout').isVisible(), false);
  const { hashPassword } = require(path.join(appDir, 'auth.cjs'));
  const password = 'Contraseña de prueba ñ con espacios';
  const fixturesDir = path.join(__dirname, 'fixtures');
  let clock = Date.now();
  const dir = path.join(tmp, 'sesion');
  const { server, base } = await startServer(
    {
      tls: {
        cert: fs.readFileSync(path.join(fixturesDir, 'test-only-cert.pem'), 'utf8'),
        key: fs.readFileSync(path.join(fixturesDir, 'test-only-key.pem'), 'utf8'),
      },
      auth: { enabled: true, passwordHash: hashPassword(password), sessionHours: 12 },
      authNow: () => clock,
    },
    dir,
  );
  const ctx = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1400, height: 1000 },
    locale: 'es-ES',
  });
  try {
    const origin = new URL(base).origin;
    const blocked = [];
    await ctx.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith(origin + '/')) return route.continue();
      blocked.push(url);
      return route.abort('blockedbyclient');
    });
    const page = await ctx.newPage();
    page.problems = [];
    page.on('pageerror', (e) => page.problems.push('pageerror: ' + e.message));
    page.on('console', (m) => {
      if (m.type() === 'error') page.problems.push('console.error: ' + m.text());
    });
    const login = async () => {
      await page.waitForURL(base + '/login');
      await page.fill('#password', password);
      await page.click('#login-submit');
      await page.waitForURL(base + '/');
      await ready(page);
    };
    // Sin sesión, el panel lleva a /login.
    await page.goto(base + '/');
    await login();
    const cookies = await ctx.cookies();
    assert.equal(cookies.length, 1);
    assert.equal(cookies[0].httpOnly, true);
    assert.equal(cookies[0].secure, true);
    assert.equal(cookies[0].sameSite, 'Strict');
    await page.locator('#logout').waitFor({ state: 'visible' });
    assert.deepEqual(page.problems, [], 'sin errores tras entrar');

    // Cerrar sesión: vuelve a /login y el panel ya no abre sin contraseña.
    await page.click('#logout');
    await page.waitForURL(base + '/login');
    await page.goto(base + '/');
    await login();

    // La sesión caduca mientras el panel está abierto: la siguiente consulta lleva a /login.
    clock += 12 * 3600e3 + 1000;
    const group = page.locator('nav details:has([data-view="prioridades"])');
    if ((await group.count()) && !(await group.evaluate((d) => d.open)))
      await group.locator('summary').click();
    await page.locator('nav [data-view="prioridades"]').click();
    await page.waitForURL(base + '/login');
    await page.locator('#login-form').waitFor();
    await page.waitForLoadState('networkidle');
    assert.deepEqual(blocked, [], 'peticiones externas bloqueadas');
    // El propio navegador anota en consola toda respuesta 4xx («Failed to load resource … 401»); es
    // la respuesta 401 exigida, no un error de la app. Se admite solo esa línea, una vez, y nada más.
    const network401 =
      'console.error: Failed to load resource: the server responded with a status of 401 (Unauthorized)';
    assert.ok(page.problems.filter((p) => p === network401).length <= 1, 'una sola petición rechazada');
    assert.deepEqual(
      page.problems.filter((p) => p !== network401),
      [],
      'sin errores de la app al caducar la sesión',
    );
  } finally {
    await ctx.close();
    await new Promise((r) => server.close(r));
  }
});

// Tras un proxy en una subruta (como nginx en https://lab.example.org/observatorio/): el proxy quita
// el prefijo y pasa el Host. Todo (login, API, recursos, salir) debe quedarse dentro de la subruta.
test('Subruta: funciona tras un proxy en /observatorio/ con login, API y salir', async ({ browser }) => {
  const https = require('node:https');
  const { hashPassword } = require(path.join(appDir, 'auth.cjs'));
  const password = 'Contraseña de prueba ñ con espacios';
  const fixturesDir = path.join(__dirname, 'fixtures');
  const tls = {
    cert: fs.readFileSync(path.join(fixturesDir, 'test-only-cert.pem'), 'utf8'),
    key: fs.readFileSync(path.join(fixturesDir, 'test-only-key.pem'), 'utf8'),
  };
  const allowedHosts = [];
  const { server, base } = await startServer(
    { tls, allowedHosts, auth: { enabled: true, passwordHash: hashPassword(password), sessionHours: 12 } },
    path.join(tmp, 'subruta'),
  );
  const upstream = new URL(base);
  const PREFIX = '/observatorio';
  const proxy = https.createServer(tls, (req, res) => {
    if (req.url === PREFIX) {
      res.writeHead(301, { Location: PREFIX + '/' });
      return res.end();
    }
    if (!req.url.startsWith(PREFIX + '/')) {
      res.writeHead(404);
      return res.end();
    }
    const up = https.request(
      {
        host: upstream.hostname,
        port: upstream.port,
        method: req.method,
        path: req.url.slice(PREFIX.length),
        headers: req.headers,
        rejectUnauthorized: false,
      },
      (r) => {
        res.writeHead(r.statusCode, r.headers);
        r.pipe(res);
      },
    );
    up.on('error', () => res.destroy());
    req.pipe(up);
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const proxyHost = '127.0.0.1:' + proxy.address().port;
  allowedHosts.push(proxyHost);
  const root = 'https://' + proxyHost + PREFIX + '/';
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 1000 } });
  try {
    const outside = [];
    await ctx.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith(root) || url === 'https://' + proxyHost + PREFIX) return route.continue();
      outside.push(url);
      return route.abort('blockedbyclient');
    });
    const page = await ctx.newPage();
    page.problems = [];
    page.on('pageerror', (e) => page.problems.push('pageerror: ' + e.message));
    page.on('console', (m) => {
      if (m.type() === 'error') page.problems.push('console.error: ' + m.text());
    });
    // Sin barra final, como al escribirlo a mano: el proxy redirige y la app pide entrar.
    await page.goto('https://' + proxyHost + PREFIX);
    await page.waitForURL(root + 'login');
    await page.fill('#password', password);
    await page.click('#login-submit');
    await page.waitForURL(root);
    await ready(page);
    await page.evaluate(() => document.querySelectorAll('nav details').forEach((d) => (d.open = true)));
    await page.locator('nav [data-view="servers"]').click();
    await page.waitForLoadState('networkidle');
    await page.click('#logout');
    await page.waitForURL(root + 'login');
    assert.deepEqual(outside, [], 'ninguna petición sale de la subruta');
    assert.deepEqual(page.problems, [], 'sin errores de la app tras el proxy');
  } finally {
    await ctx.close();
    await new Promise((r) => proxy.close(r));
    await new Promise((r) => server.close(r));
  }
});

// Servidor sin IA y sin las notas de la bóveda (como el de Plesk): sin botones de IA ni enlaces de Informes.
test('Servidor sin IA ni notas: sin botones de IA, Consultas lo indica e Informes no enlaza notas', async ({
  browser,
  page: plain,
}) => {
  // En el servidor general (IA activa) el botón existe: la ausencia de abajo es por la configuración.
  await openPrioridades(plain);
  assert.ok(await plain.locator('[data-case-consult]').count(), 'con IA activa hay «Consultar con IA»');
  const emptyNotes = path.join(tmp, 'sin-notas');
  fs.mkdirSync(emptyNotes, { recursive: true });
  const { server, base } = await startServer(
    { ai: { enabled: false }, notesDir: emptyNotes },
    path.join(tmp, 'sin-ia'),
  );
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, locale: 'es-ES' });
  try {
    const origin = new URL(base).origin;
    const blocked = [];
    await ctx.route('**/*', (route) => {
      const url = route.request().url();
      if (url.startsWith(origin + '/')) return route.continue();
      blocked.push(url);
      return route.abort('blockedbyclient');
    });
    const page = await openPage(ctx, base);
    await page.waitForFunction(() => aiEnabled === false && notesAvailable === false);
    await openPrioridades(page);
    assert.equal(await page.locator('[data-case-consult]').count(), 0, 'sin «Consultar con IA»');
    assert.equal(await page.locator('[data-news-consult]').count(), 0, 'sin «Analizar aviso con IA»');
    assert.equal(await page.getByText('Consultar con IA', { exact: true }).count(), 0);
    await page.evaluate(() => {
      view = 'consult';
      render();
    });
    await page.locator('#chat-connection').waitFor();
    assert.match(await page.locator('#chat-connection').innerText(), /Desactivada en este servidor/);
    assert.equal(await page.locator('#consult-form').count(), 0, 'sin formulario de envío');
    await page.evaluate(() => {
      view = 'reports';
      render();
    });
    await page.locator('#content h1').waitFor();
    assert.equal(await page.locator('#content a[href*="boveda"]').count(), 0);
    assert.equal(await page.getByText('Documentación de origen').count(), 0);
    assert.ok(await page.locator('#backup').count(), 'el resto de Informes sigue');
    await page.waitForLoadState('networkidle');
    assert.deepEqual(blocked, [], 'peticiones externas bloqueadas');
    assert.deepEqual(page.problems, [], 'sin errores de consola');
  } finally {
    await ctx.close();
    await new Promise((r) => server.close(r));
  }
});

// ---- Ejecución ----
(async () => {
  let server, browser;
  let failed = 0,
    knownFailed = 0;
  try {
    const started = await startServer();
    server = started.server;
    const base = started.base;
    const casos = await (await fetch(base + '/api/casos')).json();
    assert.ok(Array.isArray(casos.cases) && casos.cases.length, 'el servidor de prueba devuelve casos');
    browser = await chromium.launch({ channel: 'msedge', headless: !headed });
    const origin = new URL(base).origin;
    console.log(`Observatorio e2e · app: ${appDir} · servidor de prueba: ${base}`);
    for (const t of tests) {
      if (only && !t.name.includes(only)) continue;
      const ctx = await browser.newContext({ viewport: { width: 1400, height: 1000 }, locale: 'es-ES' });
      const blocked = [];
      await ctx.route('**/*', (route) => {
        const url = route.request().url();
        if (url.startsWith(origin + '/')) return route.continue();
        blocked.push(url);
        return route.abort('blockedbyclient');
      });
      let page;
      try {
        page = await openPage(ctx, base);
        await t.fn({ page, ctx, base, casos, browser });
        assert.deepEqual(blocked, [], 'peticiones externas bloqueadas');
        console.log('OK ' + t.name + (t.known ? '  (marcada como fallo conocido: quitar la marca)' : ''));
      } catch (e) {
        const tolerated = t.known && !strict;
        if (tolerated) knownFailed++;
        else failed++;
        let where = '';
        if (page && !page.isClosed()) {
          fs.mkdirSync(shotsDir, { recursive: true });
          const file = path.join(shotsDir, t.name.replace(/[^\p{L}\p{N}]+/gu, '-').slice(0, 80) + '.png');
          try {
            await page.screenshot({ path: file, fullPage: true });
            where = '\n   captura: ' + file;
          } catch {}
        }
        console.log(
          (tolerated ? 'FALLO CONOCIDO ' : 'FALLO ') +
            t.name +
            (tolerated ? ' [' + t.known + ']' : '') +
            '\n   ' +
            String(e.message).split('\n').join('\n   ') +
            where,
        );
        if (page?.problems?.length) console.log('   errores de página: ' + page.problems.join(' | '));
      } finally {
        await ctx.close();
      }
    }
  } catch (e) {
    failed++;
    console.log('FALLO preparación: ' + (e.stack || e.message));
  } finally {
    await browser?.close();
    if (server) await new Promise((r) => server.close(r));
  }
  if (knownFailed)
    console.log(`
${knownFailed} fallo(s) conocido(s) no cuentan para el resultado (usa --estricto para que cuenten).`);
  if (failed) {
    console.log(`\n${failed} prueba(s) fallida(s). Carpeta temporal conservada: ${tmp}`);
    process.exitCode = 1;
  } else {
    if (!knownFailed) fs.rmSync(tmp, { recursive: true, force: true });
    else console.log('Capturas de los fallos conocidos en: ' + shotsDir);
    console.log('\nTodas las pruebas de interfaz pasan.');
  }
  // Los temporizadores internos del servidor no deben mantener vivo el proceso.
  setTimeout(() => process.exit(process.exitCode || 0), 200).unref();
})();
