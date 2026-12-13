'use strict';
// «Comprobar en servidores»: elección de datos concretos y servidores para lecturas SSH puntuales.

const evidenceTasks = new Map(),
  evidenceCaseCache = new Map();
function openServerCheckMenu(newsId) {
  specificPickerCase = null;
  $('detail-title').textContent = 'Comprobar en servidores';
  $('detail-body').innerHTML =
    '<p>Elige qué información quieres recoger. Ambas opciones usan SSH en lectura, sin sudo, con un máximo de tres conexiones y sin el servidor local.</p><div class="server-check-options"><section class="card"><h3>Obtener solo los datos que faltan</h3><p>Busca datos concretos todavía no obtenidos. Los que ya se leyeron se muestran aparte; puedes repetirlos de forma opcional.</p><button id="check-only-missing" class="primary">Elegir datos y servidores</button></section><section class="card"><h3>Revisar las tecnologías del caso</h3><p>Actualiza los paquetes, servicios y metadatos relacionados con este aviso y vuelve a comparar sus versiones. Útil tras aplicar una actualización.</p><button id="check-case-technologies">Elegir servidores para revisión parcial</button></section></div><p class="note">Recoger información no instala parches ni confirma por sí solo la carga del parche en todos los procesos.</p>';
  $('check-only-missing').onclick = () => openSpecificPicker(newsId);
  $('check-case-technologies').onclick = () => {
    $('detail').close();
    openPartialReview(newsId);
    window.scrollTo?.({ top: 0, left: 0, behavior: 'auto' });
  };
  if (!$('detail').open) $('detail').showModal();
}
let specificCandidates = [];
function specificCapabilityHtml(g, key) {
  const c = { ...g, newsId: evidenceTasks.get(key)?.news.id },
    obtained = specificHasData(c);
  return (
    '<div class="specific-capability"><strong>' +
    (obtained ? 'Dato ya obtenido · falta confirmar afectación o corrección' : '¿Se puede obtener por SSH?') +
    '</strong><p class="note">' +
    esc(
      obtained
        ? 'La lectura ya aportó este dato. No hace falta repetirla para buscar una errata del proveedor o confirmar qué sitios usan esta rama.'
        : g.sshLookup?.description ||
            'No hay una búsqueda de lectura definida para este requisito; utiliza la alternativa del panel o proveedor.',
    ) +
    '</p>' +
    (g.sshLookup?.id
      ? '<button data-specific-direct="' +
        key +
        '" ' +
        (storageMode === 'server' ? '' : 'disabled') +
        '>' +
        (obtained ? 'Volver a leer (opcional)' : 'Obtener este dato por SSH') +
        ' · ' +
        esc(g.alias) +
        '</button>'
      : '<span class="pill">Requiere panel, proveedor o evidencia adicional</span>') +
    '<div data-specific-result="' +
    key +
    '" aria-live="polite"></div></div>'
  );
}
let specificRepeatObtained = false,
  specificPickerCase = null,
  specificAvailableSignature = '';
function specificExistingEvidence(c) {
  const found = [];
  if (c.lastLookup?.status === 'found') found.push(c.lastLookup);
  for (const j of triageData.jobs || []) {
    if (j.reviewType !== 'specific' || j.newsId !== c.newsId) continue;
    for (const r of j.results || [])
      if (
        r.alias === c.alias &&
        r.ok &&
        r.found !== false &&
        (r.component === c.component || (!r.component && j.requestedComponent === c.component))
      )
        found.push({ ...r.data, checkedAt: r.checkedAt || j.finishedAt });
  }
  return found.sort((a, b) => (Date.parse(b.checkedAt) || 0) - (Date.parse(a.checkedAt) || 0))[0] || null;
}
function specificHasData(c) {
  return !!specificExistingEvidence(c);
}
function specificCandidateKey(c) {
  return JSON.stringify([c.component, c.capability?.id || null]);
}
function renderSpecificObtained() {
  const obtained = specificCandidates.filter(specificHasData);
  $('specific-obtained').innerHTML =
    '<details class="specific-obtained"><summary>Datos ya obtenidos · ' +
    obtained.length +
    ' comprobaciones</summary><div class="inside"><p class="note">Ya disponemos de estas lecturas. Pueden seguir faltando criterios del proveedor, el uso por sitio o evidencia de carga del parche. No se consideran datos pendientes de buscar.</p>' +
    obtained
      .map((c) => {
        const d = specificExistingEvidence(c);
        return (
          '<section class="obtained-datum"><strong>' +
          esc(c.alias) +
          ' · ' +
          esc(c.component) +
          '</strong><span class="lookup-status lookup-found">Dato obtenido · ' +
          formatDate(d.checkedAt) +
          '</span><p class="note">Sigue por confirmar: ' +
          esc(c.reason || 'afectación o corrección de la vulnerabilidad') +
          '</p></section>'
        );
      })
      .join('') +
    '</div></details><label class="specific-repeat"><input id="specific-repeat-obtained" type="checkbox" ' +
    (specificRepeatObtained ? 'checked' : '') +
    '> Incluir datos ya obtenidos para repetir su lectura (opcional)</label>';
  $('specific-repeat-obtained').onchange = (e) => {
    specificRepeatObtained = e.target.checked;
    refreshSpecificAvailable(true);
  };
}
function refreshSpecificAvailable(force = false) {
  const signature = JSON.stringify([
    specificRepeatObtained,
    specificCandidates.map((c) => [c.alias, c.component, specificHasData(c), specificDatumState(c).kind]),
  ]);
  if (!force && signature === specificAvailableSignature) return;
  specificAvailableSignature = signature;
  const selectedKeys = new Set(selectedSpecificGroups().map(specificCandidateKey)),
    previousAliases = new Set(specificSelected);
  specificGroups = groupSpecificCandidates(
    specificCandidates.filter((c) => specificRepeatObtained || !specificHasData(c)),
  );
  specificSelectedData = new Set(
    specificGroups.flatMap((g, i) => (selectedKeys.has(specificCandidateKey(g)) ? [i] : [])),
  );
  renderSpecificData();
  renderSpecificServers();
  specificSelected = new Set([...specificSelected].filter((a) => previousAliases.has(a)));
  document.querySelectorAll('[data-specific-server]').forEach((input) => {
    input.checked = specificSelected.has(specificServerOptions[Number(input.dataset.specificServer)]);
  });
  updateSpecificSelection();
  renderSpecificObtained();
}
function groupSpecificCandidates(candidates) {
  const groups = new Map();
  for (const c of candidates) {
    const key = JSON.stringify([c.component, c.capability?.id || null]);
    if (!groups.has(key)) groups.set(key, { ...c, aliases: [], records: [] });
    const g = groups.get(key);
    if (!g.aliases.includes(c.alias)) {
      g.aliases.push(c.alias);
      g.records.push(c);
    }
  }
  return [...groups.values()];
}
function specificDatumState(c, jobs = triageData.jobs || []) {
  for (const job of [...jobs].reverse()) {
    if (job.reviewType !== 'specific' || job.newsId !== c.newsId || !job.targets.includes(c.alias)) continue;
    const r = [...(job.results || [])]
      .reverse()
      .find(
        (r) =>
          r.alias === c.alias &&
          (r.component === c.component || (!r.component && job.requestedComponent === c.component)),
      );
    if (r)
      return {
        kind: !r.ok ? 'failed' : r.found === false ? 'missing' : 'found',
        at: r.checkedAt || job.finishedAt,
        data: r.data,
        error: r.error,
      };
    const tasks = job.specificLookup?.byAlias?.[c.alias],
      intended = tasks
        ? tasks.some((t) => t.component === c.component)
        : job.requestedComponents?.includes(c.component) || job.requestedComponent === c.component;
    if (intended) return { kind: job.status === 'running' ? 'running' : 'pending', at: job.finishedAt };
  }
  if (c.lastLookup) {
    const d = c.lastLookup;
    return { kind: d.status === 'found' ? 'found' : 'missing', at: d.checkedAt, data: d };
  }
  return { kind: 'pending' };
}
function specificDatumBadges(g) {
  const counts = { found: 0, missing: 0, failed: 0, running: 0, pending: 0 };
  for (const c of g.records || []) counts[specificDatumState(c).kind]++;
  const labels = {
    found: 'Dato obtenido',
    missing: 'No obtenido',
    failed: 'Lectura fallida',
    running: 'Buscando',
    pending: 'Sin resultado',
  };
  return Object.entries(counts)
    .filter(([, n]) => n)
    .map(
      ([kind, n]) => '<span class="lookup-status lookup-' + kind + '">' + labels[kind] + ': ' + n + '</span>',
    )
    .join('');
}
let specificGroups = [],
  specificSelected = new Set(),
  specificSelectedData = new Set(),
  specificServerOptions = [];
function selectedSpecificGroups() {
  return specificGroups.filter((g, i) => specificSelectedData.has(i) && g.capability?.id);
}
function updateSpecificSelection() {
  const groups = selectedSpecificGroups(),
    count = specificSelected.size,
    queries = groups.reduce((sum, g) => sum + g.aliases.filter((a) => specificSelected.has(a)).length, 0);
  $('specific-selection-count').textContent =
    groups.length +
    ' datos · ' +
    count +
    ' de ' +
    specificServerOptions.length +
    ' servidores · ' +
    queries +
    ' consultas necesarias';
  $('specific-start').textContent =
    'Buscar ' +
    groups.length +
    ' dato' +
    (groups.length === 1 ? '' : 's') +
    ' en ' +
    count +
    ' servidor' +
    (count === 1 ? '' : 'es');
  $('specific-start').disabled =
    !queries || storageMode !== 'server' || $('specific-progress').dataset.specificRunning === 'true';
}
function renderSpecificServers() {
  const groups = selectedSpecificGroups();
  specificServerOptions = [...new Set(groups.flatMap((g) => g.aliases))];
  specificSelected = new Set(specificServerOptions);
  $('specific-servers').innerHTML = specificServerOptions
    .map(
      (alias, i) =>
        '<label class="specific-server"><input type="checkbox" data-specific-server="' +
        i +
        '" checked> ' +
        esc(alias) +
        ' <span class="note">(' +
        groups.filter((g) => g.aliases.includes(alias)).length +
        ' datos)</span></label>',
    )
    .join('');
  $('specific-servers').onchange = (e) => {
    const index = e.target?.dataset?.specificServer;
    if (index === undefined) return;
    const alias = specificServerOptions[Number(index)];
    if (!alias) return;
    if (e.target.checked) specificSelected.add(alias);
    else specificSelected.delete(alias);
    updateSpecificSelection();
  };
  updateSpecificSelection();
}
function selectSpecificServers(all) {
  specificSelected = new Set(all ? specificServerOptions : []);
  document.querySelectorAll('[data-specific-server]').forEach((input) => {
    input.checked = specificSelected.has(specificServerOptions[Number(input.dataset.specificServer)]);
  });
  updateSpecificSelection();
}
function renderSpecificData() {
  if ($('specific-data-legend'))
    $('specific-data-legend').textContent = specificRepeatObtained
      ? 'Datos seleccionables · repetición opcional activada'
      : 'Datos aún no obtenidos';
  $('specific-data').innerHTML =
    (specificGroups.length
      ? ''
      : '<p class="note">No quedan datos por buscar. Revisa los datos ya obtenidos y lo que falta para confirmar la corrección.</p>') +
    specificGroups
      .map(
        (g, i) =>
          '<label class="specific-data-option"><input type="checkbox" data-specific-data="' +
          i +
          '" ' +
          (!g.capability?.id ? 'disabled' : specificSelectedData.has(i) ? 'checked' : '') +
          '><span><strong>' +
          esc(g.component) +
          '</strong><span data-specific-status="' +
          i +
          '" class="lookup-statuses">' +
          specificDatumBadges(g) +
          '</span><span class="note">' +
          esc(
            g.capability?.id
              ? g.aliases.length +
                  (specificRepeatObtained
                    ? ' servidor(es) seleccionables · incluye repetición opcional'
                    : ' servidor(es) con el dato aún no obtenido') +
                  ' · ' +
                  g.capability.description
              : 'Sin consulta SSH disponible: requiere los pasos del panel o proveedor.',
          ) +
          '</span></span></label>',
      )
      .join('');
  $('specific-data').onchange = (e) => {
    const index = e.target?.dataset?.specificData;
    if (index === undefined) return;
    const i = Number(index);
    if (!specificGroups[i]?.capability?.id) return;
    if (e.target.checked) specificSelectedData.add(i);
    else specificSelectedData.delete(i);
    renderSpecificServers();
  };
}
function selectSpecificData(all) {
  specificSelectedData = new Set(all ? specificGroups.flatMap((g, i) => (g.capability?.id ? [i] : [])) : []);
  renderSpecificData();
  renderSpecificServers();
}
async function openSpecificPicker(newsId) {
  try {
    const r = await fetch('api/case/' + encodeURIComponent(newsId), { cache: 'no-store' });
    if (!r.ok) throw Error('No se pudo abrir el caso.');
    const n = await r.json();
    specificCandidates = (n.comparison?.versionReview?.results || []).flatMap((row) =>
      (row.checks || [])
        .filter((c) => c.status === 'needs_info')
        .map((c) => ({
          newsId: n.id,
          alias: row.alias,
          component: c.component,
          capability: c.sshLookup,
          lastLookup: c.lastLookup,
          reason: c.reason,
        })),
    );
    specificRepeatObtained = false;
    specificSelectedData = new Set();
    specificGroups = groupSpecificCandidates(specificCandidates.filter((c) => !specificHasData(c)));
    specificPickerCase = n.id;
    specificAvailableSignature = '';
    $('detail-title').textContent = 'Obtener solo los datos que faltan';
    $('detail-body').innerHTML =
      '<h3>' +
      esc(n.title) +
      '</h3><div id="specific-progress" class="specific-progress-top" aria-live="polite"></div><p>Selecciona uno o varios datos. Se buscará cada dato únicamente en los servidores que lo necesitan, con inventario_ro y en lectura. Máximo tres conexiones simultáneas; servidor local excluido.</p><fieldset class="specific-server-picker"><legend id="specific-data-legend">Datos aún no obtenidos</legend><div class="report-actions"><button id="specific-data-all" type="button">Seleccionar todos los datos</button><button id="specific-data-none" type="button">Quitar datos</button></div><div id="specific-data" class="specific-data-list"></div><div id="specific-obtained"></div></fieldset><fieldset class="specific-server-picker"><legend>Servidores que necesitan alguno de los datos seleccionados</legend><p class="note">Al cambiar los datos se seleccionan todos los servidores que los necesitan. Puedes desmarcar los que quieras excluir.</p><div class="report-actions"><button id="specific-all" type="button">Seleccionar todos los servidores</button><button id="specific-none" type="button">Quitar servidores</button></div><div id="specific-servers" class="specific-server-grid"></div><p id="specific-selection-count" class="note" aria-live="polite"></p></fieldset><p class="note">Un acceso denegado o una herramienta ausente no prueban que el componente no esté instalado.</p><button id="specific-start" class="primary" disabled>Buscar datos por SSH</button>';
    $('specific-data-all').onclick = () => selectSpecificData(true);
    $('specific-data-none').onclick = () => selectSpecificData(false);
    $('specific-all').onclick = () => selectSpecificServers(true);
    $('specific-none').onclick = () => selectSpecificServers(false);
    renderSpecificData();
    renderSpecificServers();
    renderSpecificObtained();
    restoreSpecificJob(n.id);
    $('specific-start').onclick = async () => {
      const groups = selectedSpecificGroups().filter((g) => g.aliases.some((a) => specificSelected.has(a)));
      if (groups.length && specificSelected.size)
        await startSpecificQuery(
          { newsId: n.id, components: groups.map((g) => g.component), aliases: [...specificSelected] },
          $('specific-start'),
          $('specific-progress'),
        );
    };
    if (!$('detail').open) $('detail').showModal();
  } catch (e) {
    toast(e.message);
  }
}
async function startSpecificQuery(c, button, container) {
  button.disabled = true;
  const aliases = c.aliases || [c.alias];
  try {
    const job = await workflowRequest('api/verification/start', {
      mode: 'specific',
      newsId: c.newsId,
      aliases,
      missingOnly: c.missingOnly ?? (!!c.components && !specificRepeatObtained),
      ...(c.components ? { components: c.components } : { component: c.component }),
    });
    container.dataset.specificJob = job.id;
    container.dataset.specificRunning = 'true';
    container.innerHTML =
      '<p class="note">Buscando ' +
      (c.components?.length || 1) +
      ' dato(s) en ' +
      aliases.length +
      ' servidor(es)…</p>';
    container.scrollIntoView?.({ behavior: 'smooth', block: 'start' });
    await pullLatest();
    updateSpecificResults();
    toast('Búsqueda concreta iniciada. Solo lectura; sin elevación de permisos.');
  } catch (e) {
    container.textContent = e.message;
    button.disabled = false;
  }
}
function specificJobHtml(job) {
  const results = job.results || [],
    running = job.status === 'running',
    total = job.totalTasks || job.targets.length,
    obtained = results.filter((r) => r.ok && r.found !== false).length,
    missing = results.filter((r) => r.ok && r.found === false).length,
    failed = results.filter((r) => !r.ok).length,
    remaining = Math.max(0, total - results.length),
    specific = !['full', 'partial'].includes(job.reviewType),
    kind =
      job.reviewType === 'full'
        ? 'Inventario completo'
        : job.reviewType === 'partial'
          ? 'Revisión parcial'
          : 'Búsqueda';
  return (
    '<div class="notice section-space"><strong>' +
    (running
      ? kind + ' en curso…'
      : job.status === 'interrupted'
        ? kind + ' interrumpida; quedan datos pendientes'
        : kind + ' terminada' + (failed || missing || remaining ? ' · hay datos sin obtener' : '')) +
    '</strong><p class="note">' +
    results.length +
    '/' +
    total +
    ' consultas · ' +
    job.targets.length +
    ' servidores' +
    (running ? ' · máximo tres conexiones' : ' · ' + formatDate(job.finishedAt)) +
    '</p><div class="lookup-statuses"><span class="lookup-status lookup-found">Datos obtenidos: ' +
    obtained +
    '</span><span class="lookup-status lookup-missing">No obtenidos: ' +
    missing +
    '</span><span class="lookup-status lookup-failed">Lecturas fallidas: ' +
    failed +
    '</span><span class="lookup-status lookup-' +
    (running ? 'running' : 'pending') +
    '">' +
    (running ? 'Por terminar' : 'Sin completar') +
    ': ' +
    remaining +
    '</span></div><p class="note">Dato obtenido significa que se ha leído la información. La vulnerabilidad puede seguir necesitando una errata del proveedor u otra evidencia para confirmar su corrección.</p><details class="lookup-search-results" data-lookup-result="all-searches"><summary>' +
    (specific ? 'Búsquedas por servidor y dato' : 'Lecturas por servidor') +
    ' · ver resultados y motivos</summary><div class="specific-result-list">' +
    [...results, ...specificUncompleted(job)]
      .map((r, i) => {
        const data = r.data,
          label = r.uncompleted
            ? 'Sin completar'
            : !r.ok
              ? 'Lectura incompleta'
              : r.found === false
                ? 'Dato no obtenido; continúa pendiente'
                : specific
                  ? 'Dato obtenido'
                  : 'Lectura completada';
        const explanation = specificResultExplanation(r, job),
          why = explanation.reason + ' Siguiente paso: ' + explanation.nextStep;
        const value = data?.version
          ? 'Versión: ' + data.version
          : data?.packages?.length
            ? data.packages.map((p) => p.name + ': ' + p.version).join('\n')
            : '';
        return (
          '<details data-lookup-result="' +
          i +
          '"><summary>' +
          esc(r.alias) +
          (r.component ? ' · ' + esc(r.component) : '') +
          ' · ' +
          label +
          '</summary><div class="inside"><p class="note">' +
          formatDate(r.checkedAt || job.finishedAt) +
          '</p>' +
          paragraph(why) +
          paragraph(value) +
          (!specific && r.ok
            ? paragraph(r.changes?.length ? r.changes : 'Sin cambios de paquetes observados.')
            : '') +
          (data
            ? '<details><summary>Ver evidencia recogida</summary><div class="inside">' +
              paragraph(data) +
              '</div></details>'
            : '') +
          '</div></details>'
        );
      })
      .join('') +
    '</div></details>' +
    (remaining ? '<p class="note">' + esc(specificPendingReason(job)) + '</p>' : '') +
    (job.newsId
      ? '<button data-version-details="' +
        esc(job.newsId) +
        '">Ver si la vulnerabilidad está corregida o qué sigue faltando</button>'
      : '<p class="note">El inventario actualizado está disponible en Servidores.</p>') +
    '</div>'
  );
}
function restoreSpecificJob(newsId) {
  const node = $('specific-progress'),
    job = (triageData.jobs || []).filter((j) => j.reviewType === 'specific' && j.newsId === newsId).at(-1);
  if (job) {
    node.dataset.specificJob = job.id;
    node.dataset.specificRunning = String(job.status === 'running');
    node.innerHTML = specificJobHtml(job);
  } else {
    node.innerHTML = '<p class="note">Todavía no hay una búsqueda SSH registrada para esta noticia.</p>';
  }
  updateSpecificSelection();
}
function updateSpecificResults() {
  document.querySelectorAll('[data-specific-job]').forEach((node) => {
    const job = triageData.jobs.find((j) => j.id === node.dataset.specificJob);
    if (!job) return;
    node.dataset.specificRunning = String(job.status === 'running');
    const opened = [...node.querySelectorAll('details[open]')]
      .map((d) => d.dataset.lookupResult)
      .filter(Boolean);
    node.innerHTML = specificJobHtml(job);
    node.querySelectorAll('details[data-lookup-result]').forEach((d) => {
      d.open = opened.includes(d.dataset.lookupResult);
    });
    if (node.id === 'specific-progress') updateSpecificSelection();
  });
  document.querySelectorAll('[data-specific-status]').forEach((node) => {
    const g = specificGroups[Number(node.dataset.specificStatus)];
    if (g) node.innerHTML = specificDatumBadges(g);
  });
  if ($('detail').open && specificPickerCase && $('specific-obtained')) refreshSpecificAvailable();
}
const specificQueriesPull = pullLatest;
pullLatest = async function () {
  await specificQueriesPull();
  updateSpecificResults();
};
document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (!b || b.disabled) return;
  if (b.dataset.checkServers) openServerCheckMenu(b.dataset.checkServers);
  if (b.dataset.specificPicker) await openSpecificPicker(b.dataset.specificPicker);
  if (b.dataset.specificDirect) {
    const task = evidenceTasks.get(b.dataset.specificDirect);
    const container = b.closest('.specific-capability')?.querySelector('[data-specific-result]');
    if (task && container)
      await startSpecificQuery(
        { newsId: task.news.id, alias: task.guide.alias, component: task.guide.component },
        b,
        container,
      );
  }
});
