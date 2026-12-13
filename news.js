'use strict';
let chatStatus = null,
  newsPoll = null;
state.news = state.news || [];
state.collection = state.collection || { enabled: true, intervalMinutes: 60 };
for (const s of state.sources)
  if (s.automatic === undefined) s.automatic = ['src-1', 'src-2', 'src-3', 'src-4', 'src-5'].includes(s.id);
const normalizePrevious = normalizeState;
normalizeState = function (raw) {
  const result = normalizePrevious(raw);
  result.news = Array.isArray(result.news) ? result.news : [];
  if (result.news.length > 10000) throw Error('Demasiadas noticias en la copia.');
  for (const n of result.news) {
    if (
      !n ||
      typeof n.id !== 'string' ||
      typeof n.title !== 'string' ||
      !safeUrl(n.url) ||
      !Array.isArray(n.sourceIds) ||
      !Array.isArray(n.cves) ||
      n.cves.some((x) => typeof x !== 'string')
    )
      throw Error('Noticia no válida.');
  }
  result.collection = { enabled: true, intervalMinutes: 60, ...result.collection };
  return result;
};
const formatDate = (s) => {
  if (!s) return 'Sin fecha publicada';
  const d = new Date(s);
  return Number.isNaN(d.getTime())
    ? 'Sin fecha válida'
    : d.toLocaleString('es-ES', { timeZone: 'Europe/Madrid', dateStyle: 'short', timeStyle: 'short' });
};
async function collectNow() {
  if (storageMode !== 'server') return;
  const b = $('collect-now');
  if (b) {
    b.disabled = true;
    b.textContent = 'Recogiendo…';
  }
  try {
    const r = await fetch('api/collector/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
      body: '{}',
    });
    const result = await r.json();
    if (!r.ok) throw Error(result.error || 'No se pudo recoger.');
    await pullLatest();
    toast(
      result.running
        ? 'Hay una recogida en curso.'
        : `${result.added || 0} nuevas; ${result.ok || 0} fuentes consultadas; ${result.failed || 0} con error. Se actualiza la lista al terminar.`,
    );
  } catch (e) {
    toast(e.message);
  } finally {
    if (b) {
      b.disabled = false;
      b.textContent = 'Recoger ahora';
    }
  }
}
function renderSources() {
  const c = state.collection || { enabled: true, intervalMinutes: 60 };
  content.innerHTML =
    heading(
      'Fuentes y recogida automática',
      'Canales públicos, errores visibles y un catálogo preparado para crecer.',
    ) +
    `<section class="card"><div class="card-head"><h2>Recogida local</h2><span class="pill ${c.enabled ? 'teal' : 'amber'}">${c.enabled ? 'Activada' : 'Pausada'}</span></div><div class="fields"><div class="field"><label for="collection-interval">Frecuencia por fuente</label><select id="collection-interval">${[30, 60, 240, 720, 1440].map((v) => `<option value="${v}" ${Number(c.intervalMinutes) === v ? 'selected' : ''}>Cada ${v < 60 ? v + ' minutos' : v / 60 + ' horas'}</option>`).join('')}</select></div><div class="field"><label for="collection-enabled">Estado</label><select id="collection-enabled"><option value="true" ${c.enabled ? 'selected' : ''}>Recoger automáticamente</option><option value="false" ${!c.enabled ? 'selected' : ''}>Pausar recogida</option></select></div></div><div class="report-actions"><button id="save-collection">Guardar frecuencia</button><button id="collect-now" ${storageMode !== 'server' ? 'disabled' : ''}>Recoger ahora</button></div><p class="note">Última pasada: ${c.lastRun ? formatDate(c.lastRun) : 'Todavía no realizada'}. Dos descargas simultáneas como máximo; hasta 20 fuentes por pasada y reintentos espaciados si fallan. Requiere mantener el servicio local y el equipo encendidos.</p></section><details><summary>Añadir fuentes · una o cientos</summary><div class="inside"><form id="sources-form"><div class="fields"><div class="field full"><label for="source-urls">URL, una por línea</label><textarea id="source-urls" required></textarea></div><div class="field"><label for="source-new-type">Tipo</label><select id="source-new-type">${['Por clasificar', 'Fabricante', 'Proyecto', 'Distribución', 'Investigación', 'Medio', 'Organismo', 'Registro'].map((t) => `<option>${t}</option>`).join('')}</select></div><div class="field"><label for="source-topics">Temas</label><input id="source-topics"></div><div class="field"><label for="source-priority">Prioridad</label><select id="source-priority"><option>Normal</option><option>Alta</option></select></div></div><div class="report-actions"><button class="primary" type="submit">Añadir y habilitar recogida</button></div></form><p class="note">Las fuentes nuevas intentarán descubrir un feed público. Si no hay un canal compatible, quedarán con error visible; puedes configurar una URL de feed en Editar. No se sortean bloqueos ni se consultan direcciones privadas.</p></div></details><div class="filters"><input id="source-search" type="search" placeholder="Buscar fuente o tecnología…" aria-label="Buscar fuentes" value="${esc(sourceQuery)}"><select id="source-type" aria-label="Tipo de fuente"><option value="">Todos los tipos</option>${[
      ...new Set(state.sources.map((s) => s.type)),
    ]
      .sort()
      .map((t) => `<option ${sourceType === t ? 'selected' : ''}>${esc(t)}</option>`)
      .join(
        '',
      )}</select><button id="export-sources">Exportar catálogo</button></div><section class="card"><div id="source-results"></div></section>`;
  updateSources();
  $('source-search').oninput = (e) => {
    sourceQuery = e.target.value;
    sourcePage = 1;
    updateSources();
  };
  $('source-type').onchange = (e) => {
    sourceType = e.target.value;
    sourcePage = 1;
    updateSources();
  };
  $('sources-form').onsubmit = addSources;
  $('export-sources').onclick = () =>
    saveFile(
      'observatorio-fuentes.json',
      JSON.stringify({ schema: 2, sources: state.sources }, null, 2),
      'application/json',
    );
  $('collect-now').onclick = collectNow;
  $('save-collection').onclick = async () => {
    const interval = Number($('collection-interval').value),
      enabled = $('collection-enabled').value === 'true';
    if (
      await mutate(() => {
        state.collection = { ...state.collection, intervalMinutes: interval, enabled };
        for (const source of state.sources) if (source.collectionMeta) source.collectionMeta.nextAttempt = '';
      })
    ) {
      renderSources();
      toast('Frecuencia guardada.');
    }
  };
}
function updateSources() {
  const q = sourceQuery.toLowerCase(),
    rows = state.sources.filter(
      (s) =>
        (s.name + ' ' + s.url + ' ' + s.topics).toLowerCase().includes(q) &&
        (!sourceType || s.type === sourceType),
    );
  const pages = Math.max(1, Math.ceil(rows.length / 40));
  sourcePage = Math.max(1, Math.min(sourcePage, pages));
  $('source-results').innerHTML =
    `<div class="card-head"><h2>${rows.length} fuentes</h2><span class="pill">${state.sources.filter((s) => s.enabled !== false && s.automatic).length} con recogida habilitada</span></div>${rows
      .slice((sourcePage - 1) * 40, sourcePage * 40)
      .map((s) => {
        const m = s.collectionMeta || {};
        return `<div class="source-row"><div><strong>${esc(s.name)}</strong>${link(s.url, s.url)}<div class="note">${esc(s.topics || 'General')}</div>${s.channelNote ? `<div class="note">${esc(s.channelNote)}</div>` : ''}</div><div><span class="pill">${esc(s.type || 'Por clasificar')}</span><div class="note">Prioridad ${esc(s.priority || 'Normal')}</div></div><div><label><input type="checkbox" data-source-toggle="${esc(s.id)}" ${s.enabled !== false ? 'checked' : ''}> Habilitada</label><div class="note">${s.automatic ? 'Recogida automática' : 'Solo catálogo'}</div></div><div class="source-check"><span class="pill ${m.status === 'ok' ? 'teal' : m.status === 'error' ? 'amber' : ''}">${m.status === 'ok' ? 'Consulta correcta' : m.status === 'error' ? 'Error de recogida' : 'Pendiente de recogida'}</span><div class="note">${m.lastSuccess ? 'Último éxito: ' + formatDate(m.lastSuccess) : 'Sin recogida correcta registrada'}</div>${m.error ? `<div class="note state-error">${esc(m.error)}</div>` : ''}${m.method ? `<div class="note">${esc(m.method)}</div>` : ''}</div><button data-source-edit="${esc(s.id)}">Editar</button></div>`;
      })
      .join(
        '',
      )}<div class="pagination"><span class="note">Página ${sourcePage} de ${pages}</span><div><button data-source-page="-1" ${sourcePage === 1 ? 'disabled' : ''}>Anterior</button> <button data-source-page="1" ${sourcePage === pages ? 'disabled' : ''}>Siguiente</button></div></div>`;
}
function editSource(id) {
  const s = state.sources.find((s) => s.id === id);
  if (!s) return;
  $('detail-title').textContent = 'Editar fuente';
  $('detail-body').innerHTML =
    `<form id="edit-source"><div class="fields"><div class="field full"><label for="edit-name">Nombre</label><input id="edit-name" required maxlength="250" value="${esc(s.name)}"></div><div class="field full"><label for="edit-topics">Temas</label><input id="edit-topics" value="${esc(s.topics || '')}"></div><div class="field"><label for="edit-type">Tipo</label><select id="edit-type">${['Por clasificar', 'Fabricante', 'Proyecto', 'Distribución', 'Investigación', 'Medio', 'Organismo', 'Registro'].map((t) => `<option ${s.type === t ? 'selected' : ''}>${t}</option>`).join('')}</select></div><div class="field"><label for="edit-priority">Prioridad</label><select id="edit-priority"><option ${s.priority === 'Normal' ? 'selected' : ''}>Normal</option><option ${s.priority === 'Alta' ? 'selected' : ''}>Alta</option></select></div><div class="field full"><label for="edit-feed">URL de feed o índice público compatible · opcional</label><input id="edit-feed" type="url" value="${esc(s.feedUrl || '')}" placeholder="https://..."></div><div class="field full"><label><input id="edit-automatic" type="checkbox" ${s.automatic ? 'checked' : ''}> Recoger noticias automáticamente</label></div></div><p>${link(s.url)}</p><button class="primary" type="submit">Guardar fuente</button></form>`;
  $('detail').showModal();
  $('edit-source').onsubmit = async (e) => {
    e.preventDefault();
    const feed = $('edit-feed').value.trim();
    if (feed && !safeUrl(feed)) {
      toast('La URL del feed no es válida.');
      return;
    }
    const patch = {
      name: $('edit-name').value.trim(),
      topics: $('edit-topics').value.trim(),
      type: $('edit-type').value,
      priority: $('edit-priority').value,
      feedUrl: feed,
      automatic: $('edit-automatic').checked,
    };
    if (
      await mutate(() => {
        const current = state.sources.find((x) => x.id === id);
        Object.assign(current, patch);
        current.collectionMeta = { ...current.collectionMeta, nextAttempt: '' };
      })
    ) {
      $('detail').close();
      renderSources();
      toast('Fuente guardada.');
    }
  };
}
function renderConsult() {
  if (!aiEnabled) {
    content.innerHTML =
      heading('Consultas con IA', 'Las consultas guardadas siguen disponibles para leer y copiar.') +
      consultTabs() +
      `<div id="chat-connection" class="notice">Desactivada en este servidor</div><div class="section-space"><section class="card" id="consult-library"><h2>Consultas guardadas</h2><p class="note">Conserva preguntas y respuestas. Abre una consulta para ver su contenido completo.</p>${consultLibraryControls()}<div id="consult-list">${renderConsultList()}</div></section></div>`;
    bindConsultLibrary();
    return;
  }
  content.innerHTML =
    heading(
      'Consultas con IA',
      'Envía la pregunta a la cola de Codex y recupera aquí la respuesta, sin configurar una API de pago.',
    ) +
    consultTabs() +
    `<div id="chat-connection" class="notice">${storageMode === 'server' ? 'Comprobando la conexión nativa con Codex…' : 'Abre la app con Abrir Observatorio.cmd para conectar con este chat. En modo archivo puedes copiar las preguntas.'}</div><div class="grid section-space"><section class="card"><h2>Nueva consulta</h2><form id="consult-form"><div class="fields"><div class="field full"><label for="consult-title">Título o CVE</label><input id="consult-title" required maxlength="250"></div><div class="field full"><label for="consult-question">Pregunta o noticia</label><textarea id="consult-question" required maxlength="50000"></textarea></div><div class="field full"><label for="consult-links">Referencias · una por línea</label><textarea id="consult-links" style="min-height:80px"></textarea></div><div class="field full"><label for="consult-server">Activo relacionado</label><select id="consult-server"><option value="">Consulta general / todas las tecnologías</option>${servers.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join('')}</select></div></div><div class="report-actions"><button type="submit" class="primary">Guardar y enviar a este chat</button><button type="button" id="save-draft">Guardar solo como borrador</button></div></form></section><section class="card"><h2>La consulta vuelve aquí</h2><div class="help-step"><strong>1. Envío nativo a Codex</strong><p>Se usa exclusivamente este chat. Si está ocupado, la pregunta queda en cola, sin crear otra conversación.</p></div><div class="help-step"><strong>2. Contraste con fuentes</strong><p>La respuesta conserva explicación sencilla, detalle técnico, aplicabilidad, parche y referencias. No modifica servidores.</p></div><div class="help-step"><strong>3. Respuesta en la app</strong><p>El servicio incorpora el archivo de respuesta y esta pantalla se actualiza cada 15 segundos.</p></div><button id="refresh-state">Actualizar respuestas</button><p class="note">Usa la sesión y los límites actuales de Codex. No se ha añadido facturación API. Codex y el servicio local deben estar disponibles; los permisos o límites de la sesión pueden requerir tu intervención.</p></section></div><section class="card" id="consult-library"><h2>Consultas guardadas</h2><p class="note">Conserva preguntas y respuestas. Abre una consulta para ver su contenido completo.</p>${consultLibraryControls()}<div id="consult-list">${renderConsultList()}</div></section>`;
  $('consult-form').onsubmit = (e) => submitConnected(e, true);
  $('save-draft').onclick = (e) => {
    if ($('consult-form').reportValidity()) submitConnected(e, false);
  };
  $('refresh-state').onclick = pullLatest;
  bindConsultLibrary();
  checkChat();
}
registerView('sources', renderSources);
registerView('consult', renderConsult);
const previousConsultationCard = consultationCard;
consultationCard = function (c) {
  const delivery = c.delivery || {};
  let label = 'Borrador, sin enviar';
  if (delivery.status === 'queued') label = 'Pensando en este chat';
  if (delivery.status === 'sending') label = 'Enviando';
  if (delivery.status === 'error') label = 'Envío no confirmado';
  if (c.answer) label = 'Respuesta incorporada';
  const pill = isThinking(c)
    ? `<span class="pill green"><span class="thinking-dot" aria-hidden="true"></span>${label}</span>`
    : `<span class="pill ${c.answer ? 'teal' : delivery.status === 'error' ? 'amber' : 'blue'}">${label}</span>`;
  return (
    `<div class="tagline">${pill}${delivery.resumeWarning && !c.answer ? '<span class="note">Codex no confirmó la reanudación: abre este chat.</span>' : ''}${delivery.error ? `<span class="note">${esc(delivery.error)}</span>` : ''}${aiEnabled && !c.answer && !['queued', 'sending'].includes(delivery.status) ? `<button data-send-consult="${esc(c.id)}">Enviar a este chat</button>` : ''}</div>` +
    previousConsultationCard(c)
  );
};
let consultLibraryPage = 1,
  consultLibraryQuery = '',
  consultLibraryStatus = 'all',
  consultLibraryMonth = 'all';
const consultLibraryExpanded = new Set(),
  consultLibraryPageSize = 10;
function consultMonth(c) {
  const t = Date.parse(c.created);
  if (!Number.isFinite(t)) return 'unknown';
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/Madrid',
    year: 'numeric',
    month: '2-digit',
  }).formatToParts(new Date(t));
  return parts.find((p) => p.type === 'year').value + '-' + parts.find((p) => p.type === 'month').value;
}
function consultMonthLabel(m) {
  return m === 'unknown'
    ? 'Sin fecha'
    : new Intl.DateTimeFormat('es-ES', { timeZone: 'Europe/Madrid', month: 'long', year: 'numeric' }).format(
        new Date(m + '-15T12:00:00Z'),
      );
}
function consultStatus(c) {
  return c.answer
    ? 'answered'
    : ['queued', 'sending'].includes(c.delivery?.status)
      ? 'queued'
      : c.delivery?.status === 'error'
        ? 'error'
        : 'draft';
}
function consultStatusLabel(c) {
  return { answered: 'Respondida', queued: 'Pensando', error: 'Error de envío', draft: 'Borrador' }[
    consultStatus(c)
  ];
}
function consultLibraryControls() {
  const months = [...new Set(state.consultations.map(consultMonth))].sort().reverse();
  return (
    '<div class="consult-library-controls"><input id="consult-library-search" type="search" aria-label="Buscar consultas guardadas" placeholder="Buscar título, CVE o texto…" value="' +
    esc(consultLibraryQuery) +
    '"><select id="consult-library-status" aria-label="Estado de las consultas">' +
    [
      ['all', 'Todos los estados'],
      ['answered', 'Respondidas'],
      ['queued', 'En cola'],
      ['draft', 'Borradores'],
      ['error', 'Errores de envío'],
    ]
      .map(
        ([k, label]) =>
          '<option value="' +
          k +
          '" ' +
          (consultLibraryStatus === k ? 'selected' : '') +
          '>' +
          label +
          '</option>',
      )
      .join('') +
    '</select><select id="consult-library-month" aria-label="Mes de las consultas"><option value="all">Todos los meses</option>' +
    months
      .map(
        (m) =>
          '<option value="' +
          m +
          '" ' +
          (consultLibraryMonth === m ? 'selected' : '') +
          '>' +
          esc(consultMonthLabel(m)) +
          '</option>',
      )
      .join('') +
    '</select></div>'
  );
}
function consultLibraryRows() {
  const q = consultLibraryQuery.trim().toLocaleLowerCase('es');
  return state.consultations
    .filter(
      (c) =>
        (consultLibraryStatus === 'all' || consultStatus(c) === consultLibraryStatus) &&
        (consultLibraryMonth === 'all' || consultMonth(c) === consultLibraryMonth) &&
        (!q ||
          [c.title, c.id, c.question, c.answer?.summary, servers.find((s) => s.id === c.serverId)?.name]
            .filter(Boolean)
            .join(' ')
            .toLocaleLowerCase('es')
            .includes(q)),
    )
    .slice()
    .sort(
      (a, b) =>
        (Date.parse(b.created) || 0) - (Date.parse(a.created) || 0) ||
        String(b.id).localeCompare(String(a.id)),
    );
}
function renderConsultList() {
  const rows = consultLibraryRows(),
    pages = Math.max(1, Math.ceil(rows.length / consultLibraryPageSize));
  consultLibraryPage = Math.max(1, Math.min(consultLibraryPage, pages));
  let previousMonth = '',
    body = '';
  for (const c of rows.slice(
    (consultLibraryPage - 1) * consultLibraryPageSize,
    consultLibraryPage * consultLibraryPageSize,
  )) {
    const m = consultMonth(c);
    if (m !== previousMonth) {
      body += '<h3 class="consult-library-month">' + esc(consultMonthLabel(m)) + '</h3>';
      previousMonth = m;
    }
    const open = consultLibraryExpanded.has(c.id);
    body +=
      '<details class="consult-library-entry" data-consult-library="' +
      esc(c.id) +
      '" ' +
      (open ? 'open' : '') +
      '><summary><span class="consult-library-heading"><strong>' +
      esc(c.title) +
      '</strong><span class="note">' +
      formatDate(c.created) +
      (c.serverId ? ' · ' + esc(servers.find((s) => s.id === c.serverId)?.name || 'Activo') : '') +
      '</span></span><span class="pill ' +
      (c.answer ? 'teal' : isThinking(c) ? 'green' : consultStatus(c) === 'error' ? 'amber' : 'blue') +
      '">' +
      (isThinking(c) ? '<span class="thinking-dot" aria-hidden="true"></span>' : '') +
      consultStatusLabel(c) +
      '</span></summary><div class="inside" data-consult-library-body>' +
      (open ? consultationCard(c) : '') +
      '</div></details>';
  }
  return (
    '<p class="note" role="status">' +
    rows.length +
    ' de ' +
    state.consultations.length +
    ' consultas guardadas · más recientes primero · máximo 10 por página</p>' +
    (body ||
      '<div class="empty">' +
        (state.consultations.length
          ? 'No hay consultas con estos filtros.'
          : 'Todavía no hay consultas guardadas.') +
        '</div>') +
    '<div class="pagination"><span>Página ' +
    consultLibraryPage +
    ' de ' +
    pages +
    '</span><div><button data-consult-library-page="-1" ' +
    (consultLibraryPage === 1 ? 'disabled' : '') +
    '>Anterior</button><button data-consult-library-page="1" ' +
    (consultLibraryPage === pages ? 'disabled' : '') +
    '>Siguiente</button></div></div>'
  );
}
function bindConsultLibrary() {
  const refresh = () => {
    consultLibraryPage = 1;
    $('consult-list').innerHTML = renderConsultList();
  };
  $('consult-library-search').oninput = (e) => {
    consultLibraryQuery = e.target.value;
    refresh();
  };
  $('consult-library-status').onchange = (e) => {
    consultLibraryStatus = e.target.value;
    refresh();
  };
  $('consult-library-month').onchange = (e) => {
    consultLibraryMonth = e.target.value;
    refresh();
  };
}
document.addEventListener(
  'toggle',
  (e) => {
    const id = e.target.dataset?.consultLibrary;
    if (!id) return;
    if (e.target.open) {
      consultLibraryExpanded.add(id);
      const c = state.consultations.find((c) => c.id === id),
        body = e.target.querySelector('[data-consult-library-body]');
      if (c && body) body.innerHTML = consultationCard(c);
    } else consultLibraryExpanded.delete(id);
  },
  true,
);
document.addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b || b.disabled || !b.dataset.consultLibraryPage) return;
  consultLibraryPage += Number(b.dataset.consultLibraryPage);
  $('consult-list').innerHTML = renderConsultList();
  $('consult-library').scrollIntoView?.({ block: 'start', behavior: 'auto' });
});
async function submitConnected(e, send) {
  e.preventDefault();
  const urls = $('consult-links')
    .value.split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (urls.some((s) => !safeUrl(s))) {
    toast('Revisa las URL de referencia.');
    return;
  }
  const row = {
    id: newId('consulta'),
    title: $('consult-title').value.trim(),
    question: $('consult-question').value.trim(),
    urls: urls.map(safeUrl),
    serverId: Number($('consult-server').value) || null,
    created: new Date().toISOString(),
    answer: null,
  };
  if (!row.title || !row.question) return;
  if (await mutate(() => state.consultations.push(row))) {
    renderConsult();
    if (send) await sendConsult(row.id);
    else toast('Borrador guardado.');
  }
}
async function sendConsult(id) {
  if (!aiEnabled) {
    toast('IA desactivada en este servidor.');
    return;
  }
  if (storageMode !== 'server') {
    toast(
      'Consulta guardada. Para enviarla, abre la app con el lanzador local o copia la pregunta a este chat.',
    );
    return;
  }
  try {
    const r = await fetch('api/chat/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Observatorio': 'local' },
      body: JSON.stringify({ consultationId: id }),
    });
    const result = await r.json();
    if (!r.ok) throw Error(result.error || 'No se pudo enviar.');
    await pullLatest();
    toast(
      result.via === 'api'
        ? result.alreadySent
          ? 'La consulta ya se está resolviendo.'
          : 'Consulta enviada (anonimizada) a la API de Claude. La respuesta aparecerá al terminar; puede tardar unos minutos.'
        : result.alreadySent
          ? 'La consulta ya está en la cola.'
          : 'Consulta enviada a la cola de este chat.',
    );
  } catch (e) {
    await pullLatest();
    toast(e.message);
  }
}
async function checkChat() {
  if (storageMode !== 'server' || !aiEnabled) return;
  try {
    chatStatus = await (await fetch('api/chat/status', { cache: 'no-store' })).json();
    if ($('chat-connection'))
      $('chat-connection').textContent =
        chatStatus.mode === 'api'
          ? chatStatus.available
            ? chatStatus.account + ' lista. Las consultas salen anonimizadas.'
            : chatStatus.account
          : chatStatus.available
            ? chatStatus.resumeAvailable
              ? 'Conexión nativa disponible y servicio de Codex en marcha. Si el chat está ocupado, la consulta espera en su cola.'
              : 'Envío a cola disponible; abre este chat si Codex no lo reanuda.'
            : chatStatus.account || 'Codex no está disponible.';
  } catch {
    if ($('chat-connection'))
      $('chat-connection').textContent = 'No se pudo comprobar la conexión con Codex.';
  }
}
async function pullLatest() {
  if (storageMode !== 'server') return;
  try {
    const r = await fetch('api/state?revision=' + revision, { cache: 'no-store' });
    if (r.status === 304) return;
    const data = await r.json();
    if (!r.ok || !data.state) throw Error();
    state = normalizeState(data.state);
    revision = data.revision;
    mergeSeeds();
    // El menú lateral refleja las consultas en curso aunque se esté en otra vista.
    markThinking();
    if (view === 'sources' && $('source-results')) updateSources();
    else if (view === 'consult' && $('consult-list')) $('consult-list').innerHTML = renderConsultList();
    else if (view === 'overview') renderOverview();
  } catch {
    /* Se conserva la pantalla y sus formularios si el servicio no responde. */
  }
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('button');
  if (!b || b.disabled) return;
  if (b.dataset.newsConsult) await askNews(b.dataset.newsConsult);
  if (b.dataset.sendConsult) await sendConsult(b.dataset.sendConsult);
});
if (location.protocol !== 'file:') {
  newsPoll = setInterval(() => {
    if (storageReady && !saving && !document.hidden) pullLatest();
  }, 15000);
}
render();
