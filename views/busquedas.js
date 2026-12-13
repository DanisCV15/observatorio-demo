'use strict';
// Vista «Búsquedas y resultados» (searches): historial de lecturas SSH de cada servidor.

let searchResultsQuery = '',
  searchResultsType = 'all',
  searchResultsStatus = 'all',
  searchResultsPage = 1;
const searchResultsExpanded = new Set();
function searchJobTitle(job) {
  return (
    triageData.history.find((n) => n.id === job.newsId)?.title ||
    (job.reviewType === 'full'
      ? 'Inventario completo de seguridad'
      : job.newsId
        ? 'Caso asociado a la revisión'
        : 'Varias coincidencias del inventario')
  );
}
function searchResultRows() {
  const q = searchResultsQuery.trim().toLocaleLowerCase('es');
  return (triageData.jobs || [])
    .filter(
      (j) =>
        (searchResultsType === 'all' || j.reviewType === searchResultsType) &&
        (searchResultsStatus === 'all' ||
          (searchResultsStatus === 'pending'
            ? ['partial', 'needs_info', 'interrupted'].includes(j.status)
            : j.status === searchResultsStatus)) &&
        (!q ||
          [searchJobTitle(j), j.id, j.requestedComponent, ...j.targets]
            .join(' ')
            .toLocaleLowerCase('es')
            .includes(q)),
    )
    .slice()
    .sort((a, b) => (Date.parse(b.startedAt) || 0) - (Date.parse(a.startedAt) || 0));
}
function searchJobBody(job) {
  return (
    '<button data-history-case="' +
    esc(job.newsId || '') +
    '" ' +
    (!job.newsId ? 'disabled' : '') +
    '>Abrir ficha y siguiente paso</button>' +
    (job.reviewType === 'specific' ? specificJobHtml(job) : generalJobResultsHtml(job))
  );
}
function renderSearchResults() {
  const picker = document.querySelector('#ssh-picker-host .ssh-picker');
  if (picker) picker.open = false;
  content.innerHTML =
    heading(
      'Búsquedas y resultados',
      'Historial de lecturas SSH del inventario de cada servidor: qué se obtuvo, qué falló y qué queda por completar.',
    ) +
    consultTabs() +
    '<div class="filters"><input id="search-results-query" type="search" aria-label="Buscar revisiones" placeholder="Buscar servidor, caso o dato…" value="' +
    esc(searchResultsQuery) +
    '"><select id="search-results-type" aria-label="Tipo de revisión">' +
    [
      ['all', 'Todos los tipos'],
      ['specific', 'Datos concretos'],
      ['partial', 'Revisiones parciales'],
      ['full', 'Inventarios completos'],
    ]
      .map(
        ([v, label]) =>
          '<option value="' +
          v +
          '" ' +
          (searchResultsType === v ? 'selected' : '') +
          '>' +
          label +
          '</option>',
      )
      .join('') +
    '</select><select id="search-results-status" aria-label="Estado de revisión">' +
    [
      ['all', 'Todos los estados'],
      ['running', 'En curso'],
      ['completed', 'Terminadas'],
      ['pending', 'Con datos pendientes o interrumpidas'],
    ]
      .map(
        ([v, label]) =>
          '<option value="' +
          v +
          '" ' +
          (searchResultsStatus === v ? 'selected' : '') +
          '>' +
          label +
          '</option>',
      )
      .join('') +
    '</select></div><div id="search-results-list"></div>';
  updateSearchResults();
  $('search-results-query').oninput = (e) => {
    searchResultsQuery = e.target.value;
    searchResultsPage = 1;
    updateSearchResults();
  };
  $('search-results-type').onchange = (e) => {
    searchResultsType = e.target.value;
    searchResultsPage = 1;
    updateSearchResults();
  };
  $('search-results-status').onchange = (e) => {
    searchResultsStatus = e.target.value;
    searchResultsPage = 1;
    updateSearchResults();
  };
}
function updateSearchResults() {
  const rows = searchResultRows(),
    pages = Math.max(1, Math.ceil(rows.length / 10));
  searchResultsPage = Math.max(1, Math.min(searchResultsPage, pages));
  $('search-results-list').innerHTML =
    '<p class="note">' +
    rows.length +
    ' revisiones · máximo 10 por página · solo lectura</p>' +
    rows
      .slice((searchResultsPage - 1) * 10, searchResultsPage * 10)
      .map((j) => {
        const open = searchResultsExpanded.has(j.id),
          failed = j.results.filter((r) => !r.ok).length;
        return (
          '<details class="search-job-card" data-search-job="' +
          esc(j.id) +
          '" ' +
          (open ? 'open' : '') +
          '><summary><span><strong>' +
          esc(searchJobTitle(j)) +
          '</strong><small>' +
          esc(
            j.reviewType === 'specific'
              ? 'Datos concretos'
              : j.reviewType === 'partial'
                ? 'Revisión parcial'
                : 'Inventario completo',
          ) +
          ' · ' +
          formatDate(j.startedAt) +
          ' · ' +
          j.results.length +
          '/' +
          (j.totalTasks || j.targets.length) +
          ' lecturas · ' +
          failed +
          ' fallidas</small></span><span class="pill ' +
          (j.status === 'completed' ? 'teal' : j.status === 'running' ? 'blue' : 'amber') +
          '">' +
          esc(
            j.status === 'completed'
              ? 'Terminada'
              : j.status === 'running'
                ? 'En curso'
                : j.status === 'interrupted'
                  ? 'Interrumpida'
                  : 'Con datos pendientes',
          ) +
          '</span></summary><div class="inside" data-search-job-body>' +
          (open ? searchJobBody(j) : '') +
          '</div></details>'
        );
      })
      .join('') +
    (!rows.length ? '<section class="card empty">No hay búsquedas con estos filtros.</section>' : '') +
    '<div class="pagination"><span>Página ' +
    searchResultsPage +
    ' de ' +
    pages +
    '</span><div><button data-search-results-page="-1" ' +
    (searchResultsPage === 1 ? 'disabled' : '') +
    '>Anterior</button><button data-search-results-page="1" ' +
    (searchResultsPage === pages ? 'disabled' : '') +
    '>Siguiente</button></div></div>';
}
document.addEventListener(
  'toggle',
  (e) => {
    const id = e.target.dataset?.searchJob;
    if (!id) return;
    if (e.target.open) {
      searchResultsExpanded.add(id);
      const j = triageData.jobs.find((j) => j.id === id),
        body = e.target.querySelector('[data-search-job-body]');
      if (j && body) body.innerHTML = searchJobBody(j);
    } else searchResultsExpanded.delete(id);
  },
  true,
);
document.addEventListener('click', (e) => {
  const b = e.target.closest('button');
  if (!b || b.disabled) return;
  if (b.dataset.searchResultsPage) {
    searchResultsPage += Number(b.dataset.searchResultsPage);
    updateSearchResults();
    window.scrollTo?.({ top: 0, left: 0, behavior: 'auto' });
  }
  // «Abrir ficha y siguiente paso»: ficha del caso de la revisión, en el diálogo de detalle.
  if (b.dataset.historyCase) {
    const id = b.dataset.historyCase,
      n = [...(triageData.history || []), ...(triageData.items || [])].find((n) => n.id === id);
    if (n) {
      $('detail-title').textContent = n.title;
      $('detail-body').innerHTML = workflowCard(n, !!n.retainedForMatch, { showSshProgress: false });
      if (!$('detail').open) $('detail').showModal();
    }
  }
});
registerView('searches', renderSearchResults);
