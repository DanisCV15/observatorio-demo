'use strict';
// Piezas compartidas del contraste con el inventario: estado del último cruce (triageData, que usan
// Búsquedas y resultados y el selector SSH), etiquetas de comparación, ficha de caso (se abre desde
// Búsquedas y resultados) y comparación de versiones.

let triageData = { items: [], history: [], jobs: [] },
  workflowBusy = false,
  workflowStarted = false;
const comparisonLabels = {
  possible_relation: ['Posible relación · sin servidores asociados', 'amber'],
  resolved: ['Solucionada según versiones instaladas', 'teal'],
  affected: ['Sigue afectada por versión · pendiente de arreglo', 'red'],
  needs_info: ['Necesita más información', 'amber'],
  not_applicable: ['No aplica en el alcance inventariado', 'blue'],
  informational: ['Artículo informativo · sin vulnerabilidad evaluable', ''],
  match: ['Coincidencia · sin criterio de versiones', 'amber'],
  patch_installed: ['Parche instalado · falta verificar carga', 'blue'],
  resolved_manual: ['Corrección documentada por el usuario', 'teal'],
};
function comparisonBadge(c) {
  const [label, tone] = comparisonLabels[c?.status] || comparisonLabels.needs_info;
  return `<span class="pill ${tone}">${esc(label)}</span>`;
}
function caseFollowUp(n) {
  if (n.comparison?.association === 'possible')
    return {
      label: 'Posible relación · validar alcance',
      next: 'Identificar el producto y componente afectados con fuentes primarias. Analizar el aviso con IA antes de asociar servidores; compartir una tecnología genérica no acredita coincidencia.',
      found: 0,
      failed: 0,
      missing: 0,
    };
  const c = n.comparison || {},
    jobs = (triageData.jobs || []).filter((j) => j.newsId === n.id || j.newsIds?.includes(n.id)),
    job = jobs.at(-1),
    results = job?.results || [],
    found = results.filter((r) => r.ok && r.found !== false).length,
    failed = results.filter((r) => !r.ok).length,
    missing = results.filter((r) => r.ok && r.found === false).length;
  let next, label;
  if (c.status === 'resolved' || c.status === 'patch_installed') {
    label = 'Corrección por versión';
    next =
      'La versión comparada incluye la corrección. Falta acreditar su carga en los procesos si ese alcance es necesario.';
  } else if (c.status === 'affected') {
    label = 'Corrección pendiente';
    next =
      'Aplicar la corrección del proveedor mediante el administrador y después revisar las tecnologías del caso. Observatorio no aplica parches.';
  } else if (['not_applicable', 'informational'].includes(c.status)) {
    label = 'Sin revisión pendiente en este alcance';
    next = 'Consultar los límites y las fuentes de la ficha.';
  } else if (job?.status === 'running') {
    label = 'Recogiendo información';
    next =
      'Esperar a que termine la lectura; el subapartado Búsquedas muestra el progreso por servidor y dato.';
  } else if (found) {
    label =
      c.status === 'match'
        ? 'Datos recogidos · falta criterio de versiones'
        : 'Datos recogidos · evaluación pendiente';
    next =
      (failed || missing
        ? 'Revisar ' +
          failed +
          ' lectura(s) fallida(s) y ' +
          missing +
          ' dato(s) no obtenido(s) en Búsquedas. '
        : '') +
      (c.status === 'match' || !c.versionReview
        ? 'Analizar el aviso con IA para identificar la tabla oficial de versiones afectadas y corregidas; las lecturas no bastan para declarar la corrección.'
        : 'Consultar «Qué falta exactamente» y aportar el criterio del proveedor o la condición de configuración que sigue sin acreditarse. No repetir datos ya obtenidos.');
  } else {
    label = c.status === 'match' ? 'Falta criterio de versiones' : 'Falta información';
    next = failed
      ? 'Revisar los motivos de las lecturas fallidas en Búsquedas y aportar o reintentar solo lo pendiente.'
      : 'Consultar «Qué falta exactamente». Obtener los datos que falten y analizar el aviso con IA si no hay un criterio oficial de corrección.';
  }
  return { label, next, job, found, failed, missing };
}
function caseProgressBadge(n) {
  const p = caseFollowUp(n);
  return n.comparison?.status === 'match'
    ? '<span class="pill amber">' + esc(p.label) + '</span>'
    : comparisonBadge(n.comparison);
}
function caseNextStepHtml(n) {
  const p = caseFollowUp(n);
  return (
    '<div class="case-next-step"><strong>Siguiente paso · ' +
    esc(p.label) +
    '</strong><p>' +
    esc(p.next) +
    '</p>' +
    (p.job
      ? '<span class="note">Última revisión: ' +
        formatDate(p.job.finishedAt || p.job.startedAt) +
        ' · ' +
        p.found +
        ' lecturas obtenidas · ' +
        p.failed +
        ' fallidas · ' +
        p.missing +
        ' sin dato</span>'
      : '') +
    '</div>'
  );
}
function componentScopeNotice(c) {
  const missing = [...new Set((c.componentPossibilities || []).flatMap((p) => p.missing || []))];
  return missing.length
    ? '<div class="case-next-step"><strong>Presencia de componentes aún sin acreditar</strong><p>' +
        esc(missing.join(' · ')) +
        '</p><p class="note">Estos componentes no constan en el inventario disponible. Eso no prueba su ausencia. Los servidores sin evidencia del componente quedan fuera de las coincidencias comprobadas; tener Plesk o cPanel no basta.</p></div>'
    : '';
}
function componentProofHtml(m) {
  const components = m.associationEvidence?.components || [];
  return components.length
    ? '<p class="note"><strong>Componente inventariado que respalda la relación:</strong> ' +
        esc(
          components
            .map(
              (e) =>
                e.component +
                (e.package ? ' [' + e.package + ']' : '') +
                (e.version ? ' · ' + e.version : ' · presencia registrada, versión pendiente'),
            )
            .join('; '),
        ) +
        '</p>'
    : '';
}
function specificPendingReason(job) {
  return job.status === 'running'
    ? 'Las consultas sin completar todavía están en cola o en ejecución. Se procesan hasta tres servidores a la vez.'
    : job.status === 'interrupted'
      ? 'El servicio se interrumpió antes de registrar estas consultas. No consta su resultado y no se consideran realizadas. Reintentar solo los datos aún no obtenidos.'
      : 'No quedó un resultado registrado para estas consultas. La causa no se puede determinar con la evidencia conservada; no se consideran lecturas completadas.';
}
function specificUncompleted(job) {
  const tasks = Object.entries(job.specificLookup?.byAlias || {}).flatMap(([alias, tasks]) =>
    tasks.map((t) => ({ alias, component: t.component, uncompleted: true })),
  );
  if (!tasks.length)
    return (job.targets || [])
      .filter((alias) => !(job.results || []).some((r) => r.alias === alias))
      .map((alias) => ({
        alias,
        component: job.requestedComponent || 'Lectura del servidor',
        uncompleted: true,
      }));
  return tasks.filter(
    (t) => !(job.results || []).some((r) => r.alias === t.alias && r.component === t.component),
  );
}
function generalJobResultsHtml(job) {
  return specificJobHtml(job);
}
function specificResultExplanation(r, job) {
  if (r.uncompleted)
    return {
      reason: specificPendingReason(job),
      nextStep:
        job.status === 'running'
          ? 'Esperar a que termine el lote.'
          : 'Reintentar solo este dato cuando el acceso esté disponible.',
    };
  if (!r.ok)
    return r.failure
      ? { reason: r.failure.reason, nextStep: r.failure.nextStep }
      : {
          reason:
            (r.error ? 'Mensaje registrado: ' + r.error + '. ' : '') +
            'No se completó la lectura. Este resultado antiguo no conservó una causa técnica precisa; no se puede atribuir a permisos, red o autenticación con certeza.',
          nextStep:
            'Comprobar el acceso autorizado y reintentar solo este dato; las nuevas lecturas registrarán una categoría de error segura.',
        };
  const status = r.data?.status;
  if (status === 'parser_missing')
    return {
      reason:
        'El servidor no dispone de xmllint para leer el metadato XML; no se instaló ninguna herramienta.',
      nextStep: 'Aportar la versión desde el panel del producto o su administrador.',
    };
  if (status === 'not_visible')
    return {
      reason:
        'No se encontró un metadato legible dentro de las rutas autorizadas. No distingue ausencia del producto de falta de visibilidad.',
      nextStep:
        'Consultar el panel con una cuenta que pueda ver el componente; no usar sudo ni cambiar permisos.',
    };
  if (status === 'no_packages_observed')
    return {
      reason:
        'La consulta de paquetes terminó, pero no devolvió coincidencias para este componente. No descarta instalaciones manuales o contenedores.',
      nextStep: 'Confirmar producto, nombre de paquete y método de instalación con el administrador.',
    };
  if (r.found === false)
    return {
      reason: 'La lectura terminó sin obtener el dato esperado y no registró un motivo más preciso.',
      nextStep: 'Aportar el dato desde el panel o revisar su alcance con el administrador.',
    };
  return {
    reason: 'La lectura obtuvo el dato solicitado.',
    nextStep:
      'Compararlo con el criterio del proveedor y revisar las condiciones de afectación; no equivale por sí solo a vulnerabilidad corregida.',
  };
}
function workflowDates(c) {
  const partial = (c?.matches || [])
    .map((m) => m.partialCheckedAt)
    .filter(Boolean)
    .sort()
    .at(-1);
  return `<p class="note">Contrastado con inventario: ${formatDate(c?.checkedAt)} · Inventario completo: ${formatDate(c?.inventoryAt)}${c?.inventoryOldestAt !== c?.inventoryAt ? ` · Evidencia completa más antigua: ${formatDate(c?.inventoryOldestAt)}` : ''}${partial ? `<br>Revisión parcial de componentes: ${formatDate(partial)} · fechas por servidor en la ampliación técnica` : ''}</p>`;
}
function workflowCard(n, historical = false, { showSshProgress = true } = {}) {
  const c = n.comparison || {},
    matches = c.matches || [],
    job = (triageData.jobs || [])
      .filter(
        (j) =>
          j.newsId === n.id ||
          (j.reviewType === 'partial' &&
            j.newsIds?.includes(n.id) &&
            j.targets.some((alias) => n.comparison?.matches?.some((m) => m.alias === alias))),
      )
      .at(-1),
    running = job?.status === 'running',
    missing = [...(c.missing || []), ...matches.flatMap((m) => m.missing.map((x) => m.alias + ': ' + x))];
  return `<article class="card case-card status-${esc(c.status || 'needs_info')}"><div class="tagline"><span class="pill ${c.association === 'possible' ? 'amber' : 'teal'}">${c.association === 'possible' ? 'Pendiente de validar alcance' : 'Contrastado con inventario'}</span>${caseProgressBadge(n)}${historical ? '<span class="pill">Histórico conservado</span>' : '<span class="note">Temporal · no se guarda en disco</span>'}</div><h2>${esc(n.title)}</h2>${workflowDates(c)}${caseNextStepHtml(n)}${componentScopeNotice(c)}${versionReviewCard(c.versionReview, n.id)}<p>${esc(matches.length ? `Relación respaldada con ${matches.length} servidor(es): ${matches.map((m) => m.alias).join(', ')}.` : 'No se ha identificado una coincidencia en el inventario consultado. Esto no descarta tecnologías sin inventariar.')}</p>${n.excerpt ? `<p class="note">${esc(n.excerpt)}</p>` : ''}<p class="note">${esc((n.cves || []).join(' · ') || 'Sin CVE identificado en el titular/extracto')} · ${n.published ? 'Publicación: ' + formatDate(n.published) : 'Fecha de publicación no indicada'}</p><div class="missing-actions"><details data-missing-case="${esc(n.id)}"><summary>Qué falta exactamente para confirmar afectación o corrección (${missing.length})</summary><div class="inside">${evidenceHelpLauncher(n.id)}<details><summary>Resumen de lo pendiente</summary><div class="inside">${missing.length ? `<ul>${missing.map((m) => `<li>${esc(m)}</li>`).join('')}</ul>` : 'No hay requisitos adicionales registrados.'}</div></details><p class="note">El cruce usa titular, extracto, paquetes y reglas aportadas. No sustituye el contraste del aviso con fuentes primarias. Las respuestas de IA no se convierten en reglas por interpretar texto libre.</p></div></details></div>${matches.length ? `<details><summary>Ampliación técnica · evidencia por servidor</summary><div class="inside">${matches.map((m) => `<h3>${esc(m.alias)}</h3>${componentProofHtml(m)}<p class="note">Inventario completo: ${formatDate(m.inventoryAt)}${m.partialCheckedAt ? ` · Última revisión parcial de estas tecnologías: ${formatDate(m.partialCheckedAt)}` : ''}</p><p class="note">Vista breve: ${m.packages.length} de ${m.packageCount || m.packages.length} paquetes relacionados. ${m.evidenceId ? `<a href="api/evidence/${esc(m.evidenceId)}" target="_blank" rel="noopener">Ver evidencia completa de paquetes</a>` : ''}</p><pre class="evidence">${esc(m.packages.map((p) => `${p.name} ${p.version} (${p.architecture})`).join('\n'))}</pre>`).join('')}</div></details>` : ''}${job && showSshProgress ? `<div class="verification-note"><strong>${running ? 'Revisando por SSH en lectura…' : job.status === 'completed' ? 'Revisión SSH terminada' : job.status === 'interrupted' ? 'Revisión interrumpida; no se da por corregido' : 'Revisión parcial; faltan equipos'}</strong><p class="note">${job.reviewType === 'partial' ? 'Parcial' : 'Completa'} · ${job.results?.length || 0}/${job.targets.length} resultados · máximo tres conexiones · local excluido</p>${(job.results || []).map((r) => `<details><summary>${esc(r.alias)} · ${r.ok ? r.changes.length + ' cambios de paquetes' : 'lectura incompleta'}</summary><div class="inside">${r.ok ? paragraph(r.changes.length ? r.changes : 'Sin cambios en los paquetes consultados.') : paragraph(r.error)}</div></details>`).join('')}</div>` : ''}<div class="report-actions">${link(n.url, 'Fuente original')}${aiEnabled ? `<button data-news-consult="${esc(n.id)}">Analizar aviso con IA</button>` : ''}${historical && matches.some((m) => !['not_applicable', 'informational'].includes(m.status)) && !['informational', 'unknown-products', 'windows'].includes(c.versionReview?.kind) ? `<button class="primary" data-check-servers="${esc(n.id)}" ${running ? 'disabled' : ''}>Comprobar en servidores</button>` : ''}</div>${
    historical
      ? `<details><summary>Recorrido de esta noticia · ${(n.events || []).length} hitos</summary><div class="inside timeline">${(
          n.events || []
        )
          .slice()
          .reverse()
          .map(
            (e) =>
              `<div class="timeline-event"><span class="note">${formatDate(e.at)}</span><strong>${esc(comparisonLabels[e.status]?.[0] || e.status)}</strong><p>${esc(e.summary)}</p></div>`,
          )
          .join('')}</div></details>`
      : ''
  }</article>`;
}
function versionReviewSummary(v) {
  if (!v) return '';
  const counts = v.results.reduce((r, x) => ((r[x.status] = (r[x.status] || 0) + 1), r), {});
  return (
    '<p class="note version-summary">' +
    Object.entries(counts)
      .map(([k, n]) => esc((comparisonLabels[k]?.[0] || k) + ': ' + n))
      .join(' · ') +
    '</p>'
  );
}
function versionReviewCard(v, id) {
  if (!v) return '';
  if (v.detailsDeferred)
    return (
      '<section class="version-review"><h3>Versiones instaladas frente al aviso</h3>' +
      versionReviewSummary(v) +
      '<p class="note">Criterio del aviso: ' +
      esc(v.checked) +
      '. ' +
      esc(v.runtime) +
      '</p><button data-version-details="' +
      esc(id) +
      '">Abrir comparación completa y fuentes</button></section>'
    );
  return (
    '<section class="version-review"><h3>Versiones instaladas frente al aviso</h3>' +
    versionReviewSummary(v) +
    '<p class="note">Criterio del aviso revisado: ' +
    esc(v.checked) +
    '. ' +
    esc(v.runtime) +
    '</p><details><summary>Ver resultado por servidor, versiones y fuentes</summary><div class="inside"><p class="note">' +
    esc(v.scope) +
    '</p>' +
    v.results
      .map(
        (r) =>
          '<details><summary>' +
          esc(r.alias) +
          ' · ' +
          esc(comparisonLabels[r.status]?.[0] || r.status) +
          '</summary><div class="inside"><div class="table-wrap"><table><thead><tr><th>Componente</th><th>Instalada</th><th>Corregida / criterio</th><th>Resultado y motivo</th></tr></thead><tbody>' +
          r.checks
            .map(
              (c) =>
                '<tr><td>' +
                esc(c.component) +
                '<p class="note">Evidencia: ' +
                formatDate(c.evidenceAt) +
                '</p></td><td>' +
                esc(c.installed) +
                '</td><td>' +
                esc(c.fixed) +
                '<details><summary>Rango afectado</summary><div class="inside">' +
                esc(c.affected) +
                '</div></details></td><td>' +
                comparisonBadge(c) +
                '<p>' +
                esc(c.reason) +
                '</p>' +
                link(c.source, 'Criterio del proveedor') +
                '</td></tr>',
            )
            .join('') +
          '</tbody></table></div></div></details>',
      )
      .join('') +
    '<p class="note">Fuentes: ' +
    v.sources.map((u) => link(u, new URL(u).hostname)).join(' · ') +
    '</p></div></details></section>'
  );
}

document.addEventListener('click', async (e) => {
  const button = e.target.closest('button');
  if (!button?.dataset.versionDetails || button.disabled) return;
  button.disabled = true;
  try {
    const response = await fetch('api/case/' + encodeURIComponent(button.dataset.versionDetails), {
      cache: 'no-store',
    });
    if (!response.ok) throw Error('No se pudo abrir la comparación.');
    const n = await response.json();
    $('detail-title').textContent = n.title;
    $('detail-body').innerHTML = workflowCard(n, true, { showSshProgress: false });
    if (!$('detail').open) $('detail').showModal();
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
  }
});
