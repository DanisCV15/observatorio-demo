'use strict';
const sshSelected = new Set();
let sshReviewMode = 'full',
  sshReviewCase = 'all';
function sshEligibleAliases() {
  if (sshReviewMode === 'full') return new Set(servers.map((s) => s.name));
  const cases = triageData.history.filter(
    (n) =>
      (sshReviewCase === 'all' || n.id === sshReviewCase) &&
      !['informational', 'unknown-products', 'windows'].includes(n.comparison?.versionReview?.kind),
  );
  return new Set(
    cases.flatMap(
      (n) =>
        n.comparison?.matches
          ?.filter((m) => !['not_applicable', 'informational'].includes(m.status))
          .map((m) => m.alias) || [],
    ),
  );
}
function selectSshTargets(all) {
  sshSelected.clear();
  if (all) for (const alias of sshEligibleAliases()) sshSelected.add(alias);
  updateSshSelection();
}
function updateSshSelection() {
  const n = sshSelected.size;
  $('ssh-selection-count').textContent = `${n} de ${servers.length} seleccionados`;
  document.querySelectorAll('[data-ssh-pick]').forEach((input) => {
    input.checked = sshSelected.has(input.dataset.sshPick);
  });
  const running = triageData.jobs.some((j) => j.status === 'running');
  $('ssh-start-selection').disabled = !n || running || storageMode !== 'server';
  $('ssh-start-selection').textContent = running
    ? 'Hay una revisión en curso'
    : `Revisión ${sshReviewMode === 'full' ? 'completa' : 'parcial'} · ${n || 'selección'} servidores`;
  document.querySelectorAll('[data-ssh-pick]').forEach((input) => {
    input.disabled = !sshEligibleAliases().has(input.dataset.sshPick);
  });
}
function renderSshPicker() {
  const opened = document.querySelector('#ssh-picker-host .ssh-picker')?.open || false;
  $('ssh-picker-host').innerHTML =
    `<details class="ssh-picker" ${opened ? 'open' : ''}><summary>Revisar servidores por SSH ▾</summary><div class="ssh-picker-panel"><h2>Elige qué servidores revisar</h2><div class="field"><label for="ssh-review-mode">Tipo de revisión</label><select id="ssh-review-mode"><option value="full" ${sshReviewMode === 'full' ? 'selected' : ''}>Completa · inventario de seguridad</option><option value="partial" ${sshReviewMode === 'partial' ? 'selected' : ''}>Parcial · coincidencias y vulnerabilidades</option></select></div>${
      sshReviewMode === 'partial'
        ? `<div class="field section-space"><label for="ssh-review-case">Coincidencias que quieres revisar</label><select id="ssh-review-case"><option value="all">Todas las coincidencias guardadas</option>${triageData.history
            .filter(
              (n) =>
                !['informational', 'unknown-products', 'windows'].includes(
                  n.comparison?.versionReview?.kind,
                ) &&
                n.comparison?.matches?.some((m) => !['not_applicable', 'informational'].includes(m.status)),
            )
            .map(
              (n) =>
                `<option value="${esc(n.id)}" ${sshReviewCase === n.id ? 'selected' : ''}>${esc(n.title)}</option>`,
            )
            .join('')}</select></div>`
        : ''
    }<p class="note">${sshReviewMode === 'full' ? 'Inventario completo dentro del alcance de seguridad autorizado.' : 'Solo paquetes y servicios de las tecnologías coincidentes; no actualiza la fecha del inventario completo. Los equipos sin coincidencia quedan deshabilitados.'} Solo lectura · máximo tres a la vez · local excluido.</p><div class="tabs-row"><button id="ssh-select-all">Seleccionar todos (${sshEligibleAliases().size})</button><button id="ssh-select-none">Ninguno</button></div><div class="ssh-picker-list">${servers.map((s) => `<label><input type="checkbox" data-ssh-pick="${esc(s.name)}" ${sshSelected.has(s.name) ? 'checked' : ''}> ${esc(s.name)}</label>`).join('')}</div><p id="ssh-selection-count" role="status"></p><button class="primary" id="ssh-start-selection">Revisar selección por SSH</button><div id="ssh-job-progress" aria-live="polite"></div></div></details>`;
  $('ssh-select-all').onclick = () => selectSshTargets(true);
  $('ssh-select-none').onclick = () => selectSshTargets(false);
  $('ssh-start-selection').onclick = runSshSelection;
  $('ssh-review-mode').onchange = (e) => {
    sshReviewMode = e.target.value;
    for (const alias of sshSelected) if (!sshEligibleAliases().has(alias)) sshSelected.delete(alias);
    renderSshPicker();
  };
  if (sshReviewMode === 'partial')
    $('ssh-review-case').onchange = (e) => {
      sshReviewCase = e.target.value;
      for (const alias of sshSelected) if (!sshEligibleAliases().has(alias)) sshSelected.delete(alias);
      renderSshPicker();
    };
  updateSshProgress();
}
function openPartialReview(newsId = 'all') {
  sshReviewMode = 'partial';
  sshReviewCase = newsId;
  selectSshTargets(true);
  renderSshPicker();
  const picker = document.querySelector('#ssh-picker-host .ssh-picker');
  if (picker) picker.open = true;
}
function updateSshProgress() {
  const job = triageData.jobs.at(-1);
  $('ssh-job-progress').innerHTML =
    (job
      ? '<p class="note">Última revisión: ' +
        formatDate(job.startedAt) +
        ' · ' +
        (job.status === 'running'
          ? 'En curso'
          : job.status === 'completed'
            ? 'Terminada'
            : 'Con datos pendientes') +
        '</p>'
      : '') + '<button data-view="searches">Abrir búsquedas y resultados</button>';
  updateSshSelection();
  if (view === 'searches') updateSearchResults();
}
async function runSshSelection() {
  if (!sshSelected.size) return;
  const button = $('ssh-start-selection');
  button.disabled = true;
  button.textContent = 'Iniciando revisión…';
  try {
    const result = await workflowRequest('api/verification/start', {
      aliases: [...sshSelected],
      mode: sshReviewMode,
      ...(sshReviewMode === 'partial' && sshReviewCase !== 'all' ? { newsId: sshReviewCase } : {}),
    });
    await pullLatest();
    toast(
      `Revisión ${result.reviewType === 'partial' ? 'parcial' : 'completa'} iniciada para ${result.targets.length} servidores, en lectura.`,
    );
  } catch (e) {
    toast(e.message);
  } finally {
    updateSshProgress();
  }
}
document.addEventListener('change', (e) => {
  if (e.target.dataset.sshPick) {
    const alias = e.target.dataset.sshPick;
    if (e.target.checked) sshSelected.add(alias);
    else sshSelected.delete(alias);
    updateSshSelection();
  }
});
const sshPickerPull = pullLatest;
pullLatest = async function () {
  await sshPickerPull();
  updateSshProgress();
};
const sshPickerStorage = updateStorageLabel;
updateStorageLabel = function () {
  sshPickerStorage();
  updateSshSelection();
};
renderSshPicker();
function closeSshPickerOutside(target, picker = document.querySelector('#ssh-picker-host .ssh-picker')) {
  if (picker?.open && !picker.contains(target)) picker.open = false;
}
document.addEventListener('pointerdown', (e) => closeSshPickerOutside(e.target));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const picker = document.querySelector('#ssh-picker-host .ssh-picker');
    if (picker?.open) {
      picker.open = false;
      picker.querySelector('summary')?.focus();
    }
  }
});
let observatorioTheme = 'cyber';
function setObservatorioTheme(value) {
  observatorioTheme = value === 'classic' ? 'classic' : 'cyber';
  document.documentElement?.setAttribute('data-theme', observatorioTheme);
  const button = $('theme-toggle');
  if (button) {
    const dark = observatorioTheme === 'cyber';
    button.innerHTML =
      '<svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      (dark
        ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42"/>'
        : '<path d="M20.9 13a9 9 0 0 1-9.9-9.9A9 9 0 1 0 20.9 13Z"/>') +
      '</svg>';
    button.setAttribute('aria-pressed', String(dark));
    button.title = dark ? 'Cambiar a tema claro' : 'Cambiar a tema oscuro';
    button.setAttribute('aria-label', button.title);
  }
  try {
    localStorage.setItem('observatorio-theme', observatorioTheme);
  } catch {}
}
try {
  if (localStorage.getItem('observatorio-theme') === 'classic') observatorioTheme = 'classic';
} catch {}
setObservatorioTheme(observatorioTheme);
if ($('theme-toggle'))
  $('theme-toggle').onclick = () => setObservatorioTheme(observatorioTheme === 'cyber' ? 'classic' : 'cyber');
