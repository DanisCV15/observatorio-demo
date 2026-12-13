'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { createServer, viewScripts } = require('./preview.cjs');
// Las pruebas usan SIEMPRE el inventario de ejemplo (sintético y determinista), nunca data/inventory.js.
const { exampleFile } = require('./inventory-file.cjs');
async function main() {
  // Un error de sintaxis en un script del navegador deja la vista en blanco sin fallar ningún test.
  for (const file of [
    'app.js',
    'inventory.example.js',
    'news.js',
    'ssh-selector.js',
    'vulns.js',
    ...viewScripts,
  ])
    new vm.Script(fs.readFileSync(path.join(__dirname, file), 'utf8'), { filename: file });
  // Los scripts son clásicos y comparten ámbito global: el orden de index.html importa y debe
  // coincidir con el que sirve preview.cjs y con el que se carga abajo en el contexto simulado.
  assert.deepEqual(
    [...fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8').matchAll(/<script src="([^"]+)"/g)].map(
      (m) => m[1],
    ),
    ['inventory.js', 'app.js', 'news.js', ...viewScripts, 'ssh-selector.js', 'vulns.js'],
  );
  const nodes = new Map(),
    saved = new Map(),
    downloads = [];
  const node = (id) => {
    if (!nodes.has(id))
      nodes.set(id, {
        innerHTML: '',
        textContent: '',
        value: '',
        style: {},
        dataset: {},
        addEventListener() {},
        reportValidity() {
          return true;
        },
        setAttribute() {},
        showModal() {
          this.open = true;
        },
        close() {
          this.open = false;
        },
      });
    return nodes.get(id);
  };
  const context = vm.createContext({
    document: {
      getElementById: node,
      querySelectorAll: () => [],
      querySelector: () => node('nav'),
      addEventListener() {},
      createElement: () => ({
        click() {
          downloads.push(this.download);
        },
        remove() {},
      }),
      body: { appendChild() {} },
    },
    window: { print() {} },
    location: { protocol: 'file:' },
    localStorage: { getItem: (k) => saved.get(k) || null, setItem: (k, v) => saved.set(k, v) },
    structuredClone,
    URL,
    Blob,
    console,
    crypto: require('node:crypto').webcrypto,
    setTimeout: () => 1,
    setInterval: () => 1,
    clearTimeout() {},
    confirm: () => true,
  });
  vm.runInContext(fs.readFileSync(exampleFile, 'utf8'), context);
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8'), context);
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'news.js'), 'utf8'), context);
  for (const file of viewScripts)
    vm.runInContext(fs.readFileSync(path.join(__dirname, file), 'utf8'), context, { filename: file });
  vm.runInContext(fs.readFileSync(path.join(__dirname, 'ssh-selector.js'), 'utf8'), context);
  vm.runInContext(
    'globalThis.savedConsultations=state.consultations;state.consultations=Array.from({length:25},(_,i)=>({id:"library-"+i,title:"Consulta "+i,question:"CONTENIDO_COMPLETO_"+i,created:(i<20?"2026-11-25":"2026-12-01")+"T10:00:00Z",answer:i%2?{summary:"Respuesta "+i}:null}));consultLibraryPage=1;consultLibraryQuery="";consultLibraryStatus="all";consultLibraryMonth="all"',
    context,
  );
  let libraryHtml = vm.runInContext('renderConsultList()', context);
  assert.equal((libraryHtml.match(/data-consult-library="/g) || []).length, 10);
  assert.doesNotMatch(libraryHtml, /CONTENIDO_COMPLETO_/);
  assert.match(libraryHtml, /Página 1 de 3/);
  vm.runInContext('consultLibraryPage=3', context);
  assert.equal(
    (vm.runInContext('renderConsultList()', context).match(/data-consult-library="/g) || []).length,
    5,
  );
  vm.runInContext('consultLibraryQuery="CONTENIDO_COMPLETO_24"', context);
  assert.equal(vm.runInContext('consultLibraryRows().length', context), 1);
  assert.match(vm.runInContext('renderConsultList()', context), /Página 1 de 1/);
  vm.runInContext('consultLibraryQuery="";consultLibraryMonth="2026-12"', context);
  assert.equal(vm.runInContext('consultLibraryRows().length', context), 5);
  vm.runInContext('consultLibraryMonth="all";consultLibraryStatus="answered"', context);
  assert.equal(vm.runInContext('consultLibraryRows().length', context), 12);
  vm.runInContext(
    'consultLibraryStatus="all";consultLibraryPage=1;consultLibraryExpanded.add("library-24")',
    context,
  );
  assert.match(vm.runInContext('renderConsultList()', context), /CONTENIDO_COMPLETO_24/);
  assert.doesNotMatch(vm.runInContext('renderConsultList()', context), /CONTENIDO_COMPLETO_23/);
  vm.runInContext(
    'state.consultations=savedConsultations;consultLibraryExpanded.clear();consultLibraryPage=1;consultLibraryQuery="";consultLibraryStatus="all";consultLibraryMonth="all"',
    context,
  );
  const extensionGuide = vm.runInContext(
    'evidenceGuide({component:"Site Import",reason:"Falta versión",source:"https://support.plesk.com/example"},"DemoBD")',
    context,
  );
  assert.match(extensionGuide.steps.join(' '), /Mis extensiones/);
  assert.ok(extensionGuide.command.includes('/usr/local/psa/admin/plib/modules/*/meta.xml'));
  assert.ok(extensionGuide.command.includes('xmllint --nonet --xpath'));
  assert.ok(extensionGuide.command.includes('string(/*/version)'));
  assert.ok(!/\bsudo\b|\bplesk\s+bin|restart|apt-get|dnf|yum/.test(extensionGuide.command));
  const phpGuide = vm.runInContext(
    'evidenceGuide({component:"PHP; curl evil",reason:"Falta backport"},"DemoWeb1")',
    context,
  );
  assert.ok(!phpGuide.command.includes('curl evil'));
  assert.ok(phpGuide.command.includes('%{NAME}\\t'));
  assert.ok(phpGuide.steps.some((s) => s.includes('Configuración PHP')));
  const concreteHtml = vm.runInContext(
    'workflowCard({id:"test-case",title:"Caso",cves:[],comparison:{matches:[{alias:"DemoWeb1",status:"needs_info",packages:[],missing:["Versión de extensión"]}],missing:[]}},true)',
    context,
  );
  assert.match(concreteHtml, /<div class="missing-actions"><details/);
  assert.match(concreteHtml, /Analizar aviso con IA/);
  assert.match(concreteHtml, /data-check-servers="test-case"/);
  assert.doesNotMatch(
    concreteHtml,
    /data-specific-picker|data-verify-news|Pedir contraste o completar datos con IA/,
  );
  assert.match(
    vm.runInContext(
      'specificCapabilityHtml({alias:"DemoWeb1",sshLookup:{id:"site-import",description:"Lectura limitada"}},"task-test")',
      context,
    ),
    /data-specific-direct="task-test"/,
  );
  vm.runInContext('openServerCheckMenu("test-case")', context);
  assert.match(node('detail-body').innerHTML, /Obtener solo los datos que faltan/);
  assert.match(node('detail-body').innerHTML, /Revisar las tecnologías del caso/);
  node('detail').close();
  context.batchFixture = [
    { newsId: 'batch', alias: 'DemoWeb1', component: 'plesk-php74', capability: { id: 'php-74' } },
    { newsId: 'batch', alias: 'DemoBD', component: 'plesk-php74', capability: { id: 'php-74' } },
    { newsId: 'batch', alias: 'DemoWeb1', component: 'plesk-php80', capability: { id: 'php-80' } },
  ];
  vm.runInContext('specificGroups=groupSpecificCandidates(batchFixture);selectSpecificData(true)', context);
  assert.equal(vm.runInContext('specificGroups.length', context), 2);
  assert.equal(vm.runInContext('specificSelectedData.size', context), 2);
  assert.equal(vm.runInContext('specificSelected.size', context), 2);
  assert.match(node('specific-selection-count').textContent, /3 consultas necesarias/);
  assert.match(node('specific-data').innerHTML, /data-specific-data="1"/);
  assert.match(node('specific-servers').innerHTML, /DemoBD/);
  assert.match(node('specific-start').textContent, /2 datos en 2 servidores/);
  vm.runInContext('selectSpecificServers(false)', context);
  assert.equal(vm.runInContext('specificSelected.size', context), 0);
  assert.equal(node('specific-start').disabled, true);
  vm.runInContext(
    'selectSpecificServers(true);specificSelected.delete("DemoWeb1");updateSpecificSelection()',
    context,
  );
  assert.match(node('specific-selection-count').textContent, /1 consultas necesarias/);
  vm.runInContext('selectSpecificData(false)', context);
  assert.equal(vm.runInContext('specificSelected.size', context), 0);
  assert.equal(vm.runInContext('specificSelectedData.size', context), 0);
  assert.equal(node('specific-start').disabled, true);
  context.batchJobFixture = {
    status: 'partial',
    totalTasks: 3,
    targets: ['DemoWeb1', 'DemoBD'],
    requestedComponent: 'PHP',
    results: [
      { alias: 'DemoWeb1', component: 'plesk-php74', ok: true, found: true },
      { alias: 'DemoBD', component: 'plesk-php74', ok: false, error: 'Sin permisos' },
    ],
    newsId: 'batch',
  };
  const batchResultHtml = vm.runInContext('specificJobHtml(batchJobFixture)', context);
  assert.match(batchResultHtml, /DemoWeb1 · plesk-php74 · Dato obtenido/);
  assert.match(batchResultHtml, /DemoBD · plesk-php74 · Lectura incompleta/);
  assert.match(batchResultHtml, /2\/3 consultas/);
  context.feedbackJobs = [
    {
      id: 'saved-job',
      newsId: 'batch',
      reviewType: 'specific',
      status: 'completed',
      targets: ['DemoWeb1'],
      requestedComponent: 'plesk-php74',
      totalTasks: 1,
      results: [
        {
          alias: 'DemoWeb1',
          component: 'plesk-php74',
          ok: true,
          found: true,
          data: { version: '7.4.33' },
          checkedAt: '2026-11-25T08:00:00Z',
        },
      ],
    },
  ];
  vm.runInContext('triageData.jobs=feedbackJobs;restoreSpecificJob("batch")', context);
  assert.equal(node('specific-progress').dataset.specificJob, 'saved-job');
  assert.match(node('specific-progress').innerHTML, /Datos obtenidos: 1/);
  assert.match(node('specific-progress').innerHTML, /7.4.33/);
  assert.equal(vm.runInContext('specificDatumState(batchFixture[0]).kind', context), 'found');
  vm.runInContext(
    'feedbackJobs.push({...feedbackJobs[0],id:"new-job",status:"running",results:[]});restoreSpecificJob("batch")',
    context,
  );
  assert.equal(node('specific-progress').dataset.specificJob, 'new-job');
  assert.equal(node('specific-progress').dataset.specificRunning, 'true');
  assert.equal(vm.runInContext('specificDatumState(batchFixture[0]).kind', context), 'running');
  assert.equal(node('specific-start').disabled, true);
  vm.runInContext(
    'feedbackJobs[1].status="partial";feedbackJobs[1].results=[{alias:"DemoWeb1",component:"plesk-php74",ok:false,error:"Acceso denegado"}];restoreSpecificJob("batch")',
    context,
  );
  assert.equal(vm.runInContext('specificDatumState(batchFixture[0]).kind', context), 'failed');
  assert.match(node('specific-progress').innerHTML, /Lecturas fallidas: 1/);
  assert.match(node('specific-progress').innerHTML, /Acceso denegado/);
  assert.equal(vm.runInContext('specificDatumState(batchFixture[2]).kind', context), 'pending');
  vm.runInContext('triageData.jobs=[]', context);
  context.evidenceGuideFixture = extensionGuide;
  vm.runInContext(
    'evidenceGuideCard(evidenceGuideFixture,{id:"news-test",title:"CVE de Site Import",url:"https://support.plesk.com/example"})',
    context,
  );
  vm.runInContext('prepareEvidenceContribution([...evidenceTasks.keys()].at(-1))', context);
  assert.match(node('consult-question').value, /Servidor: DemoBD/);
  assert.match(node('consult-question').value, /pegar aquí/);
  assert.equal(node('consult-server').value, '3');
  assert.equal(
    vm.runInContext('state.consultations.length', context),
    0,
    'Preparar evidencia no envía ni guarda una consulta automáticamente',
  );
  assert.equal((node('ssh-picker-host').innerHTML.match(/data-ssh-pick=/g) || []).length, 3);
  vm.runInContext('selectSshTargets(true)', context);
  assert.equal(vm.runInContext('sshSelected.size', context), 3);
  assert.match(node('ssh-selection-count').textContent, /3 de 3/);
  vm.runInContext('selectSshTargets(false);sshSelected.add("DemoWeb1");updateSshSelection()', context);
  assert.equal(vm.runInContext('sshSelected.size', context), 1);
  vm.runInContext('sshSelected.add("DemoWeb2");updateSshSelection()', context);
  assert.equal(vm.runInContext('sshSelected.size', context), 2);
  vm.runInContext('selectSshTargets(false)', context);
  context.outsidePicker = { open: true, contains: (target) => target === 'inside' };
  vm.runInContext('closeSshPickerOutside("inside",outsidePicker)', context);
  assert.equal(context.outsidePicker.open, true);
  vm.runInContext('closeSshPickerOutside("outside",outsidePicker)', context);
  assert.equal(context.outsidePicker.open, false);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(vm.runInContext('servers.length', context), 3);
  assert.equal(vm.runInContext('state.sources.length', context), 14);
  assert.equal(vm.runInContext('state.analyses.length', context), 3);
  assert.equal(vm.runInContext('state.sources.filter(s=>s.checked==="2026-11-20").length', context), 5);
  for (const v of ['overview', 'servers', 'sources', 'consult', 'searches', 'reports']) {
    vm.runInContext('view=' + JSON.stringify(v) + ';render()', context);
    assert.ok(node('content').innerHTML.length > 100);
  }
  // Las vistas retiradas «Noticias contrastadas» (alerts) y «Noticias y seguimiento» (history) ya no
  // existen; sus enlaces guardados (#alerts, #history) abren Prioridades (lo prueba e2e/run.cjs).
  for (const v of ['alerts', 'history'])
    assert.equal(vm.runInContext('viewRegistry.has(' + JSON.stringify(v) + ')', context), false, v);
  assert.equal(
    vm.runInContext('JSON.stringify(retiredViews)', context),
    '{"alerts":"prioridades","history":"prioridades"}',
  );
  assert.match(node('ssh-picker-host').innerHTML, /Completa · inventario de seguridad/);
  assert.match(node('ssh-picker-host').innerHTML, /Parcial · coincidencias/);
  vm.runInContext(
    'triageData.history=[{id:"partial-case",title:"NGINX",comparison:{matches:[{alias:"DemoWeb1",products:["NGINX"]}]}}];openPartialReview("partial-case")',
    context,
  );
  assert.equal(vm.runInContext('sshReviewMode', context), 'partial');
  assert.equal(vm.runInContext('sshSelected.size', context), 1);
  assert.equal(vm.runInContext('sshSelected.has("DemoWeb1")', context), true);
  assert.match(node('ssh-picker-host').innerHTML, /no actualiza la fecha del inventario completo/);
  vm.runInContext(
    'sshReviewMode="full";sshReviewCase="all";selectSshTargets(false);renderSshPicker()',
    context,
  );
  vm.runInContext('view="servers";render();query="DemoWeb2";updateRows()', context);
  assert.match(node('results').innerHTML, /1 de 3/);
  vm.runInContext('query="";osFilter="Ubuntu";updateRows()', context);
  assert.match(node('results').innerHTML, /1 de 3/);
  vm.runInContext('osFilter="";columnsAll=true;updateRows()', context);
  assert.match(node('results').innerHTML, /Contenedores/);
  assert.match(node('results').innerHTML, /Paquetes/);
  vm.runInContext('showDetail(2)', context);
  assert.match(node('detail-body').innerHTML, /toda la información/);
  assert.match(node('detail-body').innerHTML, /Copias y recuperación/);
  assert.equal(node('detail-title').textContent, 'DemoWeb2');
  const response = {
    consultationId: 'q1',
    answer: {
      summary: 'Resumen <script> sin ejecutar',
      checked: '2026-11-20',
      technical: 'Detalles',
      sources: [{ label: 'Referencia', url: 'https://example.org/advisory' }],
    },
  };
  context.answerInput = response;
  assert.equal(vm.runInContext('validateAnswer(answerInput,"q1").sources.length', context), 1);
  assert.throws(() => vm.runInContext('validateAnswer(answerInput,"otro")', context));
  response.answer.sources[0].url = 'javascript:alert(1)';
  assert.throws(() => vm.runInContext('validateAnswer(answerInput,"q1")', context));
  assert.equal(vm.runInContext('safeUrl("javascript:alert(1)")', context), '');
  assert.equal(vm.runInContext('safeUrl("https://user:password@example.org")', context), '');
  assert.match(vm.runInContext('paragraph("<img src=x onerror=alert(1)>")', context), /&lt;img/);
  vm.runInContext('view="sources";render()', context);
  node('source-urls').value = Array.from(
    { length: 200 },
    (_, i) => 'https://source-' + i + '.example/security',
  )
    .concat(['https://source-1.example/security/', 'javascript:bad'])
    .join('\n');
  node('source-new-type').value = 'Por clasificar';
  node('source-topics').value = 'General';
  node('source-priority').value = 'Normal';
  await vm.runInContext('addSources({preventDefault(){}})', context);
  assert.equal(vm.runInContext('state.sources.length', context), 214);
  assert.ok(saved.get('observatorio-v2'));
  assert.match(node('source-results').innerHTML, /Página 1 de 6/);
  vm.runInContext('view="consult";render()', context);
  node('consult-title').value = 'Prueba de CVE';
  node('consult-question').value = '¿Existe parche?';
  node('consult-links').value = 'https://example.org/advisory';
  node('consult-server').value = '2';
  await vm.runInContext('submitConnected({preventDefault(){}},false)', context);
  assert.equal(vm.runInContext('state.consultations.length', context), 1);
  assert.equal(vm.runInContext('String(state.consultations[0].serverId)', context), '2');
  // El texto para el chat lo prepara el servidor, seudonimizado (check-seudonimos.cjs): sin
  // servidor no hay texto, y el navegador ya no vuelca la ficha del servidor.
  await assert.rejects(
    vm.runInContext('queryPrompt(state.consultations[0])', context),
    /se anonimiza/,
  );
  assert.doesNotMatch(fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8'), /Activo seleccionado/);
  vm.runInContext('download("json");download("csv");download("md")', context);
  assert.equal(downloads.length, 3);
  assert.equal((vm.runInContext('markdown(servers)', context).match(/^## /gm) || []).length, 3);
  assert.throws(() => vm.runInContext('normalizeState({schema:99})', context));
  vm.runInContext(
    'globalThis.savedLookupJobs=triageData.jobs;triageData.jobs=[];specificCandidates=[{newsId:"unit",alias:"DemoWeb1",component:"Site Import",capability:{id:"site-import"},lastLookup:{status:"found",checkedAt:"2026-11-25T08:00:00Z"},reason:"Falta errata del proveedor"},{newsId:"unit",alias:"DemoBD",component:"Site Import",capability:{id:"site-import"},reason:"Falta versión"}];specificRepeatObtained=false;specificAvailableSignature="";refreshSpecificAvailable(true)',
    context,
  );
  assert.equal(vm.runInContext('specificGroups.length', context), 1);
  assert.equal(vm.runInContext('specificGroups[0].aliases.join(",")', context), 'DemoBD');
  assert.match(node('specific-obtained').innerHTML, /DemoWeb1/);
  assert.match(node('specific-obtained').innerHTML, /Falta errata del proveedor/);
  assert.doesNotMatch(node('specific-data').innerHTML, /Dato obtenido: 1/);
  vm.runInContext('specificRepeatObtained=true;refreshSpecificAvailable(true)', context);
  assert.equal(vm.runInContext('specificGroups[0].aliases.length', context), 2);
  assert.match(node('specific-data-legend').textContent, /repetición opcional/);
  vm.runInContext(
    'specificRepeatObtained=false;specificCandidates[1].lastLookup={status:"found"};refreshSpecificAvailable(true)',
    context,
  );
  assert.equal(vm.runInContext('specificGroups.length', context), 0);
  assert.match(node('specific-data').innerHTML, /No quedan datos por buscar/);
  assert.equal(node('specific-start').disabled, true);
  vm.runInContext(
    'triageData.jobs=savedLookupJobs;specificCandidates=[];specificGroups=[];specificSelectedData.clear();specificSelected.clear();specificRepeatObtained=false;specificPickerCase=null;specificAvailableSignature=""',
    context,
  );
  context.instructionRows = [
    {
      alias: 'afp',
      checks: [
        { component: 'Linux', reason: 'Falta configuración exacta', source: 'https://example.org/security' },
      ],
    },
    {
      alias: 'DemoBD',
      checks: [
        { component: 'Linux', reason: 'Falta configuración exacta', source: 'https://example.org/security' },
      ],
    },
    {
      alias: 'DemoSrv7',
      checks: [
        { component: 'Linux', reason: 'Falta configuración exacta.', source: 'https://example.org/security' },
      ],
    },
  ];
  assert.equal(vm.runInContext('groupEvidenceGuides(instructionRows).length', context), 2);
  assert.equal(vm.runInContext('groupEvidenceGuides(instructionRows)[0].members.length', context), 2);
  context.baseInstruction = vm.runInContext('evidenceGuide(instructionRows[0].checks[0],"afp")', context);
  context.changedInstruction = { ...context.baseInstruction, alias: 'DemoBD' };
  assert.equal(
    vm.runInContext('evidenceInstructionKey(baseInstruction)', context),
    vm.runInContext('evidenceInstructionKey(changedInstruction)', context),
  );
  for (const field of ['reason', 'command', 'expected', 'fallback', 'source']) {
    context.changedInstruction = {
      ...context.baseInstruction,
      [field]: context.baseInstruction[field] + ' ',
    };
    assert.notEqual(
      vm.runInContext('evidenceInstructionKey(baseInstruction)', context),
      vm.runInContext('evidenceInstructionKey(changedInstruction)', context),
      field + ' conserva diferencias mínimas',
    );
  }
  context.changedInstruction = {
    ...context.baseInstruction,
    steps: [...context.baseInstruction.steps, 'Paso adicional'],
  };
  assert.notEqual(
    vm.runInContext('evidenceInstructionKey(baseInstruction)', context),
    vm.runInContext('evidenceInstructionKey(changedInstruction)', context),
  );
  const groupedHelp = vm.runInContext(
    'renderGroupedEvidence(instructionRows,{id:"unit-instructions",title:"Requisito Linux",url:"https://example.org/security"})',
    context,
  );
  assert.equal((groupedHelp.match(/class="evidence-guide"/g) || []).length, 2);
  assert.match(groupedHelp, /Instrucciones comunes · 2 servidores/);
  assert.match(groupedHelp, /DemoSrv7/);
  const groupedKey = vm.runInContext(
    '[...evidenceTasks].find(([,t])=>t.news.id==="unit-instructions"&&t.members.length===2)[0]',
    context,
  );
  node('evidence-target-' + groupedKey).value = 'DemoBD';
  context.groupedKey = groupedKey;
  const beforeGroupedContribution = vm.runInContext('state.consultations.length', context);
  vm.runInContext('prepareEvidenceContribution(groupedKey)', context);
  assert.match(node('consult-question').value, /Servidor: DemoBD/);
  assert.equal(vm.runInContext('state.consultations.length', context), beforeGroupedContribution);
  context.serverDirectoryFixture = Array.from({ length: 100 }, (_, i) => 'Cloud' + (100 - i));
  const directoryHtml = vm.runInContext('renderEvidenceServers(serverDirectoryFixture)', context);
  assert.equal((directoryHtml.match(/class="pill"/g) || []).length, 8);
  assert.equal((directoryHtml.match(/data-evidence-server-name=/g) || []).length, 100);
  assert.match(directoryHtml, /\+92 más · Ver todos/);
  assert.match(directoryHtml, /Ocultar lista completa/);
  assert.match(directoryHtml, /data-evidence-server-search/);
  assert.ok(
    directoryHtml.indexOf('data-evidence-server-name="Cloud2"') <
      directoryHtml.indexOf('data-evidence-server-name="Cloud10"'),
  );
  assert.doesNotMatch(
    vm.runInContext('renderEvidenceServers(serverDirectoryFixture.slice(0,8))', context),
    /evidence-server-more|data-evidence-server-search/,
  );
  assert.equal(vm.runInContext('evidenceServerMatches("ÁgamFec","agam")', context), true);
  assert.equal(vm.runInContext('evidenceServerMatches("Cloud10","DemoSrv9")', context), false);
  assert.match(
    vm.runInContext('renderEvidenceServers(["<script>",...serverDirectoryFixture])', context),
    /&lt;script&gt;/,
  );
  assert.doesNotMatch(
    vm.runInContext('renderEvidenceServers(["<script>",...serverDirectoryFixture])', context),
    /<script>/,
  );
  vm.runInContext(
    'globalThis.followUpJobs=triageData.jobs;triageData.jobs=[{id:"follow-test",newsId:"follow-case",reviewType:"specific",status:"partial",totalTasks:3,targets:["DemoWeb1","DemoBD"],results:[{alias:"DemoWeb1",component:"PHP",ok:true,found:true},{alias:"DemoBD",component:"PHP",ok:false}],specificLookup:{byAlias:{DemoWeb1:[{component:"PHP"},{component:"Ruby"}],DemoBD:[{component:"PHP"}]}}}];globalThis.followCase={id:"follow-case",comparison:{status:"match"}}',
    context,
  );
  assert.match(vm.runInContext('caseProgressBadge(followCase)', context), /Datos recogidos · falta criterio/);
  assert.match(vm.runInContext('caseNextStepHtml(followCase)', context), /Analizar el aviso con IA/);
  assert.match(vm.runInContext('caseNextStepHtml(followCase)', context), /1 lectura\(s\) fallida/);
  assert.doesNotMatch(vm.runInContext('caseProgressBadge(followCase)', context), /Solucionada/);
  assert.equal(vm.runInContext('specificUncompleted(triageData.jobs[0]).length', context), 1);
  assert.match(vm.runInContext('specificJobHtml(triageData.jobs[0])', context), /lookup-search-results/);
  assert.match(vm.runInContext('specificJobHtml(triageData.jobs[0])', context), /Ruby · Sin completar/);
  assert.match(
    vm.runInContext('specificResultExplanation({ok:false},triageData.jobs[0]).reason', context),
    /no conservó una causa técnica precisa/,
  );
  assert.match(
    vm.runInContext(
      'specificResultExplanation({ok:true,found:false,data:{status:"parser_missing"}},{}).reason',
      context,
    ),
    /xmllint/,
  );
  assert.match(
    vm.runInContext(
      'specificResultExplanation({ok:true,found:false,data:{status:"not_visible"}},{}).nextStep',
      context,
    ),
    /no usar sudo/,
  );
  vm.runInContext('triageData.jobs[0].status="interrupted"', context);
  assert.match(vm.runInContext('specificPendingReason(triageData.jobs[0])', context), /se interrumpió/);
  vm.runInContext('triageData.jobs=followUpJobs', context);
  const sidebarMarkup = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  // Búsquedas y resultados (lecturas SSH) y Consultas con IA son entradas separadas del menú.
  // «Vistas anteriores» (alerts, history) ya no existe.
  assert.match(sidebarMarkup, /data-view="searches"><b>[^<]*<\/b>Búsquedas y resultados/);
  assert.match(sidebarMarkup, /data-view="consult"><b>[^<]*<\/b>Consultas con IA/);
  assert.doesNotMatch(sidebarMarkup, /id="consult-nav-group"/);
  assert.doesNotMatch(sidebarMarkup, /id="history-nav-group"|Vistas anteriores|data-view="(alerts|history)"/);
  assert.doesNotMatch(sidebarMarkup, /Histórico <span/);
  vm.runInContext(
    'globalThis.jobsBeforeSearchPage=triageData.jobs;triageData.jobs=Array.from({length:25},(_,i)=>({id:"search-test-"+i,reviewType:i%2?"partial":"specific",newsId:null,status:i%2?"completed":"partial",targets:["DemoWeb1"],results:[],started:"",startedAt:"2026-11-25T08:00:00Z"}));view="searches";render()',
    context,
  );
  assert.match(node('content').innerHTML, /Búsquedas y resultados/);
  assert.equal((node('search-results-list').innerHTML.match(/class="search-job-card"/g) || []).length, 10);
  assert.match(node('search-results-list').innerHTML, /Página 1 de 3/);
  assert.doesNotMatch(node('content').innerHTML, /data-consult-tab/);
  vm.runInContext('searchResultsType="partial";updateSearchResults()', context);
  assert.equal(vm.runInContext('searchResultRows().every(j=>j.reviewType==="partial")', context), true);
  vm.runInContext('searchResultsType="all";searchResultsStatus="pending";updateSearchResults()', context);
  assert.equal(vm.runInContext('searchResultRows().every(j=>j.status==="partial")', context), true);
  vm.runInContext('searchResultsStatus="all";searchResultsQuery="DemoWeb1";updateSearchResults()', context);
  assert.equal(vm.runInContext('searchResultRows().length', context), 25);
  vm.runInContext(
    'triageData.jobs=jobsBeforeSearchPage;searchResultsQuery="";searchResultsStatus="all";searchResultsType="all";searchResultsPage=1',
    context,
  );
  context.uniformResult = {
    reviewType: 'partial',
    status: 'completed',
    targets: ['DemoWeb1'],
    results: [{ alias: 'DemoWeb1', ok: true, changes: [{ package: 'php', previous: '1', current: '2' }] }],
    newsId: 'uniform-case',
  };
  const completedPartial = vm.runInContext('generalJobResultsHtml(uniformResult)', context);
  assert.match(completedPartial, /class="notice section-space"/);
  assert.match(completedPartial, /class="lookup-statuses"/);
  assert.match(completedPartial, /class="lookup-search-results"/);
  assert.match(completedPartial, /Lecturas por servidor/);
  assert.match(completedPartial, /Lectura completada/);
  assert.match(completedPartial, /previous/);
  vm.runInContext('uniformResult.reviewType="full";uniformResult.newsId=null', context);
  const fullResult = vm.runInContext('generalJobResultsHtml(uniformResult)', context);
  assert.match(fullResult, /lookup-search-results/);
  assert.doesNotMatch(fullResult, /data-version-details="null"/);
  vm.runInContext(
    'globalThis.oldRelationData=triageData;triageData={history:[{id:"possible-case",title:"Palo Alto Linux",firstSeen:"2026-11-25T08:00:00Z",comparison:{association:"possible",status:"possible_relation",matches:[],missing:["Validar producto y distribución"]}}],items:[],jobs:[]}',
    context,
  );
  const possibleCard = vm.runInContext(
    'workflowCard(triageData.history[0],true,{showSshProgress:false})',
    context,
  );
  assert.doesNotMatch(possibleCard, /data-check-servers|Relación respaldada con/);
  assert.match(possibleCard, /Pendiente de validar alcance/);
  vm.runInContext('triageData=oldRelationData', context);
  console.log(
    'OK interfaz: 3 activos de ejemplo, 6 vistas, inventario ampliado, 214 fuentes, filtros, paginación, consulta y exportaciones.',
  );
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-check-'));
  const file = path.join(dir, 'state.json');
  const server = createServer(file, { inventoryFile: exampleFile });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + server.address().port;
  try {
    for (const route of ['/', '/app.js', '/inventory.js', '/app.css'])
      assert.equal((await fetch(base + route)).status, 200);
    for (const file of viewScripts) {
      const r = await fetch(base + '/' + file);
      assert.equal(r.status, 200, file);
      assert.equal(r.headers.get('content-type'), 'text/javascript; charset=utf-8');
      assert.equal(await r.text(), fs.readFileSync(path.join(__dirname, file), 'utf8'));
    }
    assert.equal((await fetch(base + '/views/')).status, 404);
    assert.equal((await fetch(base + '/views/../preview.cjs')).status, 404);
    assert.equal(await (await fetch(base + '/inventory.js')).text(), fs.readFileSync(exampleFile, 'utf8'));
    assert.equal((await fetch(base + '/credenciales.txt')).status, 404);
    assert.equal((await fetch(base + '/data/state.json')).status, 404);
    assert.equal((await fetch(base + '/api/state')).status, 200);
    const state = JSON.parse(vm.runInContext('JSON.stringify(state)', context));
    const payload = JSON.stringify({ revision: 0, state });
    assert.equal(
      (
        await fetch(base + '/api/state', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: payload,
        })
      ).status,
      403,
    );
    assert.equal(
      (
        await fetch(base + '/api/state', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Observatorio': 'local',
            Origin: 'https://evil.example',
          },
          body: payload,
        })
      ).status,
      403,
    );
    const headers = { 'Content-Type': 'application/json', 'X-Observatorio': 'local' };
    assert.equal((await fetch(base + '/api/state', { method: 'POST', headers, body: payload })).status, 200);
    assert.equal((await fetch(base + '/api/state', { method: 'POST', headers, body: payload })).status, 409);
    const stored = await (await fetch(base + '/api/state')).json();
    assert.equal(stored.revision, 1);
    assert.equal(stored.state.sources.length, 214);
    assert.equal(stored.state.consultations[0].title, 'Prueba de CVE');
    assert.equal(
      (await fetch(base + '/api/state', { method: 'POST', headers, body: 'not json' })).status,
      400,
    );
    // Dormir, despertar y renovar avisos (dormidos.cjs).
    fs.mkdirSync(path.join(dir, 'osv'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'osv', 'result.json'),
      JSON.stringify({
        findings: [
          {
            key: 'viejo|eol',
            alias: 'viejo',
            type: 'eol',
            os: 'CentOS Linux 7 (Core)',
            cves: [],
            kev: [],
            fixAvailable: false,
            priority: 'crítica',
            score: 95,
            confirmation: { status: 'confirmed', reason: 'Sin soporte.' },
          },
        ],
        coverage: [],
        counts: {},
      }),
    );
    const sleepPost = async (route, body) => {
      const r = await fetch(base + '/api/dormidos/' + route, { method: 'POST', headers, body: JSON.stringify(body) });
      return { status: r.status, body: await r.json() };
    };
    let r = await sleepPost('dormir', { key: 'viejo|eol', reason: 'CentOS 7 necesario', days: 30, noMigration: true });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.snapshot.priority, 'crítica');
    assert.equal(r.body.alias, 'viejo');
    assert.equal(r.body.title, 'Sistema operativo sin soporte');
    let casos = await (await fetch(base + '/api/casos')).json();
    assert.deepEqual(casos.dormidos.map((d) => d.key), ['viejo|eol']);
    assert.equal(casos.cases.find((c) => c.id === 'osv:eol').state, 'dormant');
    assert.equal((await sleepPost('dormir', { key: 'viejo|eol', reason: 'otra' })).status, 409);
    assert.equal((await sleepPost('dormir', { key: 'otro|eol', reason: 'x' })).status, 404);
    assert.equal((await sleepPost('renovar', { key: 'viejo|eol', days: 366 })).status, 200);
    assert.equal((await sleepPost('despertar', { key: 'viejo|eol' })).status, 200);
    assert.equal((await sleepPost('despertar', { key: 'viejo|eol' })).status, 409);
    assert.equal((await sleepPost('renovar', { key: 'viejo|eol' })).status, 409);
    assert.equal((await sleepPost('dormir', { key: 'viejo|eol', reason: ' ' })).status, 400);
    assert.equal((await sleepPost('dormir', { key: 'viejo|eol', reason: 'x', days: 400 })).status, 400);
    casos = await (await fetch(base + '/api/casos')).json();
    assert.equal(casos.cases.find((c) => c.id === 'osv:eol').state, 'confirmed');
    assert.equal((await fetch(base + '/api/dormidos/dormir')).status, 405);

    fs.writeFileSync(file, 'corrupt');
    assert.equal((await fetch(base + '/api/state')).status, 500);
    assert.equal((await fetch(base + '/api/state', { method: 'POST', headers, body: payload })).status, 500);
    console.log(
      'OK servidor: archivos permitidos, guardado local, lectura, conflictos, formato, origen y protección de datos no publicados.',
    );
  } finally {
    await new Promise((resolve) => server.close(resolve));
    if (fs.existsSync(file)) fs.unlinkSync(file);
    if (fs.existsSync(file + '.tmp')) fs.unlinkSync(file + '.tmp');
    fs.rmSync(path.join(dir, 'osv'), { recursive: true, force: true });
    fs.rmSync(path.join(dir, 'dormidos.json'), { force: true });
    fs.rmdirSync(dir);
  }
  checkTrackedIps();
}
// Ningún archivo versionado debe contener IPs reales de servidores (un `git add .` las publicaría).
// Criterio: se revisa TODA cadena con forma IPv4 (cuatro números 0-255 separados por puntos, no pegada a
// letras, dígitos ni puntos) en cada archivo versionado o publicable (`git ls-files -co --exclude-standard`:
// versionados más los nuevos que no ignora .gitignore), sin depender de claves como `ip` o `HostName`,
// porque una IP real puede aparecer en texto libre. Se permiten:
//  - direcciones no enrutables o reservadas: 0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.168/16,
//    los rangos de documentación 192.0.2/24, 198.51.100/24 y 203.0.113/24, 224/4 y superiores (incluye
//    255.x y máscaras como 255.255.255.0);
//  - resolutores públicos conocidos usados como ejemplo (1.1.1.1, 8.8.8.8);
//  - números de versión con cuatro segmentos: cPanel/WHM (11.N.N.N) y Plesk (18.0.N.N), que aparecen en
//    advisory-catalog.cjs y sus pruebas. Si un servidor real cayera en esos rangos, habría que afinar aquí.
// inventory.js de la raíz solo se revisa si sigue versionado: sin versionar lo excluye `/inventory.js` en .gitignore.
function checkTrackedIps() {
  const { execFileSync } = require('node:child_process');
  let tracked;
  try {
    tracked = execFileSync('git', ['ls-files', '-z', '-co', '--exclude-standard'], {
      cwd: __dirname,
      encoding: 'utf8',
    })
      .split('\0')
      .filter(Boolean);
  } catch {
    console.log('AVISO IPs: git no disponible; se omite la revisión de archivos versionados.');
    return;
  }
  const allowed = ([a, b, c]) =>
    a === 0 ||
    a === 10 ||
    a === 127 ||
    a >= 224 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a === 11 ||
    (a === 18 && b === 0);
  const known = new Set(['1.1.1.1', '8.8.8.8']);
  const shape = /(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])/g;
  const found = [];
  for (const name of tracked) {
    let text;
    try {
      text = fs.readFileSync(path.join(__dirname, name), 'utf8');
    } catch {
      continue; // borrado del árbol de trabajo pero aún en el índice
    }
    text.split('\n').forEach((line, i) => {
      for (const m of line.matchAll(shape)) {
        const octets = m.slice(1, 5).map(Number);
        if (octets.some((o) => o > 255) || allowed(octets) || known.has(m[0])) continue;
        // No se imprime la IP completa: el informe de la prueba no debe repetir el dato sensible.
        found.push(`${name}:${i + 1} (${octets[0]}.${octets[1]}.x.x)`);
      }
    });
  }
  assert.equal(
    found.length,
    0,
    `${found.length} IPs no permitidas en archivos versionados:\n` +
      found.slice(0, 20).join('\n') +
      (found.length > 20 ? '\n…' : ''),
  );
  console.log(`OK IPs: ${tracked.length} archivos versionados sin direcciones IPv4 reales.`);
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
