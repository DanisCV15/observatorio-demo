'use strict';
// Seudónimos hacia la IA y modo api (API de Claude simulada: ninguna llamada real, ningún gasto).
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { createStore } = require('./state.cjs');
const { createBridge } = require('./bridge.cjs');
const {
  anonymizeText,
  restoreValue,
  createDictionary,
  inventoryEntries,
  consultationBrief,
  consultationPrompt,
  domainOf,
} = require('./seudonimos.cjs');

const servers = [
  {
    id: 3,
    name: 'PanaderiaLuna',
    os: 'AlmaLinux 9.4',
    access: 'SSH de solo lectura · inventario_ro',
    evidence: 'Revisado con el cliente Luna en su oficina',
    inventory: {
      system: { hostname: 'srv1.panaderialuna.es', kernelEnEjecucion: '5.14.0-427.13.1.el9_4.x86_64' },
      network: {
        ip: '203.0.113.10',
        escuchas: [{ protocol: 'tcp', port: 443, scope: 'public', local: '203.0.113.10:443' }],
      },
      packages: [{ name: 'openssl', version: '1:3.0.7-27.el9' }],
      services: { activos: [{ unit: 'nginx.service' }] },
    },
  },
  { id: 7, name: 'cloud12-reina', os: 'Ubuntu 24.04', inventory: { network: { ip: '198.51.100.7' } } },
];
const assets = [
  { alias: 'PanaderiaLuna', ip: '203.0.113.10', hostname: 'srv1.panaderialuna.es', account: 'inventario_ro' },
  { alias: 'cloud12-reina', ip: '198.51.100.7', hostname: 'cloud12.example.net', account: 'inventario_ro' },
  { alias: 'SoloSeguridad', ip: '192.0.2.44', hostname: 'solo.cliente-sin-ficha.com', account: 'otro_usuario' },
];
const secrets = [
  'PanaderiaLuna',
  'panaderialuna',
  '203.0.113.10',
  'cloud12-reina',
  '198.51.100.7',
  'inventario_ro',
  'SoloSeguridad',
  '192.0.2.44',
  'cliente-sin-ficha',
  'otro_usuario',
  '10.0.5.20',
  'Revisado con el cliente',
];
const leaks = (text) => secrets.filter((s) => text.toLowerCase().includes(s.toLowerCase()));

// 1. Diccionario y texto libre.
assert.equal(domainOf('srv1.panaderialuna.es'), 'panaderialuna.es');
assert.equal(domainOf('a.b.example.com.es'), 'example.com.es');
const dict = createDictionary(inventoryEntries(assets, servers));
const text =
  'Revisa panaderialuna y cloud12-reina (198.51.100.7, ssh inventario_ro@srv1.panaderialuna.es, ' +
  'web https://www.panaderialuna.es/tienda), la IP interna 10.0.5.20 y SoloSeguridad. ' +
  'Fuente: https://access.redhat.com/errata/RHSA-2026:1234 openssl 1:3.0.7-27.el9';
const masked = anonymizeText(text, dict);
assert.deepEqual(leaks(masked), [], 'Ningún dato del inventario sale en claro: ' + masked);
assert.match(masked, /SRV03\b/);
assert.match(masked, /SRV07-IP/);
assert.match(masked, /IP-PRIVADA/);
assert.match(masked, /https:\/\/access\.redhat\.com\/errata\/RHSA-2026:1234/, 'Las fuentes públicas no se tocan');
assert.match(masked, /SRV08\b/, 'Servidor sin ficha: id siguiente al mayor');
const back = restoreValue({ a: [masked], b: 'SRV03 y SRV99' }, dict);
assert.match(back.a[0], /PanaderiaLuna y cloud12-reina/);
assert.equal(back.b, 'PanaderiaLuna y SRV99', 'Un seudónimo desconocido se deja tal cual');

// Saltos de línea, tabuladores, IPv6 con puerto y alias cortos (revisión de seguridad).
{
  const assets2 = [
    { alias: 'BT', ip: '[2001:db8::12]:22', hostname: 'web.acme.es' },
    { alias: 'AcmeWeb', ip: '192.0.2.85:2222', hostname: 'srv.acme.es' },
  ];
  const d2 = createDictionary(inventoryEntries(assets2, []));
  assert.ok(d2.forward.has('2001:db8::12'), 'IPv6 sin recortar');
  assert.ok(d2.forward.has('192.0.2.85'), 'IPv4 sin puerto');
  const b2 = consultationBrief(
    {
      consultations: [
        { id: 'c2', title: 'x', question: 'Revisar:\nAcmeWeb y\n192.0.2.85\tweb.acme.es, BT y 2001:db8::12' },
      ],
    },
    'c2',
    { assets: assets2, servers: [] },
  );
  const q2 = b2.brief.consultation.question;
  for (const v of ['AcmeWeb', '192.0.2.85', 'acme.es', 'BT ', '2001:db8::12'])
    assert.ok(!q2.includes(v), v + ' no debe salir: ' + JSON.stringify(q2));
}

// 2. Datos de la consulta: lista blanca de la ficha y seudónimos en todo el texto.
const state = {
  consultations: [
    {
      id: 'consulta-1',
      title: 'Revisar seguridad de PanaderiaLuna',
      question: '¿Afecta a panaderialuna? Mira 203.0.113.10',
      urls: ['https://access.redhat.com/x'],
      serverId: 3,
      newsId: 'n1',
    },
  ],
  news: [
    {
      id: 'n1',
      title: 'OpenSSL',
      url: 'https://openssl.org/news',
      comparison: { matches: [{ alias: 'PanaderiaLuna' }, { alias: 'cloud12-reina' }] },
    },
  ],
};
const { brief, json } = consultationBrief(state, 'consulta-1', { assets, servers });
assert.deepEqual(leaks(json), [], 'El informe no lleva datos identificativos: ' + json);
assert.equal(brief.consultation.id, 'consulta-1');
assert.equal(brief.news.id, 'n1');
assert.equal(brief.server.servidor, 'SRV03');
assert.deepEqual(brief.server.paquetes, [{ name: 'openssl', version: '1:3.0.7-27.el9' }]);
assert.deepEqual(brief.server.puertos, [{ protocolo: 'tcp', puerto: 443, ambito: 'public' }]);
for (const k of ['name', 'access', 'evidence', 'inventory', 'hostname', 'ip'])
  assert.ok(!(k in brief.server), 'La ficha no incluye ' + k);
const prompt = consultationPrompt(state, 'consulta-1', { assets, servers });
assert.deepEqual(leaks(prompt), [], 'El texto para copiar va anonimizado');
assert.match(prompt, /"consultationId": "consulta-1"/);

// 3. Modo api con la API simulada.
(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-seud-')),
    store = createStore(path.join(dir, 'state.json'));
  try {
    store.update((s) => {
      s.news = [];
      s.consultations = [
        {
          id: 'consulta-api',
          title: 'Revisar PanaderiaLuna',
          question: '¿Está afectado PanaderiaLuna (203.0.113.10)?',
          urls: [],
          created: '2026-12-02',
          serverId: 3,
          answer: null,
        },
      ];
    });
    const requests = [];
    const answer = {
      consultationId: 'consulta-api',
      answer: {
        summary: 'SRV03 tiene openssl corregido.',
        technical: 'Versión 1:3.0.7-27.el9 en SRV03-IP; SRV03-HOST no se envió.',
        checked: '2026-12-02',
        sources: [
          { label: 'Red Hat', url: 'https://access.redhat.com/errata/RHSA-2026:1234' },
          { label: 'Inventada', url: 'https://example.org/no-buscada' },
        ],
      },
    };
    const responses = [
      {
        stop_reason: 'pause_turn',
        content: [
          { type: 'server_tool_use', id: 'srvtoolu_1', name: 'web_search', input: { query: 'openssl' } },
          {
            type: 'web_search_tool_result',
            tool_use_id: 'srvtoolu_1',
            content: [{ type: 'web_search_result', url: 'https://access.redhat.com/errata/RHSA-2026:1234' }],
          },
        ],
        usage: { input_tokens: 100, output_tokens: 10, server_tool_use: { web_search_requests: 1 } },
      },
      {
        stop_reason: 'end_turn',
        model: 'claude-opus-5-5',
        content: [{ type: 'text', text: '```json\n' + JSON.stringify(answer) + '\n```' }],
        usage: { input_tokens: 200, output_tokens: 50 },
      },
    ];
    const fetchImpl = async (url, init) => {
      requests.push({ url, init });
      return { ok: true, status: 200, json: async () => responses.shift() };
    };
    const bridge = createBridge(store, {
      ai: { mode: 'api', api: { maxSearches: 3 } },
      fetchImpl,
      assets: () => assets,
      servers: () => servers,
    });
    const status = await bridge.status();
    assert.equal(status.available, false, 'Sin clave no se envía');
    assert.match(status.account, /Falta la clave/);
    await assert.rejects(bridge.send('consulta-api'), /Falta la clave/);
    assert.equal(requests.length, 0);

    const keyFile = path.join(dir, 'claude-api-key');
    fs.writeFileSync(keyFile, 'sk-ant-api03-' + 'x'.repeat(40) + '\n', { mode: 0o600 });
    assert.equal((await bridge.status()).available, true);
    const delivery = await bridge.send('consulta-api');
    assert.equal(delivery.via, 'api');
    assert.equal((await bridge.send('consulta-api')).alreadySent, true, 'Envío idempotente');
    await bridge.settled();

    assert.equal(requests.length, 2, 'pause_turn se reanuda');
    const first = JSON.parse(requests[0].init.body),
      second = JSON.parse(requests[1].init.body);
    assert.equal(requests[0].url, 'https://api.anthropic.com/v1/messages');
    assert.equal(requests[0].init.headers['anthropic-version'], '2026-10-21');
    assert.equal(first.model, 'claude-opus-5-5');
    assert.deepEqual(first.tools[0], { type: 'web_search_20260209', name: 'web_search', max_uses: 3 });
    assert.equal(second.messages.length, 2);
    assert.equal(second.messages[1].role, 'assistant');
    for (const r of requests)
      assert.deepEqual(leaks(r.init.body), [], 'A la API solo llegan seudónimos');

    const q = store.read().state.consultations[0];
    assert.ok(q.answer, 'Respuesta incorporada: ' + JSON.stringify(q.delivery));
    assert.equal(q.answer.summary, 'PanaderiaLuna tiene openssl corregido.', 'Nombres restaurados');
    assert.match(q.answer.technical, /203\.0\.113\.10; SRV03-HOST no se envió/, 'Solo se restaura lo enviado');
    assert.match(q.answer.provenance, /API de Claude/);
    assert.equal(q.answer.sources[0].label, 'Red Hat');
    assert.match(q.answer.sources[1].label, /no consultada en la búsqueda/);
    assert.equal(q.delivery.status, 'answered');

    // El diccionario guardado manda: aunque el inventario cambie, SRV03 sigue siendo el mismo cliente.
    const moved = createBridge(store, {
      ai: { mode: 'api' },
      assets: () => [],
      servers: () => [{ id: 3, name: 'OtroCliente' }],
    });
    assert.deepEqual(moved.restore({ consultationId: 'consulta-api', answer: { summary: 'SRV03' } }), {
      consultationId: 'consulta-api',
      answer: { summary: 'PanaderiaLuna' },
    });
    assert.throws(() => moved.restore({ cualquier: 'SRV03' }), /consultationId/);

    // Error de la API: queda registrado en la consulta, sin respuesta.
    store.update((s) =>
      s.consultations.push({ id: 'consulta-err', title: 'x', question: 'y', urls: [], created: '2026-12-02', answer: null }),
    );
    const failing = createBridge(store, {
      ai: { mode: 'api' },
      fetchImpl: async () => ({ ok: false, status: 429, json: async () => ({ error: { type: 'rate_limit_error' } }) }),
      assets: () => assets,
      servers: () => servers,
    });
    await failing.send('consulta-err');
    await failing.settled();
    const err = store.read().state.consultations.find((c) => c.id === 'consulta-err');
    assert.equal(err.delivery.status, 'error');
    assert.match(err.delivery.error, /429/);
    assert.ok(!err.delivery.error.includes('sk-ant'), 'El error no incluye la clave');

    // Permisos abiertos de la clave (solo Linux).
    if (process.platform !== 'win32') {
      fs.chmodSync(keyFile, 0o644);
      assert.match((await bridge.status()).account, /chmod 600/);
    }
    console.log('OK seudónimos: inventario anonimizado en el portapapeles, Codex y la API; nombres restaurados en la respuesta; modo api simulado (pause_turn, fuentes no consultadas, errores, clave).');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
