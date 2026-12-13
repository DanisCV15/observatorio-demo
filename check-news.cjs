'use strict';
const assert = require('node:assert/strict'),
  fs = require('node:fs'),
  path = require('node:path'),
  os = require('node:os');
const { createStore } = require('./state.cjs'),
  { publicAddress, getPublic } = require('./network.cjs');
const {
  parseFeed,
  parseZendesk,
  parseHtml,
  mergeNews,
  robotsAllowed,
  createCollector,
} = require('./collector.cjs');
const { createBridge } = require('./bridge.cjs');
async function main() {
  for (const ip of [
    '127.0.0.1',
    '10.0.0.1',
    '172.16.0.1',
    '192.168.1.1',
    '169.254.169.254',
    '::1',
    '::ffff:127.0.0.1',
    'fc00::1',
  ])
    assert.equal(publicAddress(ip), false, ip);
  assert.equal(publicAddress('1.1.1.1'), true);
  await assert.rejects(() => getPublic('http://127.0.0.1/'));
  const rss =
    '<rss><channel><item><title>Test CVE-2026-123007 &amp; update</title><link>https://example.org/news/1?utm_source=x</link><pubDate>Thu, 19 Nov 2026 14:00:00 GMT</pubDate><description><![CDATA[<b>Short</b> summary]]></description></item></channel></rss>';
  const items = parseFeed(rss, 'https://example.org');
  assert.equal(items.length, 1);
  assert.equal(items[0].url, 'https://example.org/news/1');
  assert.equal(items[0].excerpt, 'Short summary');
  assert.equal(items[0].published, '2026-11-19T14:00:00.000Z');
  assert.equal(
    parseFeed(
      '<feed><entry><title>Atom entry</title><link rel="alternate" href="/news/a"/><published>2026-11-20</published></entry></feed>',
      'https://example.org',
    )[0].url,
    'https://example.org/news/a',
  );
  assert.equal(
    parseZendesk(
      JSON.stringify({
        articles: [
          { title: 'Test article', html_url: 'https://example.org/hc/article', created_at: '2026-11-19' },
        ],
      }),
      'https://example.org',
    ).length,
    1,
  );
  assert.equal(
    parseHtml(
      '<a href="/blog/psirt-blogs/example-incident">An example security incident</a><a href="/blog">Go to blog</a>',
      'https://www.fortinet.com/blog/psirt-blogs',
    ).length,
    1,
  );
  assert.equal(
    robotsAllowed(
      'User-agent: *\nDisallow: /private/\nAllow: /private/open',
      'https://example.org/private/x',
    ),
    false,
  );
  assert.equal(
    robotsAllowed(
      'User-agent: *\nDisallow: /private/\nAllow: /private/open',
      'https://example.org/private/open',
    ),
    true,
  );
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-news-')),
    file = path.join(dir, 'state.json'),
    store = createStore(file);
  try {
    store.update((s) => {
      s.sources = [
        {
          id: 'test',
          name: 'Test',
          url: 'https://example.org/security',
          feedUrl: 'https://example.org/rss',
          enabled: true,
          automatic: true,
        },
      ];
      s.news = [];
      s.consultations = [];
    });
    let fetches = 0;
    const fetcher = async (url) => {
      fetches++;
      return {
        url,
        status: 200,
        headers: { 'content-type': url.endsWith('robots.txt') ? 'text/plain' : 'application/rss+xml' },
        body: url.endsWith('robots.txt') ? 'User-agent: *\nAllow: /' : rss,
      };
    };
    const collector = createCollector(store, { fetcher, now: () => new Date('2026-11-20T12:00:00Z') });
    const result = await collector.run();
    assert.equal(result.added, 1);
    assert.equal(result.ok, 1);
    assert.equal(store.read().state.news[0].status, 'pending');
    assert.deepEqual(store.read().state.news[0].cves, ['CVE-2026-123007']);
    await collector.run();
    assert.equal(fetches, 2, 'TTL evita descargar otra vez');
    await collector.run({ force: true });
    assert.equal(store.read().state.news.length, 1, 'La URL no se duplica');
    const newsId = store.read().state.news[0].id;
    store.update((s) =>
      s.consultations.push({
        id: 'consulta-test',
        title: 'Test',
        question: 'Is there a patch?',
        urls: [],
        created: '2026-11-20',
        newsId,
        newsVersion: 1,
        answer: null,
      }),
    );
    const calls = [];
    const exec = async (cmd, args) => {
      calls.push(args);
      if (args[0] === 'login') return { stdout: 'Logged in using ChatGPT', stderr: '' };
      return { stdout: 'Queued', stderr: '' };
    };
    // Chat de prueba propio: la suite no depende del chat-config.json real (fuera de Git).
    const chatConfig = path.join(dir, 'chat-config.json');
    fs.writeFileSync(
      chatConfig,
      JSON.stringify({
        threadId: '11111111-2222-4333-8444-555555555555',
        mode: 'codex-queue',
        enabled: true,
      }),
    );
    const bridge = createBridge(store, { exec, configFile: chatConfig });
    assert.equal((await bridge.status()).available, true);
    await bridge.send('consulta-test');
    assert.equal(store.read().state.news[0].status, 'queued');
    await bridge.send('consulta-test');
    assert.equal(calls.filter((c) => c[0] === 'queue').length, 1, 'Envío idempotente');
    assert.ok(calls.find((c) => c[0] === 'queue').includes('11111111-2222-4333-8444-555555555555'));
    {
      const message = calls.find((c) => c[0] === 'queue').at(-2);
      const brief = message.match(/Lee únicamente el archivo (\S+?);/)?.[1];
      assert.ok(brief && fs.existsSync(brief), 'Codex recibe un archivo de consulta propio');
      assert.ok(!message.includes(file), 'Codex no recibe la ruta del estado completo');
      const content = JSON.parse(fs.readFileSync(brief, 'utf8'));
      assert.ok(content.consultation && !content.sources && !content.securityInventory, 'Solo la consulta');
    }
    const responses = path.join(dir, 'responses');
    fs.mkdirSync(responses);
    const responseFile = path.join(responses, 'consulta-test.json');
    const answer = {
      consultationId: 'consulta-test',
      answer: {
        summary: 'A patch exists.',
        technical: 'Technical explanation.',
        patch: 'Vendor patch',
        checked: '2026-11-20',
        sources: [{ label: 'Vendor', url: 'https://example.org/advisory', role: 'Primary' }],
      },
    };
    fs.writeFileSync(responseFile, JSON.stringify(answer));
    assert.equal(bridge.importResponses(), 1);
    assert.equal(bridge.importResponses(), 0);
    assert.equal(store.read().state.news[0].status, 'reviewed');
    store.update((s) =>
      mergeNews(s, s.sources[0], [
        { ...items[0], title: 'Changed title CVE-2026-123007', updated: '2026-11-20T14:00:00Z' },
      ]),
    );
    assert.equal(store.read().state.news[0].status, 'pending');
    answer.answer.summary = 'An older answer';
    fs.writeFileSync(responseFile, JSON.stringify(answer));
    bridge.importResponses();
    assert.equal(
      store.read().state.news[0].status,
      'pending',
      'Una respuesta antigua no valida una publicación modificada',
    );
    const apiBridge = createBridge(store, {
      configFile: chatConfig,
      exec: async () => ({ stdout: 'Logged in using an API key', stderr: '' }),
    });
    assert.equal((await apiBridge.status()).available, false, 'No se usa una clave API');
    store.update((s) => {
      s.sources[0].collectionMeta.nextAttempt = '';
    });
    const fail = createCollector(store, {
      fetcher: async (url) =>
        url.endsWith('robots.txt') ? { status: 200, body: '' } : { status: 403, body: '' },
      now: () => new Date('2026-11-20T15:00:00Z'),
    });
    assert.equal((await fail.run({ force: true })).failed, 1);
    assert.equal(store.read().state.sources[0].collectionMeta.status, 'error');
    fs.unlinkSync(responseFile);
    fs.rmdirSync(responses);
    console.log(
      'OK noticias y chat: RSS/Atom/HTML/índice público, fechas, CVE, duplicados, TTL, robots, errores, red pública, cola nativa, respuestas y control de versiones.',
    );
  } finally {
    if (fs.existsSync(file)) fs.unlinkSync(file);
    if (fs.existsSync(file + '.tmp')) fs.unlinkSync(file + '.tmp');
    // El puente escribe aquí el archivo de cada consulta enviada a Codex; la evidencia va a evidence/.
    for (const sub of ['consultas', 'evidence'])
      fs.rmSync(path.join(dir, sub), { recursive: true, force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
