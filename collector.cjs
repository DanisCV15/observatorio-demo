'use strict';
const { createHash } = require('node:crypto');
const { getPublic } = require('./network.cjs');
function decode(s) {
  return String(s || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#(x[0-9a-f]+|\d+);/gi, (_, n) => {
      const cp = n[0].toLowerCase() === 'x' ? parseInt(n.slice(1), 16) : Number(n);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    })
    .replace(
      /&(?:amp|lt|gt|quot|apos|nbsp);/g,
      (m) => ({ '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'", '&nbsp;': ' ' })[m],
    );
}
function plain(s) {
  return decode(
    String(s || '')
      .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
      .replace(/<[^>]+>/g, ' '),
  )
    .replace(/\s+/g, ' ')
    .trim();
}
function attr(tag, key) {
  const m = String(tag).match(new RegExp('\\b' + key + '\\s*=\\s*["\']([^"\']*)["\']', 'i'));
  return m ? decode(m[1]) : '';
}
function tag(block, name) {
  return block.match(new RegExp('<' + name + '(?:\\s[^>]*)?>([\\s\\S]*?)<\\/' + name + '>', 'i'))?.[1] || '';
}
function normalizeUrl(raw, base) {
  try {
    const u = new URL(decode(raw), base);
    if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password) return '';
    u.hash = '';
    for (const key of [...u.searchParams.keys()])
      if (/^utm_|^fbclid$|^gclid$/.test(key)) u.searchParams.delete(key);
    return u.href;
  } catch {
    return '';
  }
}
function date(s) {
  const n = Date.parse(s);
  return Number.isFinite(n) ? new Date(n).toISOString() : null;
}
function parseFeed(body, base) {
  const blocks = [...body.matchAll(/<(item|entry)\b[^>]*>([\s\S]*?)<\/\1>/gi)];
  return blocks
    .map(([, kind, b]) => {
      const linkTags = [...b.matchAll(/<link\b[^>]*\/?\s*>/gi)].map((x) => x[0]);
      const alternate = linkTags.find((t) => !attr(t, 'rel') || attr(t, 'rel') === 'alternate');
      const url = normalizeUrl(
        kind.toLowerCase() === 'entry' ? attr(alternate || '', 'href') : plain(tag(b, 'link')),
        base,
      );
      return {
        title: plain(tag(b, 'title')).slice(0, 300),
        url,
        published: date(plain(tag(b, 'pubDate') || tag(b, 'published') || tag(b, 'dc:date'))),
        updated: date(plain(tag(b, 'updated'))),
        excerpt: plain(tag(b, 'description') || tag(b, 'summary')).slice(0, 240),
      };
    })
    .filter((x) => x.title && x.url)
    .slice(0, 80);
}
function parseZendesk(body, base) {
  const raw = JSON.parse(body);
  if (!Array.isArray(raw.articles)) throw Error('El índice público no contiene artículos.');
  return raw.articles
    .filter((a) => !a.draft)
    .map((a) => ({
      title: plain(a.title).slice(0, 300),
      url: normalizeUrl(a.html_url, base),
      published: date(a.created_at),
      updated: date(a.updated_at),
      excerpt: '',
    }))
    .filter((a) => a.title && a.url)
    .slice(0, 80);
}
function parseHtml(body, base) {
  const root = new URL(base),
    items = [];
  for (const m of body.matchAll(/<a\b([^>]*\bhref\s*=\s*["'][^"']+["'][^>]*)>([\s\S]*?)<\/a>/gi)) {
    const url = normalizeUrl(attr(m[1], 'href'), base),
      title = plain(m[2]);
    if (!url || title.length < 18 || title.length > 320) continue;
    const u = new URL(url);
    if (u.origin !== root.origin || u.pathname === root.pathname) continue;
    let match = false;
    if (root.hostname.includes('fortinet.com')) match = /^\/blog\/psirt-blogs\/[^/]+/.test(u.pathname);
    else if (/support\.(?:cpanel\.net|plesk\.com)/.test(root.hostname))
      match = /\/hc\/[^/]+\/articles\/\d+/.test(u.pathname);
    else if (root.hostname.includes('wordfence.com')) match = /\/blog\/\d{4}\/\d{2}\/[^/]+/.test(u.pathname);
    else
      match =
        /CVE-\d{4}-\d+|vulnerab|security|securidad|ransomware|breach/i.test(title) &&
        u.pathname.split('/').filter(Boolean).length >= 2;
    if (match) items.push({ title, url, published: null, updated: null, excerpt: '' });
  }
  return [...new Map(items.map((x) => [x.url, x])).values()].slice(0, 80);
}
function endpoint(s) {
  if (s.feedUrl)
    return {
      url: normalizeUrl(s.feedUrl, s.url),
      method: s.channelNote ? 'RSS oficial alternativo · avisos PSIRT' : 'Feed configurado',
    };
  const u = new URL(s.url);
  if (u.hostname === 'www.wordfence.com' && u.pathname.startsWith('/blog'))
    return { url: 'https://www.wordfence.com/blog/feed/', method: 'RSS público' };
  if (u.hostname === 'cybersecuritynews.com')
    return { url: 'https://cybersecuritynews.com/category/cyber-security/feed/', method: 'RSS de categoría' };
  const section = u.pathname.match(/\/sections\/(\d+)/);
  if (section && /^support\.(?:cpanel\.net|plesk\.com)$/.test(u.hostname))
    return {
      url:
        u.origin +
        '/api/v2/help_center/en-us/sections/' +
        section[1] +
        '/articles.json?sort_by=updated_at&sort_order=desc&per_page=80',
      method: 'Índice público Zendesk',
    };
  return { url: s.url, method: 'Índice / descubrimiento de feed' };
}
function discoverFeed(body, base) {
  const options = [...body.matchAll(/<link\b[^>]*>/gi)]
    .map((m) => m[0])
    .filter(
      (t) =>
        /alternate/i.test(attr(t, 'rel')) &&
        /rss|atom/.test(attr(t, 'type')) &&
        !/comment/i.test(attr(t, 'title')),
    );
  const tag = options.find((t) => /category|categoría/i.test(attr(t, 'title'))) || options[0];
  return tag ? normalizeUrl(attr(tag, 'href'), base) : '';
}
function robotsAllowed(body, target) {
  const groups = [];
  let agents = [],
    rules = [],
    inRules = false;
  for (const raw of body.split(/\r?\n/)) {
    const line = raw.replace(/#.*/, '').trim();
    const m = line.match(/^([^:]+):\s*(.*)$/);
    if (!m) continue;
    const key = m[1].trim().toLowerCase(),
      val = m[2].trim();
    if (key === 'user-agent') {
      if (inRules) {
        groups.push({ agents, rules });
        agents = [];
        rules = [];
        inRules = false;
      }
      agents.push(val.toLowerCase());
    } else if (['allow', 'disallow'].includes(key) && agents.length) {
      inRules = true;
      if (val) rules.push({ allow: key === 'allow', path: val });
    }
  }
  if (agents.length) groups.push({ agents, rules });
  let active = groups.filter((g) => g.agents.some((a) => a !== '*' && 'observatorio'.includes(a)));
  if (!active.length) active = groups.filter((g) => g.agents.includes('*'));
  const p = new URL(target).pathname + new URL(target).search;
  const matches = active
    .flatMap((g) => g.rules)
    .filter((r) => {
      const pattern = '^' + r.path.replace(/[.+?^{}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
      try {
        return new RegExp(pattern).test(p);
      } catch {
        return p.startsWith(r.path);
      }
    })
    .sort((a, b) => b.path.length - a.path.length || Number(b.allow) - Number(a.allow));
  return !matches.length || matches[0].allow;
}
function extractCves(s) {
  return [...new Set((String(s).match(/CVE-\d{4}-\d{4,}/gi) || []).map((x) => x.toUpperCase()))];
}
function mergeNews(state, source, items, now = new Date().toISOString(), method = 'Recogida local') {
  state.news = Array.isArray(state.news) ? state.news : [];
  let added = 0,
    updated = 0;
  for (const entry of items) {
    const url = normalizeUrl(entry.url, source.url);
    if (!url || !entry.title) continue;
    let n = state.news.find((x) => x.url.replace(/\/$/, '') === url.replace(/\/$/, ''));
    if (!n) {
      n = {
        id: 'news-' + createHash('sha256').update(url.replace(/\/$/, '')).digest('hex').slice(0, 20),
        url,
        title: plain(entry.title).slice(0, 300),
        published: entry.published || null,
        updated: entry.updated || null,
        excerpt: String(entry.excerpt || '').slice(0, 240),
        cves: extractCves(entry.title + ' ' + entry.excerpt),
        sourceIds: [source.id],
        firstSeen: now,
        lastSeen: now,
        status: 'pending',
        version: 1,
        analysisIds: [],
        collectionMethod: method,
      };
      state.news.push(n);
      added++;
    } else {
      const changed =
        n.title !== plain(entry.title).slice(0, 300) ||
        (entry.updated && n.updated !== entry.updated) ||
        (entry.excerpt && n.excerpt !== entry.excerpt);
      if (entry.published) n.published = entry.published;
      if (changed) {
        n.title = plain(entry.title).slice(0, 300);
        n.updated = entry.updated || n.updated;
        if (entry.excerpt) n.excerpt = entry.excerpt.slice(0, 240);
        n.status = 'pending';
        n.version = (n.version || 1) + 1;
        n.recheckReason = 'La publicación ha cambiado desde la recogida anterior.';
        updated++;
      }
      if (!n.sourceIds.includes(source.id)) n.sourceIds.push(source.id);
      n.lastSeen = now;
      n.cves = [...new Set([...n.cves, ...extractCves(entry.title + ' ' + entry.excerpt)])];
    }
  }
  state.news.sort((a, b) => Date.parse(b.published || b.firstSeen) - Date.parse(a.published || a.firstSeen));
  return { added, updated };
}
function createCollector(
  store,
  { fetcher = getPublic, now = () => new Date(), log = () => {}, triage } = {},
) {
  let running = false,
    lastRun = null,
    lastResult = null,
    timer = null;
  const robots = new Map();
  async function allowed(url) {
    const origin = new URL(url).origin;
    let r = robots.get(origin);
    if (!r || Date.now() - r.time > 864e5) {
      const response = await fetcher(origin + '/robots.txt');
      if (response.status === 200) r = { body: response.body, time: Date.now() };
      else if ([404, 410].includes(response.status)) r = { body: '', time: Date.now() };
      else throw Error('No se pudo verificar robots.txt (HTTP ' + response.status + ').');
      robots.set(origin, r);
    }
    if (!robotsAllowed(r.body, url)) throw Error('La política robots.txt no permite recoger esta dirección.');
  }
  async function collectOne(source, fresh = false) {
    let ep = endpoint(source);
    await allowed(ep.url);
    const headers = {};
    if (!fresh && source.collectionMeta?.url === ep.url) {
      if (source.collectionMeta.etag) headers['If-None-Match'] = source.collectionMeta.etag;
      if (source.collectionMeta.modified) headers['If-Modified-Since'] = source.collectionMeta.modified;
    }
    let r = await fetcher(ep.url, headers);
    if (r.status === 304) return { items: [], unchanged: true, ep, headers: r.headers };
    if (r.status !== 200) throw Error('HTTP ' + r.status + ' en el canal público.');
    let items;
    if (/json/.test(String(r.headers['content-type'])) && /zendesk|índice público/i.test(ep.method))
      items = parseZendesk(r.body, r.url);
    else if (/<rss\b|<feed\b/i.test(r.body)) items = parseFeed(r.body, r.url);
    else {
      const feed = discoverFeed(r.body, r.url);
      if (feed) {
        await allowed(feed);
        const fr = await fetcher(feed);
        if (fr.status !== 200) throw Error('El feed descubierto responde HTTP ' + fr.status);
        items = parseFeed(fr.body, fr.url);
        r = fr;
        ep = { url: feed, method: 'Feed público descubierto' };
      } else items = parseHtml(r.body, r.url);
    }
    if (!items.length)
      throw Error(
        'No se detectaron publicaciones. La página puede requerir otro canal o bloquear la recogida.',
      );
    return { items, ep, headers: r.headers };
  }
  async function run({ force = false, sourceId } = {}) {
    if (running) return { running: true };
    running = true;
    lastRun = now().toISOString();
    const stats = { added: 0, updated: 0, ok: 0, failed: 0, skipped: 0 };
    try {
      const snapshot = store.read().state;
      if (snapshot.collection.enabled === false && !force) return { paused: true };
      const current = now().getTime();
      const due = snapshot.sources
        .filter(
          (s) =>
            s.enabled !== false &&
            s.automatic !== false &&
            (!sourceId || s.id === sourceId) &&
            (force || !s.collectionMeta?.nextAttempt || Date.parse(s.collectionMeta.nextAttempt) <= current),
        )
        .sort(
          (a, b) =>
            Date.parse(a.collectionMeta?.lastAttempt || '1970-01-01') -
            Date.parse(b.collectionMeta?.lastAttempt || '1970-01-01'),
        )
        .slice(0, 20);
      if (!due.length) {
        lastResult = { ...stats, skipped: snapshot.sources.length };
        return lastResult;
      }
      let index = 0;
      const worker = async () => {
        while (index < due.length) {
          const s = due[index++];
          try {
            const result = await collectOne(s, force);
            const imported = triage ? triage.ingest(s, result.items, lastRun, result.ep.method) : null;
            store.update((state) => {
              const active = state.sources.find((x) => x.id === s.id);
              if (!active || active.enabled === false) return;
              const merged = imported || mergeNews(state, active, result.items, lastRun, result.ep.method);
              stats.added += merged.added;
              stats.updated += merged.updated;
              active.collection = 'Recogida automática';
              active.collectionMeta = {
                url: result.ep.url,
                method: result.ep.method,
                status: 'ok',
                lastAttempt: lastRun,
                lastSuccess: lastRun,
                nextAttempt: new Date(current + state.collection.intervalMinutes * 6e4).toISOString(),
                etag: result.headers.etag || active.collectionMeta?.etag || '',
                modified: result.headers['last-modified'] || active.collectionMeta?.modified || '',
                lastCount: result.items.length,
                error: '',
                unchanged: !!result.unchanged,
              };
            });
            stats.ok++;
          } catch (e) {
            stats.failed++;
            store.update((state) => {
              const active = state.sources.find((x) => x.id === s.id);
              if (!active) return;
              const failures = (active.collectionMeta?.failures || 0) + 1;
              active.collectionMeta = {
                ...active.collectionMeta,
                status: 'error',
                lastAttempt: lastRun,
                error: String(e.message).slice(0, 500),
                failures,
                nextAttempt: new Date(
                  current +
                    Math.min(1440, state.collection.intervalMinutes * 2 ** Math.min(4, failures - 1)) * 6e4,
                ).toISOString(),
              };
            });
            log(s.name + ': ' + e.message);
          }
        }
      };
      await Promise.all([worker(), worker()]);
      store.update((s) => {
        s.collection.lastRun = lastRun;
        s.collection.lastResult = stats;
      });
      lastResult = stats;
      return stats;
    } finally {
      running = false;
    }
  }
  function start() {
    if (timer) return;
    timer = setInterval(() => run().catch((e) => log(e.message)), 60000);
    timer.unref();
    setTimeout(() => run().catch((e) => log(e.message)), 1500).unref();
  }
  function stop() {
    if (timer) clearInterval(timer);
    timer = null;
  }
  return { run, start, stop, status: () => ({ running, lastRun, lastResult }) };
}
module.exports = {
  parseFeed,
  parseZendesk,
  parseHtml,
  discoverFeed,
  robotsAllowed,
  mergeNews,
  extractCves,
  endpoint,
  createCollector,
  normalizeUrl,
};
