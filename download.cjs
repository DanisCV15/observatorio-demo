'use strict';
// Descargas grandes de fuentes estructuradas (OSV, CISA KEV, EPSS). Solo a hosts de una lista
// cerrada, por HTTPS, con resolución DNS fijada a direcciones públicas, límite de tamaño y
// escritura directa a archivo para no cargar cientos de MB en memoria.
const https = require('node:https'),
  dns = require('node:dns').promises,
  fs = require('node:fs'),
  zlib = require('node:zlib'),
  { pipeline } = require('node:stream/promises'),
  { Transform } = require('node:stream');
const { publicAddress } = require('./network.cjs');

const ALLOWED_HOSTS = new Set([
  'osv-vulnerabilities.storage.googleapis.com',
  'www.cisa.gov',
  'epss.empiricalsecurity.com',
]);

async function open(url, { redirects = 0, timeoutMs = 120000 } = {}) {
  const u = new URL(url);
  if (u.protocol !== 'https:' || !ALLOWED_HOSTS.has(u.hostname) || u.username || u.password || u.port)
    throw Error('Destino de descarga no permitido: ' + u.hostname);
  const addresses = await dns.lookup(u.hostname, { all: true });
  if (!addresses.length || addresses.some((a) => !publicAddress(a.address)))
    throw Error('Dirección no pública para ' + u.hostname);
  const chosen = addresses.find((a) => a.family === 4) || addresses[0];
  return new Promise((resolve, reject) => {
    const request = https.get(
      u,
      {
        headers: { 'User-Agent': 'Observatorio/4 (lectura local de avisos públicos)', 'Accept-Encoding': 'gzip' },
        lookup: (_h, opts, cb) => cb(null, opts.all ? [chosen] : chosen.address, chosen.family),
        timeout: timeoutMs,
      },
      (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
          res.resume();
          if (redirects >= 3) return reject(Error('Demasiadas redirecciones'));
          return open(new URL(res.headers.location, u).href, { redirects: redirects + 1, timeoutMs }).then(
            resolve,
            reject,
          );
        }
        if (res.statusCode !== 200) {
          res.resume();
          const e = Error(`HTTP ${res.statusCode} en ${u.href}`);
          e.status = res.statusCode;
          return reject(e);
        }
        resolve(res);
      },
    );
    request.on('timeout', () => request.destroy(Error('Tiempo de espera agotado')));
    request.on('error', reject);
  });
}

function limiter(maxBytes, label) {
  let size = 0;
  return new Transform({
    transform(chunk, _enc, cb) {
      size += chunk.length;
      if (size > maxBytes) return cb(Error(`${label} supera el límite de ${Math.round(maxBytes / 1e6)} MB`));
      cb(null, chunk);
    },
  });
}

// Descarga a archivo. gunzip: descomprime un .gz (además de la codificación HTTP).
async function toFile(url, file, { maxBytes = 400e6, gunzip = false } = {}) {
  const res = await open(url);
  const streams = [res];
  if (res.headers['content-encoding'] === 'gzip') streams.push(zlib.createGunzip());
  if (gunzip) streams.push(zlib.createGunzip());
  streams.push(limiter(maxBytes, url), fs.createWriteStream(file + '.part'));
  await pipeline(streams);
  fs.renameSync(file + '.part', file);
  return { file, lastModified: res.headers['last-modified'] || null };
}

async function text(url, { maxBytes = 30e6 } = {}) {
  const res = await open(url);
  const chunks = [];
  const streams = [res];
  if (res.headers['content-encoding'] === 'gzip') streams.push(zlib.createGunzip());
  streams.push(limiter(maxBytes, url));
  const last = streams.length > 1 ? streams.reduce((a, b) => a.pipe(b)) : res;
  for await (const chunk of last) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

module.exports = { toFile, text, ALLOWED_HOSTS };
