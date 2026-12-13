'use strict';
const http = require('node:http'),
  https = require('node:https'),
  dns = require('node:dns').promises,
  net = require('node:net'),
  zlib = require('node:zlib');
function publicAddress(address) {
  if (net.isIP(address) === 4) {
    const a = address.split('.').map(Number);
    return !(
      a[0] === 0 ||
      a[0] === 10 ||
      a[0] === 127 ||
      a[0] >= 224 ||
      (a[0] === 100 && a[1] >= 64 && a[1] <= 127) ||
      (a[0] === 169 && a[1] === 254) ||
      (a[0] === 172 && a[1] >= 16 && a[1] <= 31) ||
      (a[0] === 192 && (a[1] === 168 || a[1] === 0 || a[1] === 2)) ||
      (a[0] === 198 && (a[1] === 18 || a[1] === 19 || a[1] === 51)) ||
      (a[0] === 203 && a[1] === 0 && a[2] === 113)
    );
  }
  if (net.isIP(address) === 6)
    return /^[23][0-9a-f]{3}:/i.test(address) && !/^2001:(?:db8|0|10|20):/i.test(address);
  return false;
}
async function getPublic(url, headers = {}, redirects = 0) {
  const u = new URL(url);
  if (
    !['http:', 'https:'].includes(u.protocol) ||
    u.username ||
    u.password ||
    (u.port && !['80', '443'].includes(u.port))
  )
    throw Error('Solo se consultan páginas públicas HTTP/HTTPS en puertos habituales.');
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const addresses = net.isIP(host)
    ? [{ address: host, family: net.isIP(host) }]
    : await dns.lookup(host, { all: true });
  if (!addresses.length || addresses.some((a) => !publicAddress(a.address)))
    throw Error('Dirección local, privada o reservada: no permitida para recoger fuentes.');
  const chosen = addresses.find((a) => a.family === 4) || addresses[0];
  return new Promise((resolve, reject) => {
    let done = false;
    const finish = (err, value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      err ? reject(err) : resolve(value);
    };
    const request = (u.protocol === 'https:' ? https : http).get(
      u,
      {
        headers: {
          'User-Agent': 'Observatorio/3.0 (local public security news reader)',
          Accept: 'application/rss+xml,application/atom+xml,application/json,text/html;q=0.9',
          'Accept-Encoding': 'gzip, br',
          ...headers,
        },
        lookup: (_hostname, opts, cb) => cb(null, opts.all ? [chosen] : chosen.address, chosen.family),
      },
      (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
          res.resume();
          if (redirects >= 4) return finish(Error('Demasiadas redirecciones.'));
          let next;
          try {
            next = new URL(res.headers.location, u).href;
          } catch {
            return finish(Error('Redirección no válida.'));
          }
          return getPublic(next, {}, redirects + 1).then(
            (v) => finish(null, v),
            (e) => finish(e),
          );
        }
        let stream = res;
        if (res.headers['content-encoding'] === 'gzip') stream = res.pipe(zlib.createGunzip());
        else if (res.headers['content-encoding'] === 'br') stream = res.pipe(zlib.createBrotliDecompress());
        const chunks = [];
        let size = 0;
        stream.on('data', (chunk) => {
          size += chunk.length;
          if (size > 6e6) {
            request.destroy();
            stream.destroy();
            finish(Error('La fuente supera el límite de 6 MB.'));
          } else chunks.push(chunk);
        });
        stream.on('error', (e) => finish(e));
        res.on('error', (e) => finish(e));
        stream.on('end', () =>
          finish(null, {
            url: u.href,
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        );
      },
    );
    const timer = setTimeout(() => {
      request.destroy();
      finish(Error('Tiempo de espera agotado (20 s).'));
    }, 20000);
    request.on('error', (e) => finish(e));
  });
}
module.exports = { getPublic, publicAddress };
