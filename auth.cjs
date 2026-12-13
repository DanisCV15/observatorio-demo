'use strict';
// Inicio de sesión con una contraseña común. La contraseña solo se guarda como hash scrypt con sal;
// la sesión es una cookie firmada (HMAC-SHA256) con caducidad, sin estado en disco salvo la clave
// de firma (data/session-secret, permisos 600). Nada de esto se envía nunca al navegador.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

// Parámetros fijos (el formato guardado es scrypt$<sal>$<hash>): N=2^15, r=8, p=1, 64 bytes.
const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const KEYLEN = 64;
const MAX_PASSWORD = 1024;
const COOKIE = '__Host-observatorio';
const WINDOW_MS = 60e3;
const MAX_FAILURES = 5;
const B64 = /^[A-Za-z0-9+/]+={0,2}$/;

// Misma contraseña con tildes compuestas o precompuestas (teclado, terminal, navegador): NFC.
const normalize = (plain) => String(plain).normalize('NFC');

function hashPassword(plain) {
  if (typeof plain !== 'string' || plain === '') throw Error('La contraseña no puede estar vacía.');
  if (plain.length > MAX_PASSWORD)
    throw Error('La contraseña admite como máximo ' + MAX_PASSWORD + ' caracteres.');
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(normalize(plain), salt, KEYLEN, SCRYPT);
  return 'scrypt$' + salt.toString('base64') + '$' + hash.toString('base64');
}

// Devuelve { salt, hash } o null si el texto guardado no tiene el formato esperado.
function parseStored(stored) {
  if (typeof stored !== 'string') return null;
  const parts = stored.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt' || !B64.test(parts[1]) || !B64.test(parts[2])) return null;
  const salt = Buffer.from(parts[1], 'base64'),
    hash = Buffer.from(parts[2], 'base64');
  return salt.length >= 16 && hash.length === KEYLEN ? { salt, hash } : null;
}
const usable = (plain) => typeof plain === 'string' && plain !== '' && plain.length <= MAX_PASSWORD;

// Comparación en tiempo constante. Cualquier entrada no válida es simplemente «no coincide».
function verifyPassword(plain, stored) {
  const parsed = parseStored(stored);
  if (!parsed || !usable(plain)) return false;
  const hash = crypto.scryptSync(normalize(plain), parsed.salt, KEYLEN, SCRYPT);
  return crypto.timingSafeEqual(hash, parsed.hash);
}
// Igual, sin bloquear el bucle de eventos mientras calcula scrypt.
function verifyPasswordAsync(plain, stored) {
  const parsed = parseStored(stored);
  if (!parsed || !usable(plain)) return Promise.resolve(false);
  return new Promise((resolve) =>
    crypto.scrypt(normalize(plain), parsed.salt, KEYLEN, SCRYPT, (err, hash) =>
      resolve(!err && crypto.timingSafeEqual(hash, parsed.hash)),
    ),
  );
}

// Clave de firma: se crea la primera vez (32 bytes aleatorios en hex) con permisos 600.
function loadSecret(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  let text;
  try {
    fs.writeFileSync(file, crypto.randomBytes(32).toString('hex') + '\n', { mode: 0o600, flag: 'wx' });
  } catch (e) {
    if (e.code !== 'EEXIST') throw Error('No se pudo crear ' + path.basename(file) + ': ' + e.code);
  }
  try {
    text = fs.readFileSync(file, 'utf8').trim();
  } catch (e) {
    throw Error('No se pudo leer ' + path.basename(file) + ': ' + e.code);
  }
  if (!/^[a-f0-9]{64,}$/.test(text))
    throw Error(path.basename(file) + ' no es válido: bórralo y se generará otro al arrancar.');
  // En Linux, la clave no debe ser legible por otros usuarios del sistema.
  if (process.platform !== 'win32' && fs.statSync(file).mode & 0o077) fs.chmodSync(file, 0o600);
  return Buffer.from(text, 'hex');
}

const b64url = (buf) => Buffer.from(buf).toString('base64url');

function sendJson(res, status, value, extra = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extra,
  });
  res.end(JSON.stringify(value));
}

function readCookie(req) {
  for (const part of String(req.headers?.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === COOKIE) return part.slice(i + 1).trim();
  }
  return null;
}

function createAuth({ config, secretFile, now = Date.now }) {
  const enabled = !!config?.enabled;
  if (!enabled)
    return {
      enabled: false,
      check: () => true,
      login: (req, res) => sendJson(res, 404, { error: 'El inicio de sesión no está activado.' }),
      logout: (req, res) => sendJson(res, 200, { ok: true }),
      limited: () => false,
    };
  if (!parseStored(config.passwordHash))
    throw Error('auth.passwordHash no es válido: fíjalo con node tools/fijar-contrasena.cjs.');
  const maxAgeMs = Math.round(config.sessionHours * 3600e3);
  const maxAge = Math.round(maxAgeMs / 1000);
  // La firma depende también del hash: cambiar la contraseña invalida todas las sesiones.
  const key = crypto.createHmac('sha256', loadSecret(secretFile)).update(config.passwordHash).digest();
  const sign = (payload) => b64url(crypto.createHmac('sha256', key).update(payload).digest());
  const failures = new Map(); // ip → [instantes de los fallos en el último minuto]
  const revoked = new Map(); // nonce → caducidad (sesiones cerradas antes de caducar)

  const prune = (t) => {
    for (const [ip, list] of failures) {
      const kept = list.filter((x) => t - x < WINDOW_MS);
      if (kept.length) failures.set(ip, kept);
      else failures.delete(ip);
    }
    for (const [nonce, exp] of revoked) if (exp <= t) revoked.delete(nonce);
  };

  // Devuelve { nonce, exp } si la cookie es auténtica y vigente; si no, null.
  function session(req) {
    const token = readCookie(req);
    const m = /^v1\.(\d{1,15})\.([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(token || '');
    if (!m) return null;
    const expected = Buffer.from(sign('v1.' + m[1] + '.' + m[2]));
    const given = Buffer.from(m[3]);
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;
    const exp = Number(m[1]),
      t = now();
    if (exp <= t || exp > t + maxAgeMs || revoked.has(m[2])) return null;
    return { nonce: m[2], exp };
  }

  function limited(ip) {
    const t = now();
    const list = (failures.get(String(ip)) || []).filter((x) => t - x < WINDOW_MS);
    return list.length >= MAX_FAILURES;
  }

  async function login(req, res, body) {
    const ip = String(req.socket?.remoteAddress || '');
    if (limited(ip))
      return sendJson(
        res,
        429,
        { error: 'Demasiados intentos fallidos. Espera un minuto antes de volver a probar.' },
        { 'Retry-After': '60' },
      );
    const password = body?.password;
    if (typeof password !== 'string' || password === '' || password.length > MAX_PASSWORD)
      return sendJson(res, 400, { error: 'Escribe la contraseña.' });
    // El fallo se anota antes de calcular scrypt: peticiones simultáneas no esquivan el límite.
    const t = now();
    prune(t);
    failures.set(ip, [...(failures.get(ip) || []), t]);
    if (!(await verifyPasswordAsync(password, config.passwordHash)))
      return sendJson(res, 401, { error: 'Contraseña incorrecta.' });
    // Acierto: se retira solo esta anotación (prune puede haber sustituido la lista entretanto).
    const current = failures.get(ip) || [];
    const i = current.indexOf(t);
    if (i >= 0) current.splice(i, 1);
    if (!current.length) failures.delete(ip);
    const exp = now() + maxAgeMs;
    const payload = 'v1.' + exp + '.' + b64url(crypto.randomBytes(16));
    return sendJson(
      res,
      200,
      { ok: true },
      {
        'Set-Cookie':
          COOKIE +
          '=' +
          payload +
          '.' +
          sign(payload) +
          '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=' +
          maxAge,
      },
    );
  }

  function logout(req, res) {
    const s = session(req);
    if (s) {
      prune(now());
      revoked.set(s.nonce, s.exp);
    }
    return sendJson(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': COOKIE + '=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' },
    );
  }

  return { enabled: true, check: (req) => !!session(req), login, logout, limited };
}

module.exports = { hashPassword, verifyPassword, createAuth, COOKIE };
