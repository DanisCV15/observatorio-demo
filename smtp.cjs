'use strict';
// Cliente SMTP mínimo para enviar avisos: TLS implícito (465) o STARTTLS (587), AUTH LOGIN,
// texto UTF-8. Sin dependencias. Siempre verifica el certificado del servidor.
const net = require('node:net'),
  tls = require('node:tls'),
  os = require('node:os');

function session(socket) {
  let buffer = '';
  const waiting = [];
  const onData = (chunk) => {
    buffer += chunk.toString('utf8');
    // Una respuesta termina en una línea "NNN texto" (sin guion tras el código).
    let match;
    while ((match = buffer.match(/^(?:\d{3}-[^\r\n]*\r\n)*(\d{3}) [^\r\n]*\r\n/))) {
      const text = match[0];
      buffer = buffer.slice(text.length);
      const next = waiting.shift();
      if (next) next.resolve({ code: Number(match[1]), text });
    }
  };
  const onError = (e) => {
    while (waiting.length) waiting.shift().reject(e);
  };
  socket.on('data', onData);
  socket.on('error', onError);
  const read = () => new Promise((resolve, reject) => waiting.push({ resolve, reject }));
  return {
    read,
    async send(line, expected) {
      socket.write(line + '\r\n');
      const reply = await read();
      if (expected && !expected.includes(reply.code))
        throw Error(`SMTP: respuesta ${reply.code} a ${line.split(' ')[0]}`);
      return reply;
    },
    detach() {
      socket.off('data', onData);
      socket.off('error', onError);
    },
  };
}

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const header = (s) => (/^[\x20-\x7e]*$/.test(s) ? s : `=?UTF-8?B?${b64(s)}?=`);

function message({ from, to, subject, text }) {
  const body = b64(text.replace(/\r?\n/g, '\r\n')).replace(/.{1,76}/g, '$&\r\n');
  return [
    `From: ${from}`,
    `To: ${to.join(', ')}`,
    `Subject: ${header(subject)}`,
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${Date.now()}.${Math.random().toString(36).slice(2)}@observatorio.local>`,
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    body,
  ].join('\r\n');
}

async function sendMail({ host, port, security = 'starttls', user, password, from, to, subject, text, timeoutMs = 30000 }) {
  if (!host || !from || !Array.isArray(to) || !to.length) throw Error('Configuración de correo incompleta.');
  for (const address of [from, ...to])
    if (!/^[^\s<>@,;]+@[^\s<>@,;]+\.[^\s<>@,;]+$/.test(address)) throw Error('Dirección no válida: ' + address);
  let socket =
    security === 'tls'
      ? tls.connect({ host, port: port || 465, servername: host })
      : net.connect({ host, port: port || 587 });
  socket.setTimeout(timeoutMs, () => socket.destroy(Error('SMTP: tiempo de espera agotado')));
  try {
    await new Promise((resolve, reject) => {
      socket.once(security === 'tls' ? 'secureConnect' : 'connect', resolve);
      socket.once('error', reject);
    });
    let s = session(socket);
    if ((await s.read()).code !== 220) throw Error('SMTP: saludo inesperado');
    const name = os.hostname().replace(/[^A-Za-z0-9.-]/g, '') || 'observatorio';
    let ehlo = await s.send('EHLO ' + name, [250]);
    if (security === 'starttls') {
      if (!/STARTTLS/i.test(ehlo.text)) throw Error('SMTP: el servidor no ofrece STARTTLS');
      await s.send('STARTTLS', [220]);
      s.detach();
      socket = tls.connect({ socket, servername: host });
      await new Promise((resolve, reject) => {
        socket.once('secureConnect', resolve);
        socket.once('error', reject);
      });
      s = session(socket);
      ehlo = await s.send('EHLO ' + name, [250]);
    }
    if (user) {
      await s.send('AUTH LOGIN', [334]);
      await s.send(b64(user), [334]);
      await s.send(b64(password || ''), [235]);
    }
    await s.send(`MAIL FROM:<${from}>`, [250]);
    for (const rcpt of to) await s.send(`RCPT TO:<${rcpt}>`, [250, 251]);
    await s.send('DATA', [354]);
    const data = message({ from, to, subject, text }).replace(/^\./gm, '..');
    await s.send(data + '\r\n.', [250]);
    await s.send('QUIT', [221]).catch(() => {});
  } finally {
    socket.destroy();
  }
}

module.exports = { sendMail, message };
