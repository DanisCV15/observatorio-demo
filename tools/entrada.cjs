'use strict';
// Utilidades de entrada compartidas por las herramientas de tools/: lectura de contraseñas sin eco.
const fs = require('node:fs');

const fail = (message, code = 1) => {
  process.stderr.write(message + '\n');
  process.exit(code);
};

// Lee una línea del terminal en modo crudo, sin eco.
function askHidden(prompt) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    process.stderr.write(prompt);
    let chars = [];
    stdin.setRawMode(true);
    stdin.setEncoding('utf8');
    stdin.resume();
    const onData = (data) => {
      if (data.startsWith('\u001b')) return; // flechas y otras teclas de control: se ignoran
      for (const ch of data) {
        if (ch === '\u0003') {
          stdin.setRawMode(false);
          process.stderr.write('\n');
          fail('Cancelado.', 130);
        } else if (ch === '\r' || ch === '\n' || ch === '\u0004') {
          stdin.setRawMode(false);
          stdin.pause();
          stdin.removeListener('data', onData);
          process.stderr.write('\n');
          resolve(chars.join(''));
          return;
        } else if (ch === '\u007f' || ch === '\b') chars.pop();
        else if (ch >= ' ') chars.push(ch);
      }
    };
    stdin.on('data', onData);
  });
}

function readPipedLines() {
  let text = '';
  try {
    text = fs.readFileSync(0, 'utf8');
  } catch {}
  return text.split('\n').map((line) => line.replace(/\r$/, ''));
}

// Pide `prompts.length` líneas: sin eco en un terminal; desde la entrada estándar si no lo es (pruebas).
async function readSecrets(prompts) {
  if (process.stdin.isTTY) {
    const out = [];
    for (const p of prompts) out.push(await askHidden(p));
    return out;
  }
  const lines = readPipedLines();
  return prompts.map((_, i) => lines[i] ?? '');
}

module.exports = { fail, askHidden, readPipedLines, readSecrets };
