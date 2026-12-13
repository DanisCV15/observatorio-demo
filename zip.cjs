'use strict';
// Lector mínimo de ZIP (incluido ZIP64) para los volcados de OSV, sin dependencias.
// Lee el directorio central y descomprime cada entrada por separado, para no cargar en
// memoria archivos de cientos de MB. Solo admite los métodos 0 (sin compresión) y 8 (deflate).
const fs = require('node:fs'),
  zlib = require('node:zlib');

function readAt(fd, position, length) {
  const buffer = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const n = fs.readSync(fd, buffer, done, length - done, position + done);
    if (!n) throw Error('ZIP truncado');
    done += n;
  }
  return buffer;
}
const big = (buffer, offset) => {
  const value = buffer.readBigUInt64LE(offset);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw Error('ZIP demasiado grande');
  return Number(value);
};

function centralDirectory(fd, size) {
  const tailLength = Math.min(size, 65557 + 20);
  const tail = readAt(fd, size - tailLength, tailLength);
  const eocd = tail.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) throw Error('No es un ZIP válido');
  let entries = tail.readUInt16LE(eocd + 10),
    cdSize = tail.readUInt32LE(eocd + 12),
    cdOffset = tail.readUInt32LE(eocd + 16);
  if (entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const locator = eocd - 20;
    if (locator < 0 || tail.readUInt32LE(locator) !== 0x07064b50) throw Error('ZIP64 sin localizador');
    const recordOffset = big(tail, locator + 8);
    const record = readAt(fd, recordOffset, 56);
    if (record.readUInt32LE(0) !== 0x06064b50) throw Error('ZIP64 no válido');
    entries = big(record, 32);
    cdSize = big(record, 40);
    cdOffset = big(record, 48);
  }
  return { entries, cdSize, cdOffset };
}

// Recorre las entradas y llama a onEntry(name, readContent) para cada una. readContent()
// devuelve un Buffer descomprimido; solo se lee del disco si se invoca.
function forEachEntry(file, onEntry, { maxEntrySize = 50e6 } = {}) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const { entries, cdSize, cdOffset } = centralDirectory(fd, size);
    const cd = readAt(fd, cdOffset, cdSize);
    let p = 0;
    for (let n = 0; n < entries; n++) {
      if (cd.readUInt32LE(p) !== 0x02014b50) throw Error('Directorio central dañado');
      const method = cd.readUInt16LE(p + 10);
      let compressed = cd.readUInt32LE(p + 20),
        uncompressed = cd.readUInt32LE(p + 24);
      const nameLength = cd.readUInt16LE(p + 28),
        extraLength = cd.readUInt16LE(p + 30),
        commentLength = cd.readUInt16LE(p + 32);
      let localOffset = cd.readUInt32LE(p + 42);
      const name = cd.toString('utf8', p + 46, p + 46 + nameLength);
      // Campo extra ZIP64 (0x0001): solo trae los valores que en la cabecera valen 0xFFFFFFFF.
      let e = p + 46 + nameLength;
      const extraEnd = e + extraLength;
      while (e + 4 <= extraEnd) {
        const id = cd.readUInt16LE(e),
          len = cd.readUInt16LE(e + 2);
        if (id === 0x0001) {
          let q = e + 4;
          if (uncompressed === 0xffffffff) (uncompressed = big(cd, q)), (q += 8);
          if (compressed === 0xffffffff) (compressed = big(cd, q)), (q += 8);
          if (localOffset === 0xffffffff) localOffset = big(cd, q);
        }
        e += 4 + len;
      }
      p = extraEnd + commentLength;
      const readContent = () => {
        if (uncompressed > maxEntrySize) throw Error('Entrada ZIP demasiado grande: ' + name);
        const local = readAt(fd, localOffset, 30);
        if (local.readUInt32LE(0) !== 0x04034b50) throw Error('Cabecera local dañada');
        const start = localOffset + 30 + local.readUInt16LE(26) + local.readUInt16LE(28);
        const data = readAt(fd, start, compressed);
        if (method === 0) return data;
        if (method === 8) return zlib.inflateRawSync(data, { maxOutputLength: maxEntrySize });
        throw Error('Método de compresión no admitido: ' + method);
      };
      if (onEntry(name, readContent) === false) break;
    }
  } finally {
    fs.closeSync(fd);
  }
}

module.exports = { forEachEntry };
