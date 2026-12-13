'use strict';
// Comprueba el almacén de estado: migración de la evidencia incrustada a archivos
// separados, guardado sin evidencia, conflicto de revisiones y revisión rápida.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { createStore } = require('./state.cjs');

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'observatorio-storage-'));
try {
  const file = path.join(dir, 'state.json');
  const seed = JSON.parse(fs.readFileSync(path.join(__dirname, 'seed-state.json'), 'utf8'));
  const id = 'a'.repeat(24);
  seed.inventoryEvidence = { [id]: { os: 'Debian 11', packages: [{ name: 'apache2', version: '2.4.62-1' }] } };
  fs.writeFileSync(file, JSON.stringify({ revision: 7, state: seed }));

  const store = createStore(file);
  const r = store.read();
  assert.equal(r.revision, 7);
  assert.equal(r.state.inventoryEvidence, undefined, 'la evidencia no se expone dentro del estado');
  assert.deepEqual(store.evidence.get(id).packages[0].name, 'apache2');
  assert.ok(fs.existsSync(path.join(dir, 'evidence', id + '.json')), 'evidencia migrada a archivo');

  store.update((s) => {
    s.serverExtra.prueba = true;
  });
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(saved.revision, 8);
  assert.equal(saved.state.inventoryEvidence, undefined, 'state.json ya no guarda la evidencia');
  assert.equal(store.revision(), 8);

  // Un cambio externo invalida la revisión rápida.
  saved.revision = 20;
  fs.writeFileSync(file, JSON.stringify(saved));
  const later = Date.now() / 1000 + 5;
  fs.utimesSync(file, later, later);
  assert.equal(store.revision(), 20);
  assert.throws(() => store.save(saved.state, 8), (e) => e.code === 'CONFLICT');

  // Identificadores no válidos no tocan el disco.
  assert.equal(store.evidence.get('../state'), undefined);
  assert.throws(() => store.evidence.put('../x', {}));
  console.log('OK almacén: evidencia separada, migración, conflictos y revisión rápida.');
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
