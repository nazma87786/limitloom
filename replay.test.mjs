import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { loadEngine } from './engine.mjs';
import { reference, referencePairs } from './reference.mjs';

test('separate client and evaluator modules replay one encrypted batch', async context => {
  const clientModule = await WebAssembly.compile(await readFile('client.wasm'));
  const evaluatorModule = await WebAssembly.compile(await readFile('evaluator.wasm'));
  const names = module => WebAssembly.Module.exports(module).map(entry => entry.name);
  assert.deepEqual(WebAssembly.Module.imports(evaluatorModule), [
    { module: 'limitloom', name: 'fill_random', kind: 'function' },
  ]);
  assert.equal(names(evaluatorModule).some(name => name.startsWith('client_')), false);
  assert.equal(names(clientModule).some(name => name.startsWith('evaluator_')), false);

  const client = await loadEngine(await readFile('client.wasm'));
  const evaluator = await loadEngine(await readFile('evaluator.wasm'));
  assert.notEqual(client.exports.memory.buffer, evaluator.exports.memory.buffer);

  const key = client.read(client.exports.client_start());
  evaluator.write(key.subarray(0, 32));
  assert.equal(evaluator.exports.evaluator_start(), 0, 'truncated key must fail');
  evaluator.write(key);
  assert.equal(evaluator.exports.evaluator_start(), 1);
  context.diagnostic('Evaluation key bytes: ' + key.length);

  const values = Array.from({ length: 16 }, (_, value) => value);
  client.write(Uint8Array.of(16));
  assert.equal(client.exports.client_encrypt(), 0);
  client.write(Uint8Array.from(values));
  const encrypted = client.read(client.exports.client_encrypt());
  client.write(Uint8Array.from(values));
  assert.notDeepEqual(client.read(client.exports.client_encrypt()), encrypted, 'fresh encryption');

  evaluator.write(encrypted.subarray(0, 8));
  assert.equal(evaluator.exports.evaluator_replay(values.length, 0, 15, 2, 9), 0, 'truncated ciphertext');

  evaluator.write(encrypted);
  assert.equal(evaluator.exports.evaluator_replay(values.length, 10, 2, 3, 9), 0, 'reversed range');
  assert.equal(evaluator.exports.evaluator_replay(values.length, 0, 16, 3, 9), 0, 'outside domain');

  for (const [a, b] of [[[3, 11], [5, 13]], [[0, 15], [7, 7]], [[15, 15], [0, 0]]]) {
    evaluator.write(encrypted);
    const start = performance.now();
    const evaluated = evaluator.read(evaluator.exports.evaluator_replay(values.length, ...a, ...b));
    context.diagnostic('32 TFHE decisions in ' + (performance.now() - start).toFixed(0) + ' ms');
    client.write(evaluated);
    const decrypted = client.read(client.exports.client_decrypt(values.length));
    assert.deepEqual([...decrypted], [...reference(values, a), ...reference(values, b)]);
  }
  context.diagnostic('96/96 decrypted decisions matched the independent reference');

  const pairs = values.map(value => [value, 15 - value]);
  client.write(Uint8Array.from(pairs.flat()));
  const encryptedPairs = client.read(client.exports.client_encrypt());
  const ranges = [
    [0, 15, 0, 7, 0, 15, 8, 15],
    [3, 11, 5, 9, 5, 13, 5, 9],
    [0, 0, 15, 15, 15, 15, 0, 0],
  ];
  evaluator.write(encryptedPairs);
  assert.equal(evaluator.exports.evaluator_replay_pairs(16, 0, 15, 9, 5, 0, 15, 0, 15), 0);
  evaluator.write(encryptedPairs.subarray(0, 8));
  assert.equal(evaluator.exports.evaluator_replay_pairs(16, ...ranges[0]), 0);
  for (const bounds of ranges) {
    evaluator.write(encryptedPairs);
    const evaluated = evaluator.read(evaluator.exports.evaluator_replay_pairs(16, ...bounds));
    client.write(evaluated);
    const decrypted = client.read(client.exports.client_decrypt_pairs(16));
    assert.deepEqual([...decrypted], referencePairs(pairs, bounds));
  }
  context.diagnostic('144/144 paired verdicts and change flags matched the independent reference');
});
