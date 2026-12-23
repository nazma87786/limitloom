import { loadEngine } from './engine.mjs';

let enginePromise;
self.onmessage = async ({ data }) => {
  const started = performance.now();
  try {
    enginePromise ??= fetch('./evaluator.wasm').then(response => {
      if (!response.ok) throw new Error('Evaluator WebAssembly is unavailable.');
      return loadEngine(response);
    });
    const engine = await enginePromise;
    if (data.type === 'setup') {
      engine.write(data.evaluationKey);
      if (!engine.exports.evaluator_start()) throw new Error('Invalid evaluation key.');
      self.postMessage({ id: data.id });
      return;
    }
    if (data.type !== 'replay') throw new Error('Unknown evaluator request.');
    engine.write(data.ciphertext);
    const replay = data.paired ? engine.exports.evaluator_replay_pairs : engine.exports.evaluator_replay;
    const output = engine.read(replay(data.rows, ...data.bounds));
    self.postMessage(
      { id: data.id, output, elapsed: performance.now() - started },
      [output.buffer],
    );
  } catch (error) {
    self.postMessage({ id: data.id, error: error.message });
  }
};
