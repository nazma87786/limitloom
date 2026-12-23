import { copyFile, mkdir } from 'node:fs/promises';

const files = [
  'index.html', 'style.css', 'logo.svg', 'app.mjs', 'reference.mjs', 'engine.mjs',
  'evaluator.mjs', 'client.wasm', 'evaluator.wasm', 'PRIMUS-NOTICES.txt',
];
await mkdir('dist', { recursive: true });
await Promise.all(files.map(path => copyFile(path, 'dist/' + path)));
