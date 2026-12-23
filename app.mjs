import { loadEngine } from './engine.mjs';
import { reference } from './reference.mjs';

const find = id => document.getElementById(id);
const form = find('form');
const measurementInput = find('measurements');
const policyInputs = ['low-a', 'high-a', 'low-b', 'high-b'].map(find);
const run = find('run');
const reset = find('reset-example');
const status = find('status');
const report = find('report');
const empty = find('empty');
let session;
let busy = false;

function updateStatus(message, isError = false) {
  status.textContent = message;
  status.dataset.error = String(isError);
}

function getBounds() {
  return policyInputs.map(input => input.valueAsNumber);
}

function paintRulers() {
  const bounds = getBounds();
  ['baseline-ruler', 'proposed-ruler'].forEach((id, index) => {
    const [min, max] = bounds.slice(index * 2, index * 2 + 2);
    const ticks = Array.from({ length: 16 }, (_, tick) => {
      const marker = document.createElement('span');
      marker.classList.toggle('on', min <= tick && tick <= max);
      return marker;
    });
    find(id).replaceChildren(...ticks);
  });
}

function invalidate() {
  report.hidden = true;
  empty.hidden = false;
  empty.textContent = 'Run a replay to compare the two policies.';
  find('runtime').textContent = '';
  updateStatus('');
  paintRulers();
}

function readInputs() {
  const entries = measurementInput.value.split(',').map(text => text.trim());
  if (entries.length > 16 || entries.some(text => !/^([0-9]|1[0-5])$/.test(text))) {
    measurementInput.focus();
    throw new Error('Enter between 1 and 16 comma-separated integers from 0 to 15.');
  }
  const bounds = getBounds();
  const badIndex = bounds.findIndex(value => !Number.isInteger(value) || value < 0 || value > 15);
  if (badIndex !== -1) {
    policyInputs[badIndex].focus();
    throw new Error('Each policy bound must be an integer from 0 to 15.');
  }
  for (const index of [0, 2]) {
    if (bounds[index] > bounds[index + 1]) {
      policyInputs[index].focus();
      throw new Error('A policy minimum must be less than or equal to its maximum.');
    }
  }
  return { values: entries.map(Number), bounds };
}

function request(worker, id, data, transfer = []) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new Error('The encrypted worker took too long. Run the replay again.')), 45000);
    const onMessage = event => {
      if (event.data.id === id) {
        finish(event.data.error ? new Error(event.data.error) : null, event.data);
      }
    };
    const onError = () => finish(new Error('The encrypted worker could not run.'));
    function finish(error, result) {
      clearTimeout(timer);
      worker.removeEventListener('message', onMessage);
      worker.removeEventListener('error', onError);
      if (error) reject(error);
      else resolve(result);
    }
    worker.addEventListener('message', onMessage);
    worker.addEventListener('error', onError);
    try {
      worker.postMessage({ ...data, id }, transfer);
    } catch (error) {
      finish(error);
    }
  });
}

async function startSession() {
  const response = await fetch('./client.wasm');
  if (!response.ok) throw new Error('Client WebAssembly is unavailable.');
  const client = await loadEngine(response);
  const evaluationKey = client.read(client.exports.client_start());
  const worker = new Worker(new URL('./evaluator.mjs', import.meta.url), { type: 'module' });
  try {
    await request(worker, 'setup', { type: 'setup', evaluationKey }, [evaluationKey.buffer]);
    return { worker, client, ciphertext: null, batch: null, sequence: 0 };
  } catch (error) {
    worker.terminate();
    throw error;
  }
}

function verdictCell(row, decision) {
  const value = document.createElement('span');
  value.className = decision ? 'verdict pass' : 'verdict fail';
  value.textContent = decision ? 'Pass' : 'Fail';
  row.insertCell().append(value);
}

function render(values, bounds, outcomes, elapsed, reused) {
  const expected = [
    ...reference(values, bounds.slice(0, 2)),
    ...reference(values, bounds.slice(2)),
  ];
  const matches = [...outcomes].filter((decision, index) => decision === expected[index]).length;
  let lost = 0;
  let gained = 0;
  const rows = document.createDocumentFragment();
  values.forEach((value, index) => {
    const baseline = outcomes[index];
    const proposed = outcomes[values.length + index];
    const row = document.createElement('tr');
    row.insertCell().textContent = String(index + 1).padStart(2, '0');
    row.insertCell().textContent = value;
    verdictCell(row, baseline);
    verdictCell(row, proposed);
    if (baseline > proposed) lost++;
    if (baseline < proposed) gained++;
    row.classList.toggle('delta', baseline !== proposed);
    row.insertCell().textContent = baseline === proposed ? 'Unchanged' : proposed ? 'Newly passing' : 'Newly failing';
    rows.append(row);
  });
  find('rows').replaceChildren(rows);
  find('lost').textContent = lost;
  find('gained').textContent = gained;
  find('matched').textContent = matches + ' / ' + outcomes.length;
  const allMatch = matches === outcomes.length;
  const referenceStatus = find('reference-status');
  referenceStatus.textContent = allMatch
    ? 'Every decrypted decision matched the independent plaintext reference.'
    : 'The decrypted result differs from the plaintext reference. Treat this replay as invalid.';
  referenceStatus.classList.toggle('mismatch', !allMatch);
  find('runtime').textContent = (elapsed / 1000).toFixed(2) + ' s · worker';
  empty.hidden = true;
  report.hidden = false;
  updateStatus(allMatch
    ? (reused ? 'Replay complete using the same encrypted batch.' : 'Encrypted replay complete.')
    : 'Replay could not be verified.', !allMatch);
}

function setBusy(value) {
  busy = value;
  run.disabled = value;
  reset.disabled = value;
  measurementInput.disabled = value;
  policyInputs.forEach(input => { input.disabled = value; });
  form.setAttribute('aria-busy', String(value));
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  let values, bounds;
  try {
    ({ values, bounds } = readInputs());
  } catch (error) {
    updateStatus(error.message, true);
    return;
  }
  invalidate();
  setBusy(true);
  try {
    if (!session) {
      updateStatus('Generating browser keys…');
      // Paint the status before running client key generation.
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      session = await startSession();
    }
    const batch = values.join(',');
    const reused = batch === session.batch;
    if (!reused) {
      session.client.write(Uint8Array.from(values));
      session.ciphertext = session.client.read(session.client.exports.client_encrypt());
      session.batch = batch;
    }
    updateStatus('Evaluating both encrypted policies…');
    const ciphertext = session.ciphertext.slice();
    const { output, elapsed } = await request(session.worker, ++session.sequence, {
      type: 'replay', ciphertext, rows: values.length, bounds,
    }, [ciphertext.buffer]);
    session.client.write(output);
    const outcomes = session.client.read(session.client.exports.client_decrypt(values.length));
    render(values, bounds, outcomes, elapsed, reused);
  } catch (error) {
    session?.worker.terminate();
    session = undefined;
    updateStatus(error.message || 'The encrypted replay failed.', true);
  } finally {
    setBusy(false);
  }
});

form.addEventListener('input', invalidate);
reset.addEventListener('click', () => {
  form.reset();
  invalidate();
});
paintRulers();
