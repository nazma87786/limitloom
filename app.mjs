import { loadEngine } from './engine.mjs';
import { reference, referencePairs } from './reference.mjs';

const find = id => document.getElementById(id);
const form = find('form');
const measurementInput = find('measurements');
const secondInput = find('measurements-2');
const pairMode = find('pair-mode');
const singleInputs = ['low-a', 'high-a', 'low-b', 'high-b'].map(find);
const pairedInputs = ['low-a', 'high-a', 'low-a2', 'high-a2', 'low-b', 'high-b', 'low-b2', 'high-b2'].map(find);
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

function activeBounds() {
  return pairMode.checked ? pairedInputs : singleInputs;
}

function paintRulers() {
  const pairs = [
    ['baseline-ruler', 'low-a', 'high-a'], ['proposed-ruler', 'low-b', 'high-b'],
    ['baseline-ruler-2', 'low-a2', 'high-a2'], ['proposed-ruler-2', 'low-b2', 'high-b2'],
  ];
  pairs.forEach(([id, lower, upper]) => {
    const min = find(lower).valueAsNumber;
    const max = find(upper).valueAsNumber;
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
  ['second-measurement', 'baseline-second', 'proposed-second'].forEach(id => {
    find(id).hidden = !pairMode.checked;
  });
  find('value-heading').textContent = pairMode.checked ? 'Values' : 'Value';
  paintRulers();
}

function readMeasurements(input) {
  const entries = input.value.split(',').map(text => text.trim());
  if (entries.length > 16 || entries.some(text => !/^([0-9]|1[0-5])$/.test(text))) {
    input.focus();
    throw new Error('Enter between 1 and 16 comma-separated integers from 0 to 15.');
  }
  return entries.map(Number);
}

function readInputs() {
  const paired = pairMode.checked;
  const first = readMeasurements(measurementInput);
  const second = paired ? readMeasurements(secondInput) : null;
  if (second && first.length !== second.length) {
    secondInput.focus();
    throw new Error('Both measurement lists must have the same number of values.');
  }
  const policyInputs = activeBounds();
  const bounds = policyInputs.map(input => input.valueAsNumber);
  const badIndex = bounds.findIndex(value => !Number.isInteger(value) || value < 0 || value > 15);
  if (badIndex !== -1) {
    policyInputs[badIndex].focus();
    throw new Error('Each policy bound must be an integer from 0 to 15.');
  }
  for (let index = 0; index < bounds.length; index += 2) {
    if (bounds[index] > bounds[index + 1]) {
      policyInputs[index].focus();
      throw new Error('A policy minimum must be less than or equal to its maximum.');
    }
  }
  return { values: second ? first.map((value, index) => [value, second[index]]) : first, bounds, paired };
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

function render(values, bounds, outcomes, elapsed, reused, paired) {
  const expected = paired ? referencePairs(values, bounds) : [
    ...reference(values, bounds.slice(0, 2)),
    ...reference(values, bounds.slice(2)),
  ];
  const matches = [...outcomes].filter((decision, index) => decision === expected[index]).length;
  let lost = 0;
  let gained = 0;
  const rows = document.createDocumentFragment();
  values.forEach((value, index) => {
    const [baseline, proposed, changed] = paired
      ? outcomes.subarray(index * 3, index * 3 + 3)
      : [outcomes[index], outcomes[values.length + index], outcomes[index] !== outcomes[values.length + index]];
    const row = document.createElement('tr');
    row.insertCell().textContent = String(index + 1).padStart(2, '0');
    row.insertCell().textContent = paired ? value.join(' / ') : value;
    verdictCell(row, baseline);
    verdictCell(row, proposed);
    if (changed && baseline > proposed) lost++;
    if (changed && baseline < proposed) gained++;
    row.classList.toggle('delta', Boolean(changed));
    row.insertCell().textContent = changed ? (baseline === proposed ? 'Mismatch' : proposed ? 'Newly passing' : 'Newly failing') : 'Unchanged';
    rows.append(row);
  });
  find('rows').replaceChildren(rows);
  find('lost').textContent = lost;
  find('gained').textContent = gained;
  find('matched').textContent = matches + ' / ' + outcomes.length;
  const allMatch = matches === outcomes.length;
  const referenceStatus = find('reference-status');
  referenceStatus.textContent = allMatch
    ? (paired ? 'Every decrypted verdict and change flag matched the independent plaintext reference.' : 'Every decrypted decision matched the independent plaintext reference.')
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
  [measurementInput, secondInput, pairMode, ...pairedInputs].forEach(input => {
    input.disabled = value;
  });
  form.setAttribute('aria-busy', String(value));
}

form.addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  let values, bounds, paired;
  try {
    ({ values, bounds, paired } = readInputs());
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
    const batch = JSON.stringify(values);
    const reused = batch === session.batch;
    if (!reused) {
      session.client.write(Uint8Array.from(paired ? values.flat() : values));
      session.ciphertext = session.client.read(session.client.exports.client_encrypt());
      session.batch = batch;
    }
    updateStatus('Evaluating both encrypted policies…');
    const ciphertext = session.ciphertext.slice();
    const { output, elapsed } = await request(session.worker, ++session.sequence, {
      type: 'replay', ciphertext, rows: values.length, bounds, paired,
    }, [ciphertext.buffer]);
    session.client.write(output);
    const decrypt = paired ? session.client.exports.client_decrypt_pairs : session.client.exports.client_decrypt;
    const outcomes = session.client.read(decrypt(values.length));
    render(values, bounds, outcomes, elapsed, reused, paired);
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
