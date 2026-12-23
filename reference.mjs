// Independent plaintext oracle. Enumerate and slice the finite domain.
export function reference(values, [lower, upper]) {
  const domain = Array.from({ length: 16 }, (_, index) => index);
  const accepted = new Set(domain.slice(lower, upper + 1));
  return values.map(value => Number(accepted.has(value)));
}

export function referencePairs(rows, bounds) {
  const first = rows.map(([value]) => value);
  const second = rows.map(([, value]) => value);
  const baselineFirst = reference(first, bounds.slice(0, 2));
  const baselineSecond = reference(second, bounds.slice(2, 4));
  const proposedFirst = reference(first, bounds.slice(4, 6));
  const proposedSecond = reference(second, bounds.slice(6, 8));
  return rows.flatMap((_, index) => {
    const baseline = Number(Boolean(baselineFirst[index] && baselineSecond[index]));
    const proposed = Number(Boolean(proposedFirst[index] && proposedSecond[index]));
    return [baseline, proposed, Number(baseline !== proposed)];
  });
}
