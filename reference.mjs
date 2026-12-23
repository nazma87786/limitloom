// Independent plaintext oracle. Enumerate and slice the finite domain.
export function reference(values, [lower, upper]) {
  const domain = Array.from({ length: 16 }, (_, index) => index);
  const accepted = new Set(domain.slice(lower, upper + 1));
  return values.map(value => Number(accepted.has(value)));
}
