export async function loadEngine(source, random = globalThis.crypto) {
  let exports;
  const imports = { limitloom: {
    fill_random(pointer, length) {
      random.getRandomValues(new Uint8Array(exports.memory.buffer, pointer, length));
    },
  }};
  const bytes = source instanceof Response ? await source.arrayBuffer() : source;
  const loaded = await WebAssembly.instantiate(bytes, imports);
  exports = loaded.instance.exports;

  return {
    exports,
    write(bytes) {
      const pointer = exports.packet(bytes.byteLength);
      if (!pointer) throw new Error('The encrypted packet exceeds the supported size.');
      new Uint8Array(exports.memory.buffer, pointer, bytes.byteLength).set(bytes);
    },
    read(length) {
      if (!length || length !== exports.packet_len()) {
        throw new Error('Primus TFHE rejected the operation.');
      }
      const pointer = exports.packet(length);
      return new Uint8Array(exports.memory.buffer, pointer, length).slice();
    },
  };
}
