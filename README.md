# Limitloom

Limitloom replays a proposed inspection tolerance against an existing batch of encrypted measurements. It shows which records flip between pass and fail, then independently checks the encrypted computation after local decryption.

[Open Limitloom](https://limitloom.vercel.app/)

## Review in the browser

1. Run the example batch `0, 2, 3, 5, 7, 9, 11, 13, 15`. The inclusive baseline is **3–11**, and the proposed range is **5–13**. Measurement **3** becomes failing, **13** becomes passing, and all **18** decisions should match the independent reference.
2. Change the proposed maximum to **9** and run again. The app reuses the existing encrypted batch. Measurements **3** and **11** become failing, none become passing, and all **18** decisions should still match.
3. Try measurements `0, 1, 7, 14, 15` with baseline **0–15** and proposed **7–7**. Four records become failing. All **10** decisions should match.
4. Try a reversed range or an out-of-domain measurement. The form stops before encrypted evaluation.

## Cryptographic boundary

The main page loads `client.wasm`, which generates session keys using Web Crypto, encrypts the measurements locally, and decrypts the returned decisions. An isolated browser worker loads a separate `evaluator.wasm`. It receives the serialized Primus evaluation key, LWE ciphertexts, row count and public policy bounds. There are no client or decryption exports in the evaluator module. The worker applies one Primus TFHE GLWE NTT programmable bootstrap per record per policy. The client compares the decrypted bits against a JavaScript reference that enumerates the accepted values.

The current batch is kept in memory. Edits to either policy replay the original ciphertexts. Edits to measurements produce fresh ciphertexts. The static site serves code and does not receive any input, key or result. The browser and application origin remain trusted. The experimental fixture provides a functional test on synthetic data. Primus does not recommend it as a security or failure-probability preset. The independent comparison does not authenticate a remote computation.

The unchanged evaluation and encryption kernels come from [Primus FHE](https://github.com/primus-labs/primus-fhe/tree/15eb8a37d10edbfc63164f2474f2ebb0bd490917). [The transport patch](primus-transport.patch) adds length and coefficient checks for importing existing NTT evaluation-key buffers under the same public parameters. It changes neither the fixture nor any cryptographic operation. Module transport is internal and pinned to this version.

## Run and rebuild

With Node 24, run `node --test replay.test.mjs` to verify the checked-in modules with fresh keys, separate memories, malformed inputs and all 16 measurements under three policy pairs.

```sh
node build.mjs
python3 -m http.server 8765 --bind 127.0.0.1 --directory dist
```

Open `http://localhost:8765/`. Build the two WebAssembly modules from source with stable Rust and the `wasm32-unknown-unknown` target. The tested compiler was Rust 1.100.1.

```sh
rustup target add wasm32-unknown-unknown
sh build-wasm.sh
node --test replay.test.mjs
node build.mjs
```

Vercel publishes the static `dist` output. It does not run an evaluator function. WebAssembly and JavaScript are deployed with the site; reviewers do not need build tools or an account.
