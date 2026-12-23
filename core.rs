//! WebAssembly interface for two distinct browser roles.
//! The client owns the secret; the evaluator build has no client exports.
use std::cell::RefCell;

use primus_ntt::U64NttTable;
use primus_tfhe_glwe_ntt::{Lwe, LweCiphertext, TfheContext, experimental};

#[cfg(feature = "client")]
use primus_tfhe_glwe_ntt::ClientKey;
#[cfg(feature = "evaluator")]
use primus_glwe::NttGlweKeySwitchingKey;
#[cfg(feature = "evaluator")]
use primus_tfhe_glwe_ntt::{ServerKey, bootstrapping_key::NttGlweBootstrappingKey};
use primus_tfhe_glwe_ntt::key::BlindRotationKey;

type Context = TfheContext<u64, U64NttTable>;

const MAX_ROWS: usize = 16;
const MAX_VALUE: u32 = 15;
const MAX_PACKET: u32 = 64 * 1024 * 1024;

thread_local! {
    static PACKET: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    #[cfg(feature = "client")]
    static CLIENT: RefCell<Option<(Context, ClientKey<u64>)>> = const { RefCell::new(None) };
    #[cfg(feature = "evaluator")]
    static EVALUATOR: RefCell<Option<(Context, ServerKey<u64>)>> = const { RefCell::new(None) };
}

fn context() -> Context {
    Context::try_from_pbs_config(experimental::CLASSIC_PBS_U64)
        .expect("fixed Primus fixture")
}

#[unsafe(no_mangle)]
pub extern "C" fn packet(size: u32) -> u32 {
    if size > MAX_PACKET {
        return 0;
    }
    PACKET.with_borrow_mut(|packet| {
        packet.resize(size as usize, 0);
        packet.as_mut_ptr() as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn packet_len() -> u32 {
    PACKET.with_borrow(|packet| packet.len() as u32)
}

fn pack_words(packet: &mut Vec<u8>, words: &[u64]) {
    for &word in words {
        packet.extend_from_slice(&word.to_le_bytes());
    }
}

fn words(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    bytes.chunks_exact(8).map(|word| u64::from_le_bytes(word.try_into().unwrap()))
}

fn unpack_ciphertexts(
    context: &Context,
    packet: &[u8],
    count: usize,
) -> Option<Vec<LweCiphertext<u64>>> {
    let word_count = context.parameters().external_lwe_dimension().get() + 1;
    let stride = word_count * 8;
    if packet.len() != count * stride {
        return None;
    }
    let modulus = context.parameters().ring_modulus().value();
    packet.chunks_exact(stride).map(|chunk| {
        let coefficients: Vec<_> = words(chunk).collect();
        coefficients.iter().all(|&coefficient| coefficient < modulus).then_some(Lwe(coefficients))
    }).collect()
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "limitloom")]
unsafe extern "C" {
    fn fill_random(pointer: *mut u8, length: usize);
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    pointer: *mut u8,
    length: usize,
) -> Result<(), getrandom::Error> {
    // getrandom supplies an accessible writable buffer and the browser fills it.
    unsafe { fill_random(pointer, length) };
    Ok(())
}

#[cfg(feature = "client")]
#[unsafe(no_mangle)]
pub extern "C" fn client_start() -> u32 {
    let context = context();
    let mut rng: rand::rngs::StdRng = rand::make_rng();
    let Ok((client_key, evaluation_key)) = context.try_generate_keys(&mut rng) else {
        return 0;
    };
    let BlindRotationKey::Classic(rotation) = evaluation_key.blind_rotation_key() else {
        return 0;
    };
    PACKET.with_borrow_mut(|packet| {
        packet.clear();
        let coefficients = rotation.as_slice();
        packet.extend_from_slice(&(coefficients.len() as u32).to_le_bytes());
        pack_words(packet, coefficients);
        pack_words(packet, evaluation_key.glwe_key_switching_key().as_slice());
    });
    CLIENT.replace(Some((context, client_key)));
    packet_len()
}

#[cfg(feature = "client")]
#[unsafe(no_mangle)]
pub extern "C" fn client_encrypt() -> u32 {
    CLIENT.with_borrow(|client| {
        let Some((context, key)) = client else { return 0; };
        let mut rng: rand::rngs::StdRng = rand::make_rng();
        let Ok(encryptor) = context.encryptor(key.external_lwe_secret_key()) else { return 0; };
        PACKET.with_borrow_mut(|packet| {
            if !(1..=MAX_ROWS * 2).contains(&packet.len())
                || packet.iter().any(|&value| u32::from(value) > MAX_VALUE)
            {
                return 0;
            }
            let measurements = std::mem::take(packet);
            for &measurement in &measurements {
                let mut ciphertext = context.allocate_lwe_ciphertext();
                if encryptor.encrypt_padded_to(u64::from(measurement), ciphertext.as_mut_view(), &mut rng).is_err() {
                    return 0;
                }
                pack_words(packet, &ciphertext.0);
            }
            packet.len() as u32
        })
    })
}

#[cfg(feature = "client")]
#[unsafe(no_mangle)]
pub extern "C" fn client_decrypt(rows: u32) -> u32 {
    if !(1..=MAX_ROWS as u32).contains(&rows) {
        return 0;
    }
    CLIENT.with_borrow(|client| {
        let Some((context, key)) = client else { return 0; };
        let Ok(decryptor) = context.pbs_decryptor(key.external_lwe_secret_key()) else { return 0; };
        PACKET.with_borrow_mut(|packet| {
            let Some(ciphertexts) = unpack_ciphertexts(context, packet, rows as usize * 2) else {
                return 0;
            };
            packet.clear();
            for ciphertext in &ciphertexts {
                match decryptor.decrypt(ciphertext.as_view()) {
                    Ok(bit @ 0..=1) => packet.push(bit as u8),
                    _ => return 0,
                }
            }
            packet.len() as u32
        })
    })
}

#[cfg(feature = "client")]
#[unsafe(no_mangle)]
pub extern "C" fn client_decrypt_pairs(rows: u32) -> u32 {
    if !(1..=MAX_ROWS as u32).contains(&rows) {
        return 0;
    }
    CLIENT.with_borrow(|client| {
        let Some((context, key)) = client else { return 0; };
        let Ok(decryptor) = context.pbs_decryptor_with_message_modulus(key.external_lwe_secret_key(), 4) else {
            return 0;
        };
        PACKET.with_borrow_mut(|packet| {
            let Some(ciphertexts) = unpack_ciphertexts(context, packet, rows as usize * 3) else {
                return 0;
            };
            packet.clear();
            for ciphertext in &ciphertexts {
                match decryptor.decrypt(ciphertext.as_view()) {
                    Ok(bit @ 0..=1) => packet.push(bit as u8),
                    _ => return 0,
                }
            }
            packet.len() as u32
        })
    })
}

#[cfg(feature = "evaluator")]
#[unsafe(no_mangle)]
pub extern "C" fn evaluator_start() -> u32 {
    let context = context();
    let parameters = context.parameters();
    let small = parameters.small_lwe();
    let key = PACKET.with_borrow_mut(|packet| {
        let bytes = std::mem::take(packet);
        let (length, payload) = bytes.split_at_checked(4)?;
        if payload.len() % 8 != 0 {
            return None;
        }
        let rotation_bytes = (u32::from_le_bytes(length.try_into().ok()?) as usize).checked_mul(8)?;
        let (rotation, switching) = payload.split_at_checked(rotation_bytes)?;
        let rotation = NttGlweBootstrappingKey::from_ntt_data(
            words(rotation).collect(), small.dimension(), small.secret_key_distr(),
            small.cipher_modulus_value(), parameters.blind_rotation_params(),
        )?;
        let switching = NttGlweKeySwitchingKey::from_ntt_data(
            words(switching).collect(), parameters.glwe_key_switching(),
        )?;
        Some(ServerKey::new(BlindRotationKey::Classic(rotation), switching))
    });
    let Some(key) = key else { return 0; };
    if context.evaluator(&key).is_err() {
        return 0;
    }
    EVALUATOR.replace(Some((context, key)));
    1
}

#[cfg(feature = "evaluator")]
#[unsafe(no_mangle)]
pub extern "C" fn evaluator_replay(rows: u32, low_a: u32, high_a: u32, low_b: u32, high_b: u32) -> u32 {
    if !(1..=MAX_ROWS as u32).contains(&rows) || low_a > high_a || low_b > high_b
        || high_a > MAX_VALUE || high_b > MAX_VALUE {
        return 0;
    }
    EVALUATOR.with_borrow(|state| {
        let Some((context, key)) = state else { return 0; };
        let Ok(compiler) = context.pbs_lookup_table_compiler() else { return 0; };
        let Ok(mut evaluator) = context.evaluator(key) else { return 0; };
        PACKET.with_borrow_mut(|packet| {
            let Some(ciphertexts) = unpack_ciphertexts(context, packet, rows as usize) else {
                return 0;
            };
            packet.clear();
            let mut output = context.allocate_lwe_ciphertext();
            for (low, high) in [(low_a, high_a), (low_b, high_b)] {
                let Ok(table) = compiler.compile_fn(|value| u64::from(
                    value >= low as usize && value <= high as usize,
                )) else { return 0; };
                for input in &ciphertexts {
                    evaluator.apply_lookup_table_to(input.as_view(), &table, output.as_mut_view());
                    pack_words(packet, &output.0);
                }
            }
            packet.len() as u32
        })
    })
}

#[cfg(feature = "evaluator")]
#[unsafe(no_mangle)]
pub extern "C" fn evaluator_replay_pairs(
    rows: u32, low_a: u32, high_a: u32, low_b: u32, high_b: u32,
    low_c: u32, high_c: u32, low_d: u32, high_d: u32,
) -> u32 {
    use primus_tfhe_glwe_ntt::{BooleanGate, PbsMessageConfig};

    let ranges = [(low_a, high_a), (low_b, high_b), (low_c, high_c), (low_d, high_d)];
    if !(1..=MAX_ROWS as u32).contains(&rows)
        || ranges.iter().any(|&(low, high)| low > high || high > MAX_VALUE)
    {
        return 0;
    }
    EVALUATOR.with_borrow(|state| {
        let Some((context, key)) = state else { return 0; };
        let messages = PbsMessageConfig::new(32).with_output_modulus(4);
        let Ok(compiler) = context.pbs_lookup_table_compiler_with_messages(messages) else { return 0; };
        let mut config = experimental::CLASSIC_PBS_U64;
        config.messages = PbsMessageConfig::new(4);
        let Ok(boolean_context) = Context::try_from_pbs_config(config) else { return 0; };
        let Ok(mut gates) = boolean_context.boolean_evaluator(key) else { return 0; };
        let Ok(mut evaluator) = context.evaluator(key) else { return 0; };
        let table = |measurement| compiler.compile_interleaved_fn(2, |value, policy| {
            let (low, high) = ranges[policy * 2 + measurement];
            u64::from(value >= low as usize && value <= high as usize)
        });
        let (Ok(first_table), Ok(second_table)) = (table(0), table(1)) else { return 0; };

        PACKET.with_borrow_mut(|packet| {
            let Some(ciphertexts) = unpack_ciphertexts(context, packet, rows as usize * 2) else {
                return 0;
            };
            packet.clear();
            let mut first = std::array::from_fn::<_, 2, _>(|_| context.allocate_lwe_ciphertext());
            let mut second = std::array::from_fn::<_, 2, _>(|_| context.allocate_lwe_ciphertext());
            let mut baseline = context.allocate_lwe_ciphertext();
            let mut proposed = context.allocate_lwe_ciphertext();
            let mut change = context.allocate_lwe_ciphertext();

            for row in ciphertexts.chunks_exact(2) {
                evaluator.apply_interleaved_lookup_table_to(row[0].as_view(), &first_table, &mut first);
                evaluator.apply_interleaved_lookup_table_to(row[1].as_view(), &second_table, &mut second);
                gates.evaluate_binary_to(BooleanGate::And, first[0].as_view(), second[0].as_view(), baseline.as_mut_view());
                gates.evaluate_binary_to(BooleanGate::And, first[1].as_view(), second[1].as_view(), proposed.as_mut_view());
                gates.evaluate_binary_to(BooleanGate::Xor, baseline.as_view(), proposed.as_view(), change.as_mut_view());
                for output in [&baseline, &proposed, &change] {
                    pack_words(packet, &output.0);
                }
            }
            packet.len() as u32
        })
    })
}
