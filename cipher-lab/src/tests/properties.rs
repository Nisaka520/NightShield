//! Reproducible public samples. Cryptographic material always comes from the OS.
use crate::ciphers::LAYERS;
use crate::error::{LabError, fill};
use crate::independent_reader;
use crate::keyed::KEYED_CIPHERS;
use proptest::{
    collection::vec,
    prelude::*,
    test_runner::{Config, RngAlgorithm, RngSeed, TestRunner},
};
use zeroize::Zeroizing;

fn runner(cases: u32, seed: u64) -> TestRunner {
    TestRunner::new(Config {
        cases,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        verbose: 0,
        ..Config::default()
    })
}

#[test]
fn arbitrary_blocks_match_both_inverses() {
    let result = runner(256, 401).run(&any::<[u8; 16]>(), |input| {
        for layer in LAYERS {
            let mut block = input;
            layer.encode(&mut block);
            let mut reader = block;
            layer.decode(&mut block);
            prop_assert!(block == input);
            prop_assert!(independent_reader::inverse(layer.id(), &mut reader).is_some());
            prop_assert!(reader == input);

            layer.decode(&mut block);
            layer.encode(&mut block);
            prop_assert!(block == input);
        }
        Ok(())
    });
    assert!(result.is_ok(), "public block property failed");
}

#[test]
fn stream_preserves_arbitrary_lengths_and_rejects_wrong_context() {
    let samples = (vec(any::<u8>(), 0..=513), vec(any::<u8>(), 0..=64));
    let result = runner(64, 402).run(&samples, |(bytes, aad)| {
        let plain = Zeroizing::new(bytes);
        let mut other = aad.clone();
        other.push(0);
        for layer in LAYERS {
            let mut material = Zeroizing::new([0; 32]);
            let mut nonce = [0; 24];
            fill(&mut *material).unwrap();
            fill(&mut nonce).unwrap();
            let mut data = plain.clone();
            let tag = layer.seal(&material, &nonce, &aad, &mut data).unwrap();
            let mut bad = data.clone();
            let rejected = layer.open(&material, &nonce, &other, &mut bad, &tag);
            prop_assert!(rejected == Err(LabError::Rejected));
            prop_assert!(bad.iter().all(|&x| x == 0));
            prop_assert!(layer.open(&material, &nonce, &aad, &mut data, &tag).is_ok());
            prop_assert!(data == plain);
        }
        Ok(())
    });
    assert!(result.is_ok(), "stream contract property failed");
}

#[test]
fn arbitrary_keyed_blocks_invert_for_any_round() {
    let samples = (any::<[u8; 32]>(), any::<[u8; 16]>(), any::<usize>());
    let result = runner(128, 403).run(&samples, |(key, input, raw_round)| {
        for cipher in KEYED_CIPHERS {
            let rounds = 1 + (raw_round % cipher.max_rounds());
            let mut block = input;
            cipher.encrypt_block(&key, rounds, &mut block);
            cipher.decrypt_block(&key, rounds, &mut block);
            prop_assert!(block == input);
        }
        Ok(())
    });
    assert!(result.is_ok(), "keyed block inverse property failed");
}
