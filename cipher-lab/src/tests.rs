use crate::analysis::{avalanche, math, nist};
use crate::cascade::{self, Factors, HEADER_LEN, MAX_PLAIN};
use crate::ciphers::{self, LAYERS};
use crate::error::{LabError, fill};
use crate::keyed::{self, KEYED_CIPHERS};
use crate::{eval, independent_reader};
use zeroize::Zeroizing;

mod properties;

#[test]
fn legacy_packet_has_the_same_plaintext_in_both_readers() {
    // Obtained once from the pre-migration demo writer. Never reseal this packet.
    let packet = include_bytes!("../tests/fixtures/lab00001-demo.bin");
    let expected = b"DEMO_TOKEN_0001\n";
    let main = cascade::open(&DEMO, packet).unwrap();
    let reader = independent_reader::recover(packet, DEMO.password, None).unwrap();
    assert!(main.as_slice() == expected);
    assert!(reader.as_slice() == expected);
}

const DEMO: Factors<'static> = Factors {
    password: concat!("test-only", "-password").as_bytes(),
    keyfile: None,
};

#[test]
fn names_ids_and_block_inverses() {
    let mut block = Zeroizing::new([0u8; 16]);
    for (i, layer) in LAYERS.iter().enumerate() {
        assert_eq!(layer.id() as usize, i + 1);
        assert_eq!(layer.name(), ciphers::by_id(layer.id()).unwrap().name());
        assert_eq!(layer.id(), ciphers::named(layer.name()).unwrap().id());
        for n in 0..259 {
            match n {
                0 => block.fill(0),
                1 => block.fill(255),
                2 => {
                    for (i, v) in block.iter_mut().enumerate() {
                        *v = i as u8;
                    }
                }
                _ => fill(&mut *block).unwrap(),
            }
            let mut copy = block.clone();
            layer.encode(&mut copy);
            layer.decode(&mut copy);
            assert!(copy == block);
            layer.decode(&mut copy);
            layer.encode(&mut copy);
            assert!(copy == block);
        }
    }
    assert!(ciphers::by_id(0).is_none());
    assert!(ciphers::by_id(5).is_none());
}

#[test]
fn complete_stream_matrix_and_repeated_public_codecs() {
    for layer in LAYERS {
        assert_eq!(
            eval::evaluate(layer).unwrap(),
            eval::Counts {
                restored: 126,
                rejected: 504
            }
        );
        eval::rounds(layer).unwrap();
    }
}

#[test]
fn stream_authenticates_the_layer_and_body() {
    let mut key = Zeroizing::new([0; 32]);
    let mut nonce = [0; 24];
    fill(&mut *key).unwrap();
    fill(&mut nonce).unwrap();
    let mut data = Zeroizing::new(*b"DEMO_TOKEN_0001");
    let tag = LAYERS[0].seal(&key, &nonce, b"", &mut *data).unwrap();
    let mut wrong = data.clone();
    assert_eq!(
        LAYERS[1].open(&key, &nonce, b"", &mut *wrong, &tag),
        Err(LabError::Rejected)
    );
    assert!(wrong.iter().all(|b| *b == 0));
    data[0] ^= 1;
    assert_eq!(
        LAYERS[0].open(&key, &nonce, b"", &mut *data, &tag),
        Err(LabError::Rejected)
    );
    assert!(data.iter().all(|b| *b == 0));
}

#[test]
fn independent_reader_accepts_both_modes_and_every_codec() {
    let mut kf = Zeroizing::new([0; 32]);
    fill(&mut *kf).unwrap();
    for (index, layer) in std::iter::once(None)
        .chain(LAYERS.into_iter().map(Some))
        .enumerate()
    {
        let len = [0, 1, 16, 17, MAX_PLAIN][index];
        let mut plain = Zeroizing::new(vec![0u8; len]);
        fill(&mut plain).unwrap();
        let factors = Factors {
            password: DEMO.password,
            keyfile: (index % 2 == 1).then_some(&*kf),
        };
        let packet = cascade::seal(&factors, layer, &plain).unwrap();
        assert!(packet.len() <= independent_reader::LIMIT);
        assert_eq!(
            packet.len(),
            HEADER_LEN + len + if index == 0 { 16 } else { 32 }
        );
        assert!(cascade::open(&factors, &packet).unwrap() == plain);
        assert!(
            independent_reader::recover(&packet, factors.password, factors.keyfile).unwrap()
                == plain
        );

        if index == 1 {
            let sample = b"DEMO_PREFIX_0000DEMO_PREFIX_0001";
            let block_packet = cascade::seal(&factors, layer, sample).unwrap();
            assert!(
                independent_reader::recover(&block_packet, factors.password, factors.keyfile)
                    .unwrap()
                    .as_slice()
                    == sample
            );
        }
    }
}

#[test]
fn structural_errors_fail_closed() {
    let message = b"DEMO_PREFIX_0000";
    let packet = cascade::seal(&DEMO, Some(LAYERS[0]), message).unwrap();
    for len in 0..packet.len() {
        assert!(cascade::open(&DEMO, &packet[..len]) == Err(LabError::Rejected));
        assert!(independent_reader::recover(&packet[..len], DEMO.password, None).is_none());
    }
    let mut longer = packet.clone();
    longer.push(0);
    assert!(cascade::open(&DEMO, &longer) == Err(LabError::Rejected));
    for i in (0..32).chain(72..80) {
        let mut bad = packet.clone();
        bad[i] ^= 0x80;
        assert!(cascade::open(&DEMO, &bad) == Err(LabError::Rejected));
        assert!(independent_reader::recover(&bad, DEMO.password, None).is_none());
    }
    assert_eq!(
        cascade::seal(&DEMO, None, &vec![0; MAX_PLAIN + 1]),
        Err(LabError::InvalidInput)
    );
    for password in [&[][..], &[0; 1025][..]] {
        let invalid = Factors {
            password,
            keyfile: None,
        };
        assert_eq!(
            cascade::seal(&invalid, None, &[]),
            Err(LabError::InvalidInput)
        );
        assert!(cascade::open(&invalid, &packet) == Err(LabError::Rejected));
    }
}

#[test]
fn each_seal_gets_new_salt_and_nonce_and_checks_credentials() {
    let mut kf = Zeroizing::new([0u8; 32]);
    fill(&mut *kf).unwrap();
    let factors = Factors {
        password: DEMO.password,
        keyfile: Some(&kf),
    };
    let msg = b"DEMO_TOKEN_0001";
    let packet = cascade::seal(&factors, Some(LAYERS[1]), msg).unwrap();
    let another = cascade::seal(&factors, Some(LAYERS[1]), msg).unwrap();
    assert_ne!(packet[32..48], another[32..48]);
    assert_ne!(packet[48..72], another[48..72]);
    assert!(cascade::open(&DEMO, &packet) == Err(LabError::Rejected));
    let wrong = Factors {
        password: concat!("test-on", "ly-wrong").as_bytes(),
        keyfile: Some(&kf),
    };
    assert!(cascade::open(&wrong, &packet) == Err(LabError::Rejected));
    let mut changed = packet.clone();
    changed[14] = LAYERS[0].id();
    assert!(cascade::open(&factors, &changed) == Err(LabError::Rejected));
    kf[0] ^= 1;
    let wrong = Factors {
        password: DEMO.password,
        keyfile: Some(&kf),
    };
    assert!(cascade::open(&wrong, &packet) == Err(LabError::Rejected));
    assert!(independent_reader::recover(&packet, wrong.password, wrong.keyfile).is_none());
}

#[test]
fn authentication_and_round_trip_smoke() {
    eval::cascade_test().unwrap();
}

#[test]
fn one_public_feistel_step_plus_outer_aead() {
    let layer = ciphers::named("feistel").unwrap();
    let input = *b"DEMO_PREFIX_0000";
    let mut encoded = Zeroizing::new(input);
    layer.encode(&mut encoded);
    let packet = cascade::seal(&DEMO, None, &*encoded).unwrap();
    let mut decoded = cascade::open(&DEMO, &packet).unwrap();
    layer.decode(decoded.as_mut_slice().try_into().unwrap());
    assert!(decoded.as_slice() == input);
    let mut changed = packet;
    changed[HEADER_LEN] ^= 1;
    assert!(cascade::open(&DEMO, &changed) == Err(LabError::Rejected));
}

#[test]
fn keyed_ciphers_invert_across_all_rounds_and_ctr() {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 16];
    for cipher in KEYED_CIPHERS {
        assert_eq!(keyed::named(cipher.name()).unwrap().name(), cipher.name());
        for rounds in 1..=cipher.max_rounds() {
            for sample in 0..4 {
                let mut block = [0u8; 16];
                match sample {
                    0 => {
                        key.fill(0);
                        block.fill(0);
                    }
                    1 => {
                        key.fill(0xff);
                        block.fill(0xff);
                    }
                    2 => {
                        for (i, b) in key.iter_mut().enumerate() {
                            *b = i as u8;
                        }
                        for (i, b) in block.iter_mut().enumerate() {
                            *b = (i as u8).wrapping_mul(17);
                        }
                    }
                    _ => {
                        fill(&mut *key).unwrap();
                        fill(&mut block).unwrap();
                    }
                }
                let orig = block;
                cipher.encrypt_block(&key, rounds, &mut block);
                cipher.decrypt_block(&key, rounds, &mut block);
                assert_eq!(block, orig, "cipher={} rounds={rounds}", cipher.name());
            }
        }
        // Single-bit key & plaintext sensitivity at default rounds.
        fill(&mut *key).unwrap();
        let mut p1 = [0x42u8; 16];
        let mut p2 = p1;
        p2[0] ^= 1;
        let mut k2 = Zeroizing::new(*key);
        k2[0] ^= 1;
        let mut c_k = p1;
        cipher.encrypt_block(&key, cipher.default_rounds(), &mut p1);
        cipher.encrypt_block(&key, cipher.default_rounds(), &mut p2);
        cipher.encrypt_block(&k2, cipher.default_rounds(), &mut c_k);
        assert_ne!(p1, p2);
        assert_ne!(p1, c_k);

        // CTR transform round-trip.
        fill(&mut nonce).unwrap();
        let orig = vec![0x5au8; 513];
        let mut buf = orig.clone();
        keyed::ctr_transform(cipher, &key, &nonce, cipher.default_rounds(), &mut buf);
        assert_ne!(buf, orig);
        keyed::ctr_transform(cipher, &key, &nonce, cipher.default_rounds(), &mut buf);
        assert_eq!(buf, orig);
    }
}

#[test]
fn special_math_and_statistical_sanity() {
    assert!((math::erfc(0.0) - 1.0).abs() < 1e-12);
    assert!((math::erfc(1.0) - 0.157_299_207_050_285_1).abs() < 1e-9);
    assert!((math::erfc(-1.0) - 1.842_700_792_949_715).abs() < 1e-9);
    assert!((math::igamc(1.0, 2.0) - (-2.0_f64).exp()).abs() < 1e-12);
    assert!((math::igamc(2.0, 3.0) - 4.0 * (-3.0_f64).exp()).abs() < 1e-12);

    // 常数全零流必须被 NIST 检验显著拒绝
    let zeros = vec![0u8; nist::STREAM_BYTES];
    let bad = nist::run_suite("zeros", &zeros);
    assert_eq!(bad.byte_entropy, 0.0);
    assert!(bad.monobit_p < 1e-6);
    assert!(bad.passed_count() < 2);

    // 减轮与默认轮次的扩散偏差对比（1 轮偏差显著高于全轮）
    let arx = keyed::named("arx").unwrap();
    let r1 = avalanche::measure(arx, 1, 64, 1001);
    let rfull = avalanche::measure(arx, arx.default_rounds(), 64, 1001);
    assert!(
        r1.pt_sac_max_dev > rfull.pt_sac_max_dev,
        "1-round max_dev ({}) should exceed full-round ({})",
        r1.pt_sac_max_dev,
        rfull.pt_sac_max_dev
    );

    let full_stream = nist::sample_counter_ecb(arx, arx.default_rounds(), 1002);
    let good = nist::run_suite("arx-full", &full_stream);
    assert!(good.byte_entropy > 7.95);
    assert!(good.passed_count() >= 6);
}
