use super::*;

const NONCE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

// Catches changes to ordinary kind/nonce/status layout and signed status bits.
#[test]
fn ordinary_exit_retains_exact_twenty_one_bytes() {
    let expected = [
        4, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0xff, 0xff, 0xff, 0xfe,
    ];
    assert_eq!(encode_control(&NONCE, EXIT, -2), expected);
    validate_payload(&expected, &NONCE, ordinary_length).unwrap();
    assert_eq!(decode_value(&expected), -2);
}

// Catches acceptance of extra bytes or a changed nonce.
#[test]
fn ordinary_codec_refuses_other_lengths_nonce_and_kind() {
    let mut data = [0u8; 64];
    data[..21].copy_from_slice(&encode_control(&NONCE, EXIT, 0));
    for length in 0..=64 {
        assert_eq!(
            validate_payload(&data[..length], &NONCE, ordinary_length).is_ok(),
            length == 21,
            "length {length}"
        );
    }
    data[1] ^= 1;
    assert!(validate_payload(&data[..21], &NONCE, ordinary_length).is_err());
}

// Catches descriptor policy expansion or a changed legacy control kind mapping.
#[test]
fn ordinary_descriptor_counts_remain_bounded() {
    for (kind, expected) in [
        (PREPARE, 3),
        (EXECUTE, 0),
        (READY, 1),
        (EXIT, 0),
        (FAULT, 0),
    ] {
        assert_eq!(count(kind), Some(expected));
        let data = encode_control(&NONCE, kind, i32::MIN);
        validate_payload(&data, &NONCE, ordinary_length).unwrap();
        assert_eq!(decode_value(&data), i32::MIN);
    }
    for kind in 6..=u8::MAX {
        assert_eq!(count(kind), None);
    }
}

#[cfg(all(
    feature = "guest-rusage-verification",
    target_os = "linux",
    target_pointer_width = "64"
))]
mod metrics {
    use super::*;
    use crate::wire::guest_rusage::{self, Metrics, EXIT_WITH_METRICS};

    // Catches a swapped counter, host-endian output, offset error, or changed kind.
    #[test]
    fn metrics_encoding_matches_independent_literal() {
        let metrics = Metrics {
            wait4_user_cpu_us: 0x0102_0304_0506_0708,
            wait4_system_cpu_us: 0x1112_1314_1516_1718,
            wait4_max_rss_bytes: 0x2122_2324_2526_2728,
        };
        let expected = [
            6, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x80, 0, 0, 0, 1, 2, 3, 4, 5,
            6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x21, 0x22, 0x23, 0x24, 0x25,
            0x26, 0x27, 0x28,
        ];
        assert_eq!(guest_rusage::encode(&NONCE, i32::MIN, metrics), expected);
        validate_payload(&expected, &NONCE, guest_rusage::valid_length).unwrap();
        assert_eq!(decode_value(&expected), i32::MIN);
        assert_eq!(guest_rusage::decode_metrics(&expected), Some(metrics));
    }

    // Catches truncating signed status or any of the three unsigned 64-bit fields.
    #[test]
    fn metrics_round_trip_preserves_full_bounded_values() {
        for status in [i32::MIN, -1, 0, 1, i32::MAX] {
            for value in [0, 1, u32::MAX as u64, (u32::MAX as u64) + 1, u64::MAX] {
                let metrics = Metrics {
                    wait4_user_cpu_us: value,
                    wait4_system_cpu_us: value.rotate_left(17),
                    wait4_max_rss_bytes: value.rotate_right(23),
                };
                let data = guest_rusage::encode(&NONCE, status, metrics);
                validate_payload(&data, &NONCE, guest_rusage::valid_length).unwrap();
                assert_eq!(decode_value(&data), status);
                assert_eq!(guest_rusage::decode_metrics(&data), Some(metrics));
                assert!(validate_payload(&data, &NONCE, ordinary_length).is_err());
            }
        }
    }

    // Catches relaxed metric bounds, nonce validation, or kind/length confusion.
    #[test]
    fn metrics_refuses_every_other_length_and_wrong_nonce() {
        let mut data = [0u8; 64];
        data[0] = EXIT_WITH_METRICS;
        data[1..17].copy_from_slice(&NONCE);
        for length in 0..=64 {
            assert_eq!(
                validate_payload(&data[..length], &NONCE, guest_rusage::valid_length).is_ok(),
                length == 45,
                "length {length}"
            );
        }
        data[1] ^= 1;
        assert!(validate_payload(&data[..45], &NONCE, guest_rusage::valid_length).is_err());
        data[1] ^= 1;
        for kind in [PREPARE, EXECUTE, READY, EXIT, FAULT, 0, 7, 255] {
            data[0] = kind;
            assert!(validate_payload(&data[..45], &NONCE, guest_rusage::valid_length).is_err());
        }
    }

    // Catches opt-in decoding that changes ordinary packet or descriptor semantics.
    #[test]
    fn metrics_receiver_keeps_ordinary_packets_and_rejects_metric_rights() {
        for kind in [PREPARE, EXECUTE, READY, EXIT, FAULT] {
            let data = encode_control(&NONCE, kind, -1);
            validate_payload(&data, &NONCE, guest_rusage::valid_length).unwrap();
            assert_eq!(guest_rusage::descriptor_count(kind), count(kind));
            assert_eq!(guest_rusage::decode_metrics(&data), None);
        }
        assert_eq!(guest_rusage::descriptor_count(EXIT_WITH_METRICS), Some(0));
        assert_eq!(guest_rusage::descriptor_count(7), None);
        assert_eq!(count(EXIT_WITH_METRICS), None);
    }
}
