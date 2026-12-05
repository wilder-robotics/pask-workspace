// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Wilder Management Inc. (d/b/a Wilder Robotics) <rob@wilder-robotics.com>
// pask-wire is licensed Apache-2.0. No commercial agreement is required to use,
// modify or redistribute it; see LICENSING.md in the workspace root.

//! End-to-end producer and verifier tests.

use ed25519_dalek::SigningKey;
use pask_wire::{
    Payload, produce_ed25519,
    testvectors::{MINIMAL_CHAIN_HASH, MINIMAL_VALID_JCS, MINIMAL_VALID_PAYLOAD},
    verify_ed25519,
};

/// Test-only random key setup. ed25519-dalek 3 uses rand_core 0.10, which the
/// existing rand_core 0.6 `OsRng` does not satisfy. The same secure OS random
/// source fills a fresh 32-byte seed, and the raw-seed constructor builds the
/// key, exactly as `SigningKey::generate` does internally.
fn random_test_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
    SigningKey::from_bytes(&seed)
}

#[test]
fn produce_serialize_parse_verify_round_trip() {
    let payload = Payload::from_json_for_production(MINIMAL_VALID_PAYLOAD.as_bytes()).unwrap();
    assert_eq!(payload.chain_hash(), MINIMAL_CHAIN_HASH);
    assert_eq!(payload.to_jcs().unwrap(), MINIMAL_VALID_JCS.as_bytes());

    let key = random_test_signing_key();
    let statement = produce_ed25519(&payload, payload.witness_key(), &key).unwrap();
    let verified = verify_ed25519(&statement, &key.verifying_key()).unwrap();
    assert_eq!(verified, payload);
}

#[cfg(feature = "es256")]
#[test]
fn es256_round_trip() {
    let payload = Payload::from_json_for_production(MINIMAL_VALID_PAYLOAD.as_bytes()).unwrap();
    // p256 0.14 generates keys with rand_core 0.10. This fixed scalar stays
    // inside the P-256 scalar field and exercises the same sign-then-verify path.
    let key = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let statement = pask_wire::produce_es256(&payload, payload.witness_key(), &key).unwrap();
    let verified = pask_wire::verify_es256(&statement, key.verifying_key()).unwrap();
    assert_eq!(verified, payload);
}
