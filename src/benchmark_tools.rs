/* SPDX-FileCopyrightText:  © 2025 Tobias Schmalz <github@choreutes.de>
 * SPDX-License-Identifier: MIT
 *
 * benchmark_tools.rs
 *
 * Defines some convenient helper functions.
 */

use crate::pqxdh_alice_plain;
use crate::pqxdh_bob_plain;
use crate::pqmudh_alice;
use crate::pqmudh_alice_with_prep;
use crate::pqmudh_bob;

use curve25519_dalek::EdwardsPoint;

use libsignal_protocol::{
    AliceSignalProtocolParameters,
    BobSignalProtocolParameters,
    IdentityKeyPair,
    KeyPair,
    PrivateKey,
    PublicKey,
};
use libsignal_protocol::kem;

use rand::{Rng, CryptoRng};

use std::hint::black_box;

use std::time::Instant;

/// Takes a libsignal private key and returns the raw 32B/256b representation.
pub(crate) fn private_key_bytes(private_key: &PrivateKey) -> [u8; 32] {
    private_key
        .serialize()
        .as_slice()
        .try_into()
        .expect("Private keys should always have the correct length")
}

/// Takes a libsignal public key and returns the raw 32B/256b representation.
pub(crate) fn public_key_bytes(public_key: &PublicKey) -> [u8; 32] {
    public_key
        .public_key_bytes()
        .try_into()
        .expect("Public keys should always have the correct length")
}

/// Outputs the sign of the Edwards point x * B for a private key x.
///
/// # Background:
///
/// A point P and its inverse element -P on an elliptic curve differ only by
/// the sign of their y-coordinates. Since the private key (discrete logarithm)
/// of P does not give this information away, we compute the full curve point
/// and output the sign.
/// Since the corresponding Montgomery point contains only the x-coordinate,
/// this information is lost in Montgomery arithmetic. Thus there are two
/// private keys for every public key here. However, only one of those two
/// will be clamped.
fn edwards_sign(private_key: &PrivateKey) -> u8 {
    EdwardsPoint::mul_base_clamped(private_key_bytes(private_key))
        .compress()
        .as_bytes()[31] >> 7
}

/// Generates a keypair with the positive sign for its Edwards y-coordinates
///
/// # Background:
///
/// During a MuDH key exchange both parties have to add three or more point
/// on the elliptic curve. This is possible only in Edwards coordinates which
/// cannot be recovered from Montgomery coordinates alone. Thus we establish
/// that all parties only use keys with positive y-coordinates.
/// To this end we resample keypairs until we find one with this property. We
/// cannot invert the private key modulo the group order since the result will
/// not be clamped and thus possibly vulnerable to small-subgroup and timing
/// attacks. However, in expectation we should find a good key within two
/// samples.
fn generate_keypair<R: Rng + CryptoRng>(rng: &mut R) -> KeyPair {
    loop {
        let key_pair = KeyPair::generate(rng);

        if edwards_sign(&key_pair.private_key) == 0 {
            return key_pair;
        }
    }
}

/// Generates session parameters for both Alice and Bob
pub fn setup_parameters<R: Rng + CryptoRng>(
    rng: &mut R,
    one_time_pre_key: bool,
    kyber: bool,
) -> (AliceSignalProtocolParameters, BobSignalProtocolParameters<'static>) {
    // Alice has two predetermined keypairs:
    // - identity keypair (IK_A)
    // - base keypair / ephemeral keypair (EK_A)
    let alice_identity_keypair: IdentityKeyPair = generate_keypair(rng).into();
    let alice_base_keypair: KeyPair = generate_keypair(rng);

    // Bob has four predetermined keypairs:
    // - identity keypair (IK_B)
    // - signed pre-keypair (SPK_B)
    // - one-time pre-keypair (OPK_B), if requested
    // - ratchet keypair, which is not important for pure X3DH/pqMuDH
    // as well as a Kyber pre-keypair, if requested.
    let bob_identity_keypair: IdentityKeyPair = generate_keypair(rng).into();
    let bob_signed_pre_keypair: KeyPair = generate_keypair(rng);
    let bob_one_time_pre_keypair: Option<KeyPair> =
        one_time_pre_key.then(|| generate_keypair(rng));
    let bob_ratchet_keypair: KeyPair = KeyPair::generate(rng);
    let bob_kyber_keypair: Option<kem::KeyPair> =
        kyber.then(|| kem::KeyPair::generate(kem::KeyType::Kyber1024, rng));

    let mut alice_parameters = AliceSignalProtocolParameters::new(
        alice_identity_keypair,
        alice_base_keypair,
        *bob_identity_keypair.identity_key(),
        bob_signed_pre_keypair.public_key,
        bob_ratchet_keypair.public_key
    );

    if let Some(bob_one_time_pre_keypair) = bob_one_time_pre_keypair {
        alice_parameters.set_their_one_time_pre_key(bob_one_time_pre_keypair.public_key);
    }

    if let Some(ref bob_kyber_keypair) = bob_kyber_keypair {
        alice_parameters.set_their_kyber_pre_key(&bob_kyber_keypair.public_key);
    }

    let bob_parameters = BobSignalProtocolParameters::new(
        bob_identity_keypair,
        bob_signed_pre_keypair,
        bob_one_time_pre_keypair,
        bob_ratchet_keypair,
        bob_kyber_keypair,
        *alice_identity_keypair.identity_key(),
        alice_base_keypair.public_key,
        None,
    );

    (alice_parameters, bob_parameters)
}

/// Run all four protocol implementations and measure their runtimes
///
/// Takes session parameters for Alice and Bob and a random number generator
/// (for Kyber ciphertext sampling) and returns the runtimes of:
/// - libsignal session initiation
/// - PQXDH key exchange
/// - pqMuDH key exchange
/// - pqMuDH key exchange with precomputation
pub fn one_shot_benchmark<R: Rng + CryptoRng>(
    parameters: &AliceSignalProtocolParameters,
    bob_parameters: &BobSignalProtocolParameters,
    rng: &mut R
) -> (u32, u32, u32, u32) {
    let libsignal_start = Instant::now();

    let benchmark_record = libsignal_protocol::initialize_alice_session_record(
        parameters,
        rng
    ).expect("record creation should succeed");

    // Prevent compiler from optimizing away the function call
    black_box(benchmark_record);

    let libsignal_time: u32 = libsignal_start
        .elapsed()
        .as_micros()
        .try_into()
        .expect("Computation took longer than an hour...");

    let pqxdh_plain_start = Instant::now();

    let (pqxdh_plain_key, kyber_ciphertext) = pqxdh_alice_plain(parameters, rng).expect("pqXDH key exchange should succeed");

    // Prevent compiler from optimizing away the function call
    black_box(pqxdh_plain_key);

    let pqxdh_plain_time: u32 = pqxdh_plain_start
        .elapsed()
        .as_micros()
        .try_into()
        .expect("Computation took longer than an hour...");

    let pqmudh_start = Instant::now();

    let (pqmudh_key, pqmudh_kyber_ciphertext) = pqmudh_alice(parameters, rng).expect("pqMuDH key exchange should succeed");

    // Prevent compiler from optimizing away the function call
    black_box(pqmudh_key);

    let pqmudh_time: u32 = pqmudh_start
        .elapsed()
        .as_micros()
        .try_into()
        .expect("Computation took longer than an hour...");

    let pqmudh_prep_start = Instant::now();

    let (pqmudh_prep_key, pqmudh_prep_kyber_ciphertext) = pqmudh_alice_with_prep(parameters, rng).expect("pqMuDH key exchange with prep. should succeed");

    // Prevent compiler from optimizing away the function call
    black_box(pqmudh_prep_key);

    let pqmudh_prep_time: u32 = pqmudh_prep_start
        .elapsed()
        .as_micros()
        .try_into()
        .expect("Computation took longer than an hour...");

    // Verify Bob's side of pqXDH agrees with Alice's, now that timing has concluded.
    let pqxdh_bob_key = pqxdh_bob_plain(bob_parameters, kyber_ciphertext.as_ref())
        .expect("Bob's pqXDH key exchange should succeed");

    assert_eq!(pqxdh_plain_key, pqxdh_bob_key, "Alice and Bob's pqXDH shared secrets disagree");

    // Verify Bob's side of pqMuDH agrees with both of Alice's variants, now
    // that timing has concluded. pqmudh_alice and pqmudh_alice_with_prep
    // each encapsulate their own Kyber ciphertext independently, so they are
    // checked against Bob's reference separately, each with its own
    // ciphertext, rather than against each other directly.
    let pqmudh_bob_key = pqmudh_bob(bob_parameters, pqmudh_kyber_ciphertext.as_ref())
        .expect("Bob's pqMuDH key exchange should succeed");

    assert_eq!(pqmudh_key, pqmudh_bob_key, "Alice's pqMuDH and Bob's shared secrets disagree");

    let pqmudh_prep_bob_key = pqmudh_bob(bob_parameters, pqmudh_prep_kyber_ciphertext.as_ref())
        .expect("Bob's pqMuDH key exchange should succeed");

    assert_eq!(pqmudh_prep_key, pqmudh_prep_bob_key, "Alice's pqMuDH (w/ prep.) and Bob's shared secrets disagree");

    (
        libsignal_time,
        pqxdh_plain_time,
        pqmudh_time,
        pqmudh_prep_time
    )
}

/// Compute mean and standard deviation of a vector of floating point numbers
pub fn vector_stats(vec: &Vec<f64>, len: &f64) -> (f64, f64) {
    let mean: f64 = vec.iter().sum::<f64>() / len;
    let variance: f64 = vec.iter().fold(0.0f64, |acc, val| acc + f64::powi(val - mean, 2)) / (len - 1.0f64);
    let std_dev: f64 = variance.sqrt();

    (mean, std_dev)
}
