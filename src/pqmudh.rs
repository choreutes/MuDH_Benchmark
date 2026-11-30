/* SPDX-FileCopyrightText:  © 2025 Tobias Schmalz <github@choreutes.de>
 * SPDX-License-Identifier: MIT
 *
 * pqmudh.rs
 *
 * Implementation of Alice's side of a (pq)MuDH key exchange.
 */

use crate::GROUP_ORDER_BYTES;
use crate::benchmark_tools::{private_key_bytes, public_key_bytes};
use crate::derive_keys;

use curve25519_dalek::{
    EdwardsPoint,
    MontgomeryPoint,
    Scalar,
};

use curve25519_dalek::traits::Identity;

use libsignal_protocol::{
    AliceSignalProtocolParameters,
    BobSignalProtocolParameters,
    SignalProtocolError,
};
use libsignal_protocol::kem;

use num_bigint::BigUint;

use rand::{Rng, CryptoRng};

use sha2::{
    Sha256,
    Digest,
};

/// Compute Alice's side of a pqMuDH key exchange
///
/// Takes Alice's protocol parameters and a random number generator and
/// outputs a shared key and a Kyber ciphertext, if Alice's parameters
/// contained a Kyber public key for Bob. The random number generator is
/// needed to sample the Kyber ciphertext.
///
/// This is our proposed improvement over PQXDH that computes a single shared
/// elliptic curve point instead of multiple separate DH operations.
pub fn pqmudh_alice<R: Rng + CryptoRng>(
    parameters: &AliceSignalProtocolParameters,
    rng: &mut R
) -> Result<([u8; 64], Option<kem::SerializedCiphertext>), Box<dyn std::error::Error>> {
    let mut secrets = Vec::with_capacity(32 * 3);

    secrets.extend_from_slice(&[0xFFu8; 32]); // "discontinuity bytes"

    // This cannot be turned into a constant
    // because the coversion function is not declared constant.
    let group_order: BigUint = BigUint::from_bytes_le(&GROUP_ORDER_BYTES);

    // Initialize a Sha2 hasher object to compute randomizers.
    let mut hasher = Sha256::new();

    // Extract Alice's public identity key.
    let ik_a_public_bytes = public_key_bytes(parameters.our_identity_key_pair().public_key());

    // Feed Alice's public identity key into the hasher.
    hasher.update(ik_a_public_bytes);

    // Extract Bob's public identity key.
    let ik_b_bytes = public_key_bytes(parameters.their_identity_key().public_key());

    // Feed Bob's public identity key into the hasher.
    hasher.update(ik_b_bytes);

    // Bob's identity key also needs to be converted into Edwards form.
    // We arbitrarily choose the positive sign for the curve point.
    let ik_b: EdwardsPoint = MontgomeryPoint(ik_b_bytes)
        .to_edwards(0)
        .expect("Conversion to Edwards points should be possible");

    // Extract Alice's public ephemeral key.
    let ek_a_public_bytes = public_key_bytes(&parameters.our_base_key_pair().public_key);

    // Feed Alice's public ephemeral key into the hasher.
    hasher.update(ek_a_public_bytes);

    // Extract Bob's public signed pre-key.
    let spk_b_bytes = public_key_bytes(parameters.their_signed_pre_key());

    // Feed Bob's public signed pre-key to the hasher.
    hasher.update(spk_b_bytes);

    // Bob's signed pre-key also needs to be converted into Edwards form.
    // We arbitrarily choose the positive sign for the curve point.
    let spk_b: EdwardsPoint = MontgomeryPoint(spk_b_bytes)
        .to_edwards(0)
        .expect("Conversion to Edwards points should be possible");

    // Extract Alice's private identity key in byte form.
    let ik_a_private_bytes = private_key_bytes(parameters.our_identity_key_pair().private_key());

    let ik_a_private_num: BigUint = BigUint::from_bytes_le(&ik_a_private_bytes);

    // Extract Alice's private ephemeral key in byte form.
    let ek_a_private_bytes = private_key_bytes(&parameters.our_base_key_pair().private_key);

    let ek_a_private_num: BigUint = BigUint::from_bytes_le(&ek_a_private_bytes);

    let mut exp_4_opt: Option<Vec<u8>> = None;
    let mut opk_b_opt: Option<EdwardsPoint> = None;

    if let Some(opk_b_temp) = parameters.their_one_time_pre_key() {
        let opk_b_bytes = public_key_bytes(opk_b_temp);

        hasher.update(opk_b_bytes);

        let alpha_4_bytes: [u8; 32] = hasher.clone().chain_update([4u8]).finalize().into();
        let exp_4_num: BigUint = (BigUint::from_bytes_le(&alpha_4_bytes) * &ek_a_private_num) % &group_order;
        let mut exp_4_bytes: Vec<u8> = exp_4_num.to_bytes_le();

        exp_4_bytes.resize(32, 0u8);

        assert_eq!(exp_4_bytes.len(), 32);

        exp_4_opt = Some(exp_4_bytes);

        let opk_b: EdwardsPoint = MontgomeryPoint(opk_b_bytes)
            .to_edwards(0)
            .expect("Conversion to Edwards points should be possible");

        opk_b_opt = Some(opk_b);
    }

    // Compute randomizers from the hash function
    let alpha_1_bytes: [u8; 32] = hasher.clone().chain_update([1u8]).finalize().into();
    let alpha_2_bytes: [u8; 32] = hasher.clone().chain_update([2u8]).finalize().into();
    let alpha_3_bytes: [u8; 32] = hasher.clone().chain_update([3u8]).finalize().into();

    // Convert randomizers to numbers and multiply by private keys
    let mut exp_1_num: BigUint = BigUint::from_bytes_le(&alpha_1_bytes) * &ik_a_private_num;
    let mut exp_2_num: BigUint = BigUint::from_bytes_le(&alpha_2_bytes) * &ek_a_private_num;
    let exp_3_num: BigUint = BigUint::from_bytes_le(&alpha_3_bytes) * &ek_a_private_num;

    // Optimize calculation, since exp_1 and exp_3 affect the same public key of Bob
    exp_1_num += exp_3_num;

    // Reduce exponents by the order of the group
    exp_1_num %= &group_order;
    exp_2_num %= &group_order;

    let mut exp_1_bytes: Vec<u8> = exp_1_num.to_bytes_le();
    let mut exp_2_bytes: Vec<u8> = exp_2_num.to_bytes_le();
    // let mut exp_3_bytes: Vec<u8> = exp_3_num.to_bytes_le();

    exp_1_bytes.resize(32, 0u8);
    exp_2_bytes.resize(32, 0u8);
    // exp_3_bytes.resize(32, 0u8);

    assert_eq!(exp_1_bytes.len(), 32);
    assert_eq!(exp_2_bytes.len(), 32);
    // assert_eq!(exp_3_bytes.len(), 32);

    // Initialize shared secret to neutral element before starting computation.
    let mut shared_point = EdwardsPoint::identity();

    // Iterate over individual bits of the calculated exponents,
    // starting with the most significant bit.
    for i in (0..32).rev() {
        for j in (0..8).rev() {
            // EdwardsPoint::double is crate-private in curve25519-dalek;
            // the group trait exposes the same dedicated doubling.
            shared_point = group::Group::double(&shared_point);

            if (exp_1_bytes[i] & 1u8 << j) != 0u8 {
                shared_point += spk_b;
            }

            if (exp_2_bytes[i] & 1u8 << j) != 0u8 {
                shared_point += ik_b;
            }

            // if (exp_3_bytes[i] & 1u8 << j) != 0u8 {
            //     shared_point += spk_b;
            // }

            if let Some(ref exp_4_bytes) = exp_4_opt {
                if (exp_4_bytes[i] & 1u8 << j) != 0u8 {
                    shared_point += opk_b_opt.unwrap();
                }
            }
        }
    }

    secrets.extend_from_slice(shared_point.compress().as_bytes());

    let kyber_ciphertext = parameters
        .their_kyber_pre_key()
        .map(|kyber_public| {
            let (ss, ct) = kyber_public.encapsulate(rng)?;
            secrets.extend_from_slice(ss.as_ref());
            Ok::<_, SignalProtocolError>(ct)
        })
        .transpose()?;
    let has_kyber = parameters.their_kyber_pre_key().is_some();

    let shared_secret: [u8; 64] = derive_keys(has_kyber, &secrets);

    Ok((shared_secret, kyber_ciphertext))
}

/// Compute Bob's side of a pqMuDH key exchange
///
/// Takes Bob's protocol parameters and optionally a Kyber ciphertext and
/// outputs a shared secret. It uses scalar multiplication from
/// `curve25519_dalek` instead of a manually controlled loop, so it can serve
/// as a sanity check for both `pqmudh_alice` and `pqmudh_alice_with_prep`.
/// Bob's side does not need a random number generator since it does not sample
/// a Kyber ciphertext.
pub fn pqmudh_bob(
    bob_parameters: &BobSignalProtocolParameters,
    their_kyber_ciphertext: Option<&kem::SerializedCiphertext>,
) -> Result<[u8; 64], Box<dyn std::error::Error>> {
    let mut secrets = Vec::with_capacity(32 * 2);

    secrets.extend_from_slice(&[0xFFu8; 32]); // "discontinuity bytes"

    let ik_a_bytes = public_key_bytes(bob_parameters.their_identity_key().public_key());
    let ik_b_bytes = public_key_bytes(bob_parameters.our_identity_key_pair().public_key());
    let ek_a_bytes = public_key_bytes(bob_parameters.their_base_key());
    let spk_b_bytes = public_key_bytes(&bob_parameters.our_signed_pre_key_pair().public_key);

    // Same hash input as Alice's side: IK_A, IK_B, EK_A, SPK_B and, if present, OPK_B.
    let mut hasher = Sha256::new();

    hasher.update(ik_a_bytes);
    hasher.update(ik_b_bytes);
    hasher.update(ek_a_bytes);
    hasher.update(spk_b_bytes);

    if let Some(opk_b_keypair) = bob_parameters.our_one_time_pre_key_pair() {
        hasher.update(public_key_bytes(&opk_b_keypair.public_key));
    }

    let alpha = |i: u8| -> Scalar {
        let alpha_bytes: [u8; 32] = hasher.clone().chain_update([i]).finalize().into();
        Scalar::from_bytes_mod_order(alpha_bytes)
    };

    // Bob converts Alice's keys with the positive sign, as Alice does with his.
    let ik_a: EdwardsPoint = MontgomeryPoint(ik_a_bytes)
        .to_edwards(0)
        .expect("Conversion to Edwards points should be possible");
    let ek_a: EdwardsPoint = MontgomeryPoint(ek_a_bytes)
        .to_edwards(0)
        .expect("Conversion to Edwards points should be possible");

    // Bob's own keys are generated with the positive sign (see
    // `benchmark_tools::setup_parameters`), so his raw private scalars
    // already match the points Alice derives from his public keys.
    let ik_b: Scalar = Scalar::from_bytes_mod_order(private_key_bytes(bob_parameters.our_identity_key_pair().private_key()));
    let spk_b: Scalar = Scalar::from_bytes_mod_order(private_key_bytes(&bob_parameters.our_signed_pre_key_pair().private_key));

    assert_eq!(EdwardsPoint::mul_base(&ik_b), MontgomeryPoint(ik_b_bytes).to_edwards(0).unwrap());
    assert_eq!(EdwardsPoint::mul_base(&spk_b), MontgomeryPoint(spk_b_bytes).to_edwards(0).unwrap());

    let mut shared_point: EdwardsPoint =
        alpha(1) * spk_b * ik_a
        + alpha(2) * ik_b * ek_a
        + alpha(3) * spk_b * ek_a;

    if let Some(opk_b_keypair) = bob_parameters.our_one_time_pre_key_pair() {
        let opk_b: Scalar = Scalar::from_bytes_mod_order(private_key_bytes(&opk_b_keypair.private_key));

        shared_point += alpha(4) * opk_b * ek_a;
    }

    secrets.extend_from_slice(shared_point.compress().as_bytes());

    if let (Some(our_kyber_pre_key), Some(their_kyber_ciphertext)) =
        (bob_parameters.our_kyber_pre_key_pair(), their_kyber_ciphertext)
    {
        secrets.extend_from_slice(&our_kyber_pre_key.secret_key.decapsulate(their_kyber_ciphertext)?);
    }

    let has_kyber = their_kyber_ciphertext.is_some();

    Ok(derive_keys(has_kyber, &secrets))
}
