/* SPDX-FileCopyrightText:  © 2025 Tobias Schmalz <github@choreutes.de>
 * SPDX-License-Identifier: MIT
 *
 * pqmudh_prep.rs
 *
 * Implementation of Alice's side of a (pq)MuDH key exchange
 * using precomputation of necessary group elements.
 */

use crate::GROUP_ORDER_BYTES;
use crate::benchmark_tools::{private_key_bytes, public_key_bytes};
use crate::derive_keys;

use curve25519_dalek::{
    EdwardsPoint,
    MontgomeryPoint,
};

use curve25519_dalek::traits::Identity;

use libsignal_protocol::{
    AliceSignalProtocolParameters,
    SignalProtocolError,
};
use libsignal_protocol::kem;

use num_bigint::BigUint;

use rand::{Rng, CryptoRng};

use sha2::{
    Sha256,
    Digest,
};

fn pre_compute_group_elements (
    ik_b: EdwardsPoint,
    spk_b: EdwardsPoint,
    opk_b_opt: Option<EdwardsPoint>,
) -> Vec<EdwardsPoint> {
    let mut result: Vec<EdwardsPoint> = Vec::with_capacity(16);

    result.push(EdwardsPoint::identity());
    result.push(spk_b);

    result.push(ik_b);
    result.push(spk_b + ik_b);

    result.push(result[0] + spk_b);
    result.push(result[1] + spk_b);
    result.push(result[2] + spk_b);
    result.push(result[3] + spk_b);

    if let Some(opk_b) = opk_b_opt {
        result.push(result[0] + opk_b);
        result.push(result[1] + opk_b);
        result.push(result[2] + opk_b);
        result.push(result[3] + opk_b);
        result.push(result[4] + opk_b);
        result.push(result[5] + opk_b);
        result.push(result[6] + opk_b);
        result.push(result[7] + opk_b);
    }

    result
}

/// Compute Alice's side of a pqMuDH key exchange with precomputation
///
/// Takes Alice's protocol parameters and a random number generator and
/// outputs a shared key and a Kyber ciphertext, if Alice's parameters
/// contained a Kyber public key for Bob. The random number generator is
/// needed to sample the Kyber ciphertext.
///
/// This is our proposed improvement over PQXDH that computes a single shared
/// elliptic curve point instead of multiple separate DH operations. This
/// implementation also leverages precomputation of all possible curve points
/// to speed up the loop later on.
///
/// Note: We did not implement Bob's side of the protocol again since we compute
/// the same shared secret as pqMuDH without precomputation.
pub fn pqmudh_alice_with_prep<R: Rng + CryptoRng>(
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

    let alpha_1_bytes: [u8; 32] = hasher.clone().chain_update([1u8]).finalize().into();
    let alpha_2_bytes: [u8; 32] = hasher.clone().chain_update([2u8]).finalize().into();
    let alpha_3_bytes: [u8; 32] = hasher.clone().chain_update([3u8]).finalize().into();

    let exp_1_num: BigUint = (BigUint::from_bytes_le(&alpha_1_bytes) * &ik_a_private_num) % &group_order;
    let exp_2_num: BigUint = (BigUint::from_bytes_le(&alpha_2_bytes) * &ek_a_private_num) % &group_order;
    let exp_3_num: BigUint = (BigUint::from_bytes_le(&alpha_3_bytes) * &ek_a_private_num) % &group_order;

    let mut exp_1_bytes: Vec<u8> = exp_1_num.to_bytes_le();
    let mut exp_2_bytes: Vec<u8> = exp_2_num.to_bytes_le();
    let mut exp_3_bytes: Vec<u8> = exp_3_num.to_bytes_le();

    exp_1_bytes.resize(32, 0u8);
    exp_2_bytes.resize(32, 0u8);
    exp_3_bytes.resize(32, 0u8);

    assert_eq!(exp_1_bytes.len(), 32);
    assert_eq!(exp_2_bytes.len(), 32);
    assert_eq!(exp_3_bytes.len(), 32);

    let pre_computation = pre_compute_group_elements(ik_b, spk_b, opk_b_opt);

    // Initialize shared secret to neutral element before starting computation.
    let mut shared_point = EdwardsPoint::identity();

    // Iterate over individual bits of the calculated exponents,
    // starting with the most significant bit.
    for i in (0..32).rev() {
        for j in (0..8).rev() {
            // EdwardsPoint::double is crate-private in curve25519-dalek;
            // the group trait exposes the same dedicated doubling.
            shared_point = group::Group::double(&shared_point);

            let mut index: usize = 0;

            if (exp_1_bytes[i] & 1u8 << j) != 0u8 {
                index += 1;
            }

            if (exp_2_bytes[i] & 1u8 << j) != 0u8 {
                index += 2;
            }

            if (exp_3_bytes[i] & 1u8 << j) != 0u8 {
                index += 4;
            }

            if let Some(ref exp_4_bytes) = exp_4_opt {
                if (exp_4_bytes[i] & 1u8 << j) != 0u8 {
                    index += 8;
                }
            }

            shared_point += pre_computation[index];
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
