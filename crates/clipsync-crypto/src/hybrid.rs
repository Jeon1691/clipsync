// Copyright the ClipSync contributors.
// SPDX-License-Identifier: MIT
//! Ephemeral ML-KEM-768 for pairing. Neither party persists the KEM key pair.
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    MlKem768,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Sent by the joiner alongside its commitment, before seeing the creator's message.
pub struct KemOffer(DecapsulationKey);

/// The secret and public transcript contribution produced by one KEM exchange.
pub struct KemContribution {
    pub(crate) secret: Zeroizing<ml_kem::SharedKey>,
    pub(crate) context: [u8; 32],
}

fn contribution(pk: &[u8], ct: &[u8], secret: ml_kem::SharedKey) -> KemContribution {
    // Both public inputs are fixed length and validated by the ML-KEM implementation.
    let context = Sha256::new()
        .chain_update(b"clipsync/v1/ml-kem-768")
        .chain_update(pk)
        .chain_update(ct)
        .finalize()
        .into();
    KemContribution {
        secret: Zeroizing::new(secret),
        context,
    }
}

impl KemOffer {
    pub fn generate() -> (Self, Vec<u8>) {
        let (dk, ek) = MlKem768::generate_keypair();
        (Self(dk), ek.to_bytes().to_vec())
    }

    /// Consume the offer even on invalid input. Key confirmation authenticates the result.
    pub fn finish(self, response: &[u8]) -> Result<KemContribution> {
        let ct = Ciphertext::try_from(response)
            .map_err(|_| CryptoError::Pairing("invalid ML-KEM-768 ciphertext length"))?;
        Ok(contribution(
            &self.0.encapsulation_key().to_bytes(),
            response,
            self.0.decapsulate(&ct),
        ))
    }
}

/// Creator response to the joiner's ephemeral public key.
pub fn answer_kem(offer: &[u8]) -> Result<(Vec<u8>, KemContribution)> {
    let ek = EncapsulationKey::new_from_slice(offer)
        .map_err(|_| CryptoError::Pairing("invalid ML-KEM-768 public key"))?;
    let (ct, secret) = ek.encapsulate();
    Ok((ct.to_vec(), contribution(offer, &ct, secret)))
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn kem_round_trip_and_invalid_inputs() {
        let (offer, pk) = KemOffer::generate();
        let (ct, a) = answer_kem(&pk).unwrap();
        assert_eq!((pk.len(), ct.len()), (1184, 1088));
        let b = offer.finish(&ct).unwrap();
        assert!(a.secret == b.secret);
        assert_eq!(a.context, b.context);
        assert!(answer_kem(&pk[1..]).is_err());
        assert!(answer_kem(&[0xff; 1184]).is_err());
        assert!(KemOffer::generate().0.finish(&ct[1..]).is_err());
    }
}
