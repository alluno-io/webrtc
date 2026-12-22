//! X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem) using aws-lc-rs.

use aws_lc_rs::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};

use super::super::{ActiveKeyExchange, SupportedKxGroup};
use crate::buffer::Buf;
use crate::types::NamedGroup;
use crate::{CryptoError, CryptoOperation};

const GROUP: NamedGroup = NamedGroup::X25519MlKem768;
const X25519_LEN: usize = 32;
const KEM_KEY_LEN: usize = 1184;
const KEM_CIPHERTEXT_LEN: usize = 1088;
const KEM_SEED_LEN: usize = 32;
const KEM_MODULUS: u16 = 3329;

struct HybridKeyExchange {
    kem: DecapsulationKey,
    x25519: EphemeralPrivateKey,
    share: Buf,
}

impl std::fmt::Debug for HybridKeyExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKeyExchange")
            .field("share_len", &self.share.len())
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for HybridKeyExchange {
    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn complete(self: Box<Self>, peer_pub: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        if peer_pub.len() != KEM_CIPHERTEXT_LEN + X25519_LEN {
            return Err(CryptoError::InvalidPublicKey(GROUP));
        }
        let (ciphertext, peer_x25519) = peer_pub.split_at(KEM_CIPHERTEXT_LEN);
        let kem_secret = self
            .kem
            .decapsulate(Ciphertext::from(ciphertext))
            .map_err(|_| CryptoError::InvalidPublicKey(GROUP))?;
        out.clear();
        out.extend_from_slice(kem_secret.as_ref());
        agree(self.x25519, peer_x25519, out)
    }

    fn group(&self) -> NamedGroup {
        GROUP
    }
}

/// The hybrid of ML-KEM-768 and X25519.
#[derive(Debug)]
pub(super) struct X25519MlKem768Kx;

impl SupportedKxGroup for X25519MlKem768Kx {
    fn name(&self) -> NamedGroup {
        GROUP
    }

    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let kem = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
        let kem_key = kem
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
        buf.clear();
        buf.extend_from_slice(kem_key.as_ref());
        let x25519 = ephemeral(&mut buf)?;
        Ok(Box::new(HybridKeyExchange {
            kem,
            x25519,
            share: buf,
        }))
    }

    fn server_exchange(
        &self,
        peer_share: &[u8],
        share: &mut Buf,
        secret: &mut Buf,
    ) -> Result<(), CryptoError> {
        if peer_share.len() != KEM_KEY_LEN + X25519_LEN {
            return Err(CryptoError::InvalidPublicKey(GROUP));
        }
        let (kem_key, peer_x25519) = peer_share.split_at(KEM_KEY_LEN);
        if !is_reduced(&kem_key[..KEM_KEY_LEN - KEM_SEED_LEN]) {
            return Err(CryptoError::InvalidPublicKey(GROUP));
        }
        let (ciphertext, kem_secret) = EncapsulationKey::new(&ML_KEM_768, kem_key)
            .map_err(|_| CryptoError::InvalidPublicKey(GROUP))?
            .encapsulate()
            .map_err(|_| CryptoError::OperationFailed(CryptoOperation::CompleteKeyExchange))?;
        share.clear();
        share.extend_from_slice(ciphertext.as_ref());
        let x25519 = ephemeral(share)?;
        secret.clear();
        secret.extend_from_slice(kem_secret.as_ref());
        agree(x25519, peer_x25519, secret)
    }
}

/// Whether every 12-bit coefficient of an ML-KEM key vector is below the modulus, which FIPS 203
/// section 7.2 has a server check before it uses the key.
fn is_reduced(vector: &[u8]) -> bool {
    let (triples, rest) = vector.as_chunks::<3>();
    rest.is_empty()
        && triples.iter().all(|&[a, b, c]| {
            let first = u16::from(a) | (u16::from(b & 0x0f) << 8);
            let second = u16::from(b >> 4) | (u16::from(c) << 4);
            first < KEM_MODULUS && second < KEM_MODULUS
        })
}

/// Generates an X25519 key and appends its public half to `share`.
fn ephemeral(share: &mut Buf) -> Result<EphemeralPrivateKey, CryptoError> {
    let private_key = EphemeralPrivateKey::generate(&X25519, &aws_lc_rs::rand::SystemRandom::new())
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::GenerateEphemeralKey))?;
    let public_key = private_key
        .compute_public_key()
        .map_err(|_| CryptoError::OperationFailed(CryptoOperation::ComputePublicKey))?;
    share.extend_from_slice(public_key.as_ref());
    Ok(private_key)
}

/// Appends the X25519 secret to `out`, refusing a peer key that contributes nothing.
fn agree(own: EphemeralPrivateKey, peer: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
    agree_ephemeral(own, UnparsedPublicKey::new(&X25519, peer), (), |secret| {
        out.extend_from_slice(secret);
        Ok(())
    })
    .map_err(|()| CryptoError::InvalidPublicKey(GROUP))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_share() -> (Box<dyn ActiveKeyExchange>, Vec<u8>) {
        let client = X25519MlKem768Kx
            .start_exchange(Buf::new())
            .expect("start key exchange");
        let share = client.pub_key().to_vec();
        (client, share)
    }

    fn answer(share: &[u8]) -> Result<(Buf, Buf), CryptoError> {
        let (mut own, mut secret) = (Buf::new(), Buf::new());
        X25519MlKem768Kx.server_exchange(share, &mut own, &mut secret)?;
        Ok((own, secret))
    }

    #[test]
    fn both_sides_reach_the_same_secret() {
        let (client, share) = client_share();
        assert_eq!(share.len(), 1216);
        let (own, secret) = answer(&share).expect("server exchange");
        assert_eq!((own.len(), secret.len()), (1120, 64));
        let mut out = Buf::new();
        client.complete(&own, &mut out).expect("complete");
        assert_eq!(&out[..], &secret[..]);
    }

    #[test]
    fn the_secret_holds_the_kem_half_first() {
        let kem = DecapsulationKey::generate(&ML_KEM_768).unwrap();
        let mut share = Buf::new();
        share.extend_from_slice(
            kem.encapsulation_key()
                .unwrap()
                .key_bytes()
                .unwrap()
                .as_ref(),
        );
        ephemeral(&mut share).unwrap();
        let (own, secret) = answer(&share).expect("server exchange");
        let half = kem
            .decapsulate(Ciphertext::from(&own[..KEM_CIPHERTEXT_LEN]))
            .unwrap();
        assert_eq!(&secret[..32], half.as_ref());
    }

    #[test]
    fn a_share_of_another_length_is_refused() {
        let (_, share) = client_share();
        for len in [0, 32, 1184, 1215] {
            assert_eq!(
                answer(&share[..len]).unwrap_err(),
                CryptoError::InvalidPublicKey(GROUP)
            );
        }
        for len in [0, 32, 1088, 1119] {
            let (client, _) = client_share();
            assert_eq!(
                client.complete(&share[..len], &mut Buf::new()),
                Err(CryptoError::InvalidPublicKey(GROUP))
            );
        }
    }

    #[test]
    fn a_key_beyond_the_modulus_is_refused() {
        for (at, bytes) in [(0, [0x01, 0x0d]), (1, [0x10, 0xd0]), (1149, [0xff, 0xff])] {
            let (_, mut share) = client_share();
            share[at..at + 2].copy_from_slice(&bytes);
            assert_eq!(
                answer(&share).unwrap_err(),
                CryptoError::InvalidPublicKey(GROUP),
                "at {at}"
            );
        }
    }

    #[test]
    fn an_x25519_key_that_adds_nothing_is_refused() {
        let (_, mut share) = client_share();
        share[KEM_KEY_LEN..].fill(0);
        assert_eq!(
            answer(&share).unwrap_err(),
            CryptoError::InvalidPublicKey(GROUP)
        );
        let (client, share) = client_share();
        let (own, _) = answer(&share).unwrap();
        let mut own = own.to_vec();
        own[KEM_CIPHERTEXT_LEN..].fill(0);
        assert_eq!(
            client.complete(&own, &mut Buf::new()),
            Err(CryptoError::InvalidPublicKey(GROUP))
        );
    }
}
