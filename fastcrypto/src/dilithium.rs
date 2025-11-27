// fastcrypto/src/dilithium.rs
// Copyright (c) 2024
// SPDX-License-Identifier: Apache-2.0

//! Post-quantum CRYSTALS-Dilithium signature scheme implementation.
//!
//! This module provides Dilithium2 signatures for quantum-resistant cryptography.
//!
//! # Example
//! ```rust
//! use fastcrypto::dilithium::*;
//! use fastcrypto::traits::{KeyPair, Signer, VerifyingKey};
//! use rand::thread_rng;
//!
//! let kp = DilithiumKeyPair::generate(&mut thread_rng());
//! let message: &[u8] = b"Hello, world!";
//! let signature = kp.sign(message);
//! assert!(kp.public().verify(message, &signature).is_ok());
//! ```

use std::fmt::{self, Debug, Display};
use std::str::FromStr;

use once_cell::sync::OnceCell;
use pqcrypto_dilithium::dilithium2;
use pqcrypto_traits::sign::{PublicKey as PqPublicKey, SecretKey as PqSecretKey, DetachedSignature};

use crate::encoding::{Base64, Encoding};
use crate::error::FastCryptoError::{self, InvalidInput, InvalidSignature};
use crate::traits::{
    AllowedRng, Authenticator, EncodeDecodeBase64, KeyPair, SigningKey, Signer,
    ToFromBytes, VerifyingKey,
};
use crate::serialize_deserialize_with_to_from_bytes;

// Dilithium2 參數（NIST Level 2 安全性）
// Dilithium2 parameters (NIST Level 2 security)
// 這些值來自 pqcrypto-dilithium 0.5.0 的 ffi.rs
// These values come from pqcrypto-dilithium 0.5.0's ffi.rs
pub const DILITHIUM_PUBLIC_KEY_LENGTH: usize = 1312;
pub const DILITHIUM_PRIVATE_KEY_LENGTH: usize = 2560;  // PQCLEAN_DILITHIUM2_CLEAN_CRYPTO_SECRETKEYBYTES
pub const DILITHIUM_SIGNATURE_LENGTH: usize = 2420;
// KeyPair 需要同時儲存公鑰和私鑰，因為無法從私鑰推導出公鑰
// KeyPair needs to store both public key and private key, as public key cannot be derived from private key
pub const DILITHIUM_KEYPAIR_LENGTH: usize = DILITHIUM_PUBLIC_KEY_LENGTH + DILITHIUM_PRIVATE_KEY_LENGTH;

/// Dilithium public key
#[derive(Clone)]
pub struct DilithiumPublicKey {
    pub pk: dilithium2::PublicKey,
    pub bytes: OnceCell<[u8; DILITHIUM_PUBLIC_KEY_LENGTH]>,
}

impl PartialEq for DilithiumPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for DilithiumPublicKey {}

/// Dilithium private key
///
/// 注意：由於 pqcrypto 的 SecretKey 沒有實作 Zeroize trait，
/// 我們無法使用 ZeroizeOnDrop derive macro。
/// 私鑰的記憶體清零需要依賴 pqcrypto 庫本身的實作。
///
/// Note: Since pqcrypto's SecretKey doesn't implement Zeroize trait,
/// we cannot use ZeroizeOnDrop derive macro.
/// Memory zeroization of the private key depends on pqcrypto library's own implementation.
pub struct DilithiumPrivateKey {
    pub sk: dilithium2::SecretKey,
    pub bytes: OnceCell<[u8; DILITHIUM_PRIVATE_KEY_LENGTH]>,
}

/// Dilithium key pair
#[derive(Debug)]
pub struct DilithiumKeyPair {
    pub public: DilithiumPublicKey,
    pub private: DilithiumPrivateKey,
    pub bytes: OnceCell<[u8; DILITHIUM_KEYPAIR_LENGTH]>,
}

/// Dilithium signature
#[derive(Clone)]
pub struct DilithiumSignature {
    pub sig: dilithium2::DetachedSignature,
    pub bytes: OnceCell<[u8; DILITHIUM_SIGNATURE_LENGTH]>,
}

// ============ DilithiumPrivateKey 實作 ============
// ============ DilithiumPrivateKey Implementation ============

impl Debug for DilithiumPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不要洩露私鑰內容
        // Do not leak private key content
        write!(f, "<DilithiumPrivateKey>")
    }
}

impl PartialEq for DilithiumPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for DilithiumPrivateKey {}

impl SigningKey for DilithiumPrivateKey {
    type PubKey = DilithiumPublicKey;
    type Sig = DilithiumSignature;
    const LENGTH: usize = DILITHIUM_PRIVATE_KEY_LENGTH;
}

impl ToFromBytes for DilithiumPrivateKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        if bytes.len() != DILITHIUM_PRIVATE_KEY_LENGTH {
            return Err(InvalidInput);
        }
        let sk = dilithium2::SecretKey::from_bytes(bytes).map_err(|_| InvalidInput)?;
        Ok(DilithiumPrivateKey {
            sk,
            bytes: OnceCell::new(),
        })
    }
}

impl AsRef<[u8]> for DilithiumPrivateKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get_or_init(|| {
            let bytes: &[u8] = self.sk.as_bytes();
            let mut arr = [0u8; DILITHIUM_PRIVATE_KEY_LENGTH];
            arr.copy_from_slice(bytes);
            arr
        })
    }
}

serialize_deserialize_with_to_from_bytes!(DilithiumPrivateKey, DILITHIUM_PRIVATE_KEY_LENGTH);

// ============ DilithiumPublicKey 實作 ============
// ============ DilithiumPublicKey Implementation ============

impl Debug for DilithiumPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl Display for DilithiumPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl std::hash::Hash for DilithiumPublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.as_ref().hash(state);
    }
}

impl PartialOrd for DilithiumPublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DilithiumPublicKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_ref().cmp(other.as_ref())
    }
}

impl ToFromBytes for DilithiumPublicKey {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        if bytes.len() != DILITHIUM_PUBLIC_KEY_LENGTH {
            return Err(InvalidInput);
        }
        let pk = dilithium2::PublicKey::from_bytes(bytes).map_err(|_| InvalidInput)?;
        Ok(DilithiumPublicKey {
            pk,
            bytes: OnceCell::new(),
        })
    }
}

impl AsRef<[u8]> for DilithiumPublicKey {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get_or_init(|| {
            let bytes: &[u8] = self.pk.as_bytes();
            let mut arr = [0u8; DILITHIUM_PUBLIC_KEY_LENGTH];
            arr.copy_from_slice(bytes);
            arr
        })
    }
}

impl<'a> From<&'a DilithiumPrivateKey> for DilithiumPublicKey {
    fn from(private: &'a DilithiumPrivateKey) -> Self {
        // 注意：Dilithium 私鑰結構為 (ρ, K, tr, s1, s2, t0)
        // 公鑰結構為 (ρ, t1)
        // 這兩者不能直接轉換！
        //
        // PQClean 的實作中，私鑰的末尾 1312 bytes 包含公鑰
        // 參考：pqclean/crypto_sign/dilithium2/clean/sign.c
        //
        // Note: Dilithium private key structure is (ρ, K, tr, s1, s2, t0)
        // Public key structure is (ρ, t1)
        // These cannot be directly converted!
        //
        // In PQClean implementation, the last 1312 bytes of private key contain the public key
        // Reference: pqclean/crypto_sign/dilithium2/clean/sign.c
        let sk_bytes = private.as_ref();
        let pk_bytes = &sk_bytes[DILITHIUM_PRIVATE_KEY_LENGTH - DILITHIUM_PUBLIC_KEY_LENGTH..];
        DilithiumPublicKey::from_bytes(pk_bytes).expect("Invalid private key structure")
    }
}

impl From<DilithiumPrivateKey> for DilithiumKeyPair {
    fn from(private: DilithiumPrivateKey) -> Self {
        let public = DilithiumPublicKey::from(&private);
        DilithiumKeyPair {
            public,
            private,
            bytes: OnceCell::new(),
        }
    }
}

impl VerifyingKey for DilithiumPublicKey {
    type PrivKey = DilithiumPrivateKey;
    type Sig = DilithiumSignature;
    const LENGTH: usize = DILITHIUM_PUBLIC_KEY_LENGTH;

    fn verify(&self, msg: &[u8], signature: &DilithiumSignature) -> Result<(), FastCryptoError> {
        dilithium2::verify_detached_signature(&signature.sig, msg, &self.pk)
            .map_err(|_| InvalidSignature)
    }
}

serialize_deserialize_with_to_from_bytes!(DilithiumPublicKey, DILITHIUM_PUBLIC_KEY_LENGTH);

// ============ DilithiumSignature 實作 ============
// ============ DilithiumSignature Implementation ============

impl Debug for DilithiumSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl Display for DilithiumSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", Base64::encode(self.as_ref()))
    }
}

impl PartialEq for DilithiumSignature {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl Eq for DilithiumSignature {}

impl Authenticator for DilithiumSignature {
    type PubKey = DilithiumPublicKey;
    type PrivKey = DilithiumPrivateKey;
    const LENGTH: usize = DILITHIUM_SIGNATURE_LENGTH;
}

impl ToFromBytes for DilithiumSignature {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        if bytes.len() != DILITHIUM_SIGNATURE_LENGTH {
            return Err(InvalidInput);
        }
        let sig = dilithium2::DetachedSignature::from_bytes(bytes).map_err(|_| InvalidInput)?;
        Ok(DilithiumSignature {
            sig,
            bytes: OnceCell::new(),
        })
    }
}

impl AsRef<[u8]> for DilithiumSignature {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get_or_init(|| {
            let bytes: &[u8] = self.sig.as_bytes();
            let mut arr = [0u8; DILITHIUM_SIGNATURE_LENGTH];
            arr.copy_from_slice(bytes);
            arr
        })
    }
}

impl Default for DilithiumSignature {
    fn default() -> Self {
        DilithiumSignature::from_bytes(&[0u8; DILITHIUM_SIGNATURE_LENGTH]).unwrap()
    }
}

serialize_deserialize_with_to_from_bytes!(DilithiumSignature, DILITHIUM_SIGNATURE_LENGTH);
// 注意：Display 已經在上面手動實作，不需要 impl_base64_display_fmt! 宏
// Note: Display is already manually implemented above, no need for impl_base64_display_fmt! macro

// ============ DilithiumKeyPair 實作 ============
// ============ DilithiumKeyPair Implementation ============

impl PartialEq for DilithiumKeyPair {
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public && self.private == other.private
    }
}

impl Eq for DilithiumKeyPair {}

// 注意：由於 Dilithium 私鑰無法直接推導公鑰，
// 我們移除 From<DilithiumPrivateKey> 實作
// Note: Since Dilithium private key cannot directly derive public key,
// we remove From<DilithiumPrivateKey> implementation

impl ToFromBytes for DilithiumKeyPair {
    fn from_bytes(bytes: &[u8]) -> Result<Self, FastCryptoError> {
        if bytes.len() != DILITHIUM_KEYPAIR_LENGTH {
            return Err(InvalidInput);
        }
        // KeyPair 格式: [公鑰 (1312 bytes) | 私鑰 (2560 bytes)]
        // KeyPair format: [public key (1312 bytes) | private key (2560 bytes)]
        let public = DilithiumPublicKey::from_bytes(&bytes[..DILITHIUM_PUBLIC_KEY_LENGTH])?;
        let private = DilithiumPrivateKey::from_bytes(&bytes[DILITHIUM_PUBLIC_KEY_LENGTH..])?;
        Ok(DilithiumKeyPair { public, private, bytes: OnceCell::new() })
    }
}

impl AsRef<[u8]> for DilithiumKeyPair {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get_or_init(|| {
            let mut arr = [0u8; DILITHIUM_KEYPAIR_LENGTH];
            arr[..DILITHIUM_PUBLIC_KEY_LENGTH].copy_from_slice(self.public.as_ref());
            arr[DILITHIUM_PUBLIC_KEY_LENGTH..].copy_from_slice(self.private.as_ref());
            arr
        })
    }
}

impl KeyPair for DilithiumKeyPair {
    type PubKey = DilithiumPublicKey;
    type PrivKey = DilithiumPrivateKey;
    type Sig = DilithiumSignature;

    fn public(&'_ self) -> &'_ Self::PubKey {
        &self.public
    }

    fn private(self) -> Self::PrivKey {
        self.private
    }

    #[cfg(feature = "copy_key")]
    fn copy(&self) -> Self {
        Self {
            public: DilithiumPublicKey::from_bytes(self.public.as_ref()).unwrap(),
            private: DilithiumPrivateKey::from_bytes(self.private.as_ref()).unwrap(),
            bytes: OnceCell::new(),
        }
    }

    fn generate<R: AllowedRng>(_rng: &mut R) -> Self {
        // pqcrypto 使用內部 RNG，無法使用外部提供的 RNG
        // pqcrypto uses internal RNG, cannot use externally provided RNG
        let (pk, sk) = dilithium2::keypair();
        
        let public = DilithiumPublicKey {
            pk,
            bytes: OnceCell::new(),
        };
        let private = DilithiumPrivateKey {
            sk,
            bytes: OnceCell::new(),
        };
        
        DilithiumKeyPair { public, private, bytes: OnceCell::new() }
    }
}

impl Signer<DilithiumSignature> for DilithiumKeyPair {
    fn sign(&self, msg: &[u8]) -> DilithiumSignature {
        let sig = dilithium2::detached_sign(msg, &self.private.sk);
        DilithiumSignature {
            sig,
            bytes: OnceCell::new(),
        }
    }
}

impl FromStr for DilithiumKeyPair {
    type Err = FastCryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::decode_base64(s)
    }
}

serialize_deserialize_with_to_from_bytes!(DilithiumKeyPair, DILITHIUM_KEYPAIR_LENGTH);

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn test_keypair_generation() {
        let kp = DilithiumKeyPair::generate(&mut thread_rng());
        assert_eq!(kp.public.as_ref().len(), DILITHIUM_PUBLIC_KEY_LENGTH);
        assert_eq!(kp.private.as_ref().len(), DILITHIUM_PRIVATE_KEY_LENGTH);
    }

    #[test]
    fn test_sign_and_verify() {
        let kp = DilithiumKeyPair::generate(&mut thread_rng());
        let message = b"Hello, post-quantum world!";
        let signature = kp.sign(message);
        
        assert!(kp.public().verify(message, &signature).is_ok());
    }

    #[test]
    fn test_invalid_signature() {
        let kp = DilithiumKeyPair::generate(&mut thread_rng());
        let message = b"Hello, world!";
        let signature = kp.sign(message);
        
        let wrong_message = b"Wrong message!";
        assert!(kp.public().verify(wrong_message, &signature).is_err());
    }

    #[test]
    fn test_serialization_roundtrip() {
        let kp = DilithiumKeyPair::generate(&mut thread_rng());
        let bytes = kp.as_ref();
        let recovered = DilithiumKeyPair::from_bytes(bytes).unwrap();
        
        assert_eq!(kp.public.as_ref(), recovered.public.as_ref());
    }
}