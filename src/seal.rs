#[cfg(feature = "alloc")]
use alloc::vec::Vec;

#[cfg(feature = "std")]
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct LicenseBlock {
    pub aid: [u8; 16],
    pub expiry: u64,
    pub policy_flags: u16,
}

impl LicenseBlock {
    pub const BYTE_LEN: usize = 16 + 8 + 2;

    pub fn is_valid(&self, now_epoch_secs: u64) -> bool {
        now_epoch_secs <= self.expiry
    }

    pub fn can_execute(&self) -> bool {
        (self.policy_flags & policy::EXECUTE_ALLOWED) != 0
    }

    pub fn to_bytes(&self) -> [u8; Self::BYTE_LEN] {
        let mut out = [0u8; Self::BYTE_LEN];
        out[0..16].copy_from_slice(&self.aid);
        out[16..24].copy_from_slice(&self.expiry.to_le_bytes());
        out[24..26].copy_from_slice(&self.policy_flags.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let mut aid = [0u8; 16];
        aid.copy_from_slice(&bytes[0..16]);
        Some(Self {
            aid,
            expiry: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            policy_flags: u16::from_le_bytes(bytes[24..26].try_into().ok()?),
        })
    }
}

pub mod policy {
    pub const EXECUTE_ALLOWED: u16 = 0x0001;
    pub const NON_TRANSFERABLE: u16 = 0x0002;
    pub const DEVICE_LOCKED: u16 = 0x0004;
    pub const REQUIRES_ONLINE_CHECK: u16 = 0x0008;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealError {
    InvalidLayout,
    InvalidSignature,
    InvalidLicense,
    UnauthorizedActor,
    MissingVerifier,
    TimeUnavailable,
}

pub const SIGNATURE_LEN: usize = 64;

pub struct SealedSkbSlice<'a> {
    pub skb_without_seal: &'a [u8],
    pub license: LicenseBlock,
    pub signature: [u8; SIGNATURE_LEN],
}

pub fn split_sealed(bytes: &[u8]) -> Result<SealedSkbSlice<'_>, SealError> {
    let tail_len = LicenseBlock::BYTE_LEN + SIGNATURE_LEN;
    if bytes.len() <= tail_len {
        return Err(SealError::InvalidLayout);
    }
    let base_len = bytes.len() - tail_len;
    let license_off = base_len;
    let sig_off = license_off + LicenseBlock::BYTE_LEN;
    let license = LicenseBlock::from_bytes(&bytes[license_off..sig_off]).ok_or(SealError::InvalidLayout)?;
    let mut signature = [0u8; SIGNATURE_LEN];
    signature.copy_from_slice(&bytes[sig_off..]);
    Ok(SealedSkbSlice {
        skb_without_seal: &bytes[..base_len],
        license,
        signature,
    })
}

pub fn sign_target(skb_without_seal: &[u8], license: &LicenseBlock) -> Vec<u8> {
    let mut out = Vec::with_capacity(skb_without_seal.len() + LicenseBlock::BYTE_LEN);
    out.extend_from_slice(skb_without_seal);
    out.extend_from_slice(&license.to_bytes());
    out
}

#[cfg(feature = "std")]
pub struct Keypair {
    pub signing: SigningKey,
    pub verify: VerifyingKey,
}

#[cfg(feature = "std")]
impl Keypair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let verify = signing.verifying_key();
        Self { signing, verify }
    }

    pub fn from_seed(seed32: [u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(&seed32);
        let verify = signing.verifying_key();
        Self { signing, verify }
    }
}

#[cfg(feature = "std")]
pub fn sign(signing_key: &SigningKey, data: &[u8]) -> [u8; SIGNATURE_LEN] {
    signing_key.sign(data).to_bytes()
}

#[cfg(feature = "std")]
pub fn verify(verifying_key: &VerifyingKey, data: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
    let sig = Signature::from_bytes(signature);
    verifying_key.verify(data, &sig).is_ok()
}

#[cfg(feature = "std")]
pub fn verify_with_pubkey_bytes(
    pubkey_bytes: &[u8; 32],
    data: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    let key = match VerifyingKey::from_bytes(pubkey_bytes) {
        Ok(v) => v,
        Err(_) => return false,
    };
    verify(&key, data, signature)
}

#[cfg(feature = "std")]
pub fn seal_skb(
    skb_without_seal: &[u8],
    signing_key: &SigningKey,
    license: LicenseBlock,
) -> Vec<u8> {
    let target = sign_target(skb_without_seal, &license);
    let signature = sign(signing_key, &target);

    let mut out = Vec::with_capacity(
        skb_without_seal.len() + LicenseBlock::BYTE_LEN + SIGNATURE_LEN,
    );
    out.extend_from_slice(skb_without_seal);
    out.extend_from_slice(&license.to_bytes());
    out.extend_from_slice(&signature);
    out
}
