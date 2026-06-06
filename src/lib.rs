#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod types;
pub mod registry;
pub mod indexing;
pub mod dim;
pub mod rcbind;
pub mod binary;
pub mod seal;
pub mod compiler;

pub use types::{DimContext, Qide, RcHash, SkbEntry, SkbPointer};
pub use registry::{AlrRegistryLink, Registry, RegistryError};
pub use indexing::{IndexKey, SelectorError, SkbSelector};
pub use dim::{hash_dim_context, DimHashError};
pub use rcbind::{rc_compatible, RcBindError};
pub use binary::{
    flags, parse_header_prefix, SkbBinaryError, SkbFileView, SkbHeader, SkbHeaderPacked, SKB_ALIGNMENT,
    SKB_CHECKSUM_SIZE, SKB_HEADER_SIZE, SKB_MAGIC, SKB_PAYLOAD_OFFSET, SKB_VERSION,
};
pub use seal::{
    policy as seal_policy, sign_target, split_sealed, LicenseBlock, SealError, SealedSkbSlice, SIGNATURE_LEN,
};

#[cfg(feature = "std")]
pub use binary::{build_skb, SkbMmap};
#[cfg(feature = "std")]
pub use seal::{seal_skb, sign, verify, verify_with_pubkey_bytes, Keypair};
#[cfg(feature = "std")]
pub use compiler::{compile_to_binary, compile_from_text, CompilerConfig, OutputFormat, SemanticChunk};
