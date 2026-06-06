#[cfg(feature = "alloc")]
use alloc::string::String;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

pub type RcHash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct Qide {
    pub domain: u16,
    pub action: u16,
    pub version: u16,
    pub shard: u16,
}

impl Qide {
    pub const fn pack(self) -> u64 {
        ((self.domain as u64) << 48)
            | ((self.action as u64) << 32)
            | ((self.version as u64) << 16)
            | (self.shard as u64)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct SkbPointer {
    pub skb_ptr: u64,
    pub ade_ptr: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct DimContext {
    pub time_hash: u64,
    pub location_hash: u64,
    pub actor_hash: u64,
    pub env_hash: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct SkbEntry {
    pub qide: Qide,
    pub domain: String,
    pub action: String,
    pub rc_hash: RcHash,
    pub dime_hash: u64,
    pub dime_tags: Vec<u32>,
    pub storage: SkbPointer,
    pub priority: u8,
    pub usage_count: u32,
}
#[cfg(feature = "std")]
use serde::{Deserialize, Serialize};
