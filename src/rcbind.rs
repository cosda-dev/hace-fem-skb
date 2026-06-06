use crate::types::RcHash;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcBindError {
    Mismatch,
}

pub fn rc_compatible(a: &RcHash, b: &RcHash) -> bool {
    a == b
}
