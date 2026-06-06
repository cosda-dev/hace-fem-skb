use crate::dim::hash_dim_context;
use crate::rcbind::rc_compatible;
use crate::types::{DimContext, RcHash, SkbEntry};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IndexKey {
    pub domain_id: u16,
    pub action_id: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectorError {
    NoMatch,
}

pub trait SkbSelector {
    fn select<'a>(
        &'a self,
        entries: &'a [SkbEntry],
        rc_hash: &RcHash,
        dim: &DimContext,
    ) -> Result<&'a SkbEntry, SelectorError>;
}

pub struct DefaultSelector;

impl SkbSelector for DefaultSelector {
    fn select<'a>(
        &'a self,
        entries: &'a [SkbEntry],
        rc_hash: &RcHash,
        dim: &DimContext,
    ) -> Result<&'a SkbEntry, SelectorError> {
        let dim_hash = hash_dim_context(dim).map_err(|_| SelectorError::NoMatch)?;

        entries
            .iter()
            .filter(|e| rc_compatible(&e.rc_hash, rc_hash))
            .filter(|e| e.dime_hash == dim_hash)
            .max_by_key(|e| (e.priority as u32, e.usage_count))
            .ok_or(SelectorError::NoMatch)
    }
}
