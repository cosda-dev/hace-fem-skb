use crate::types::SkbEntry;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    InsertFailed,
    NotFound,
}

pub trait Registry {
    fn insert(&mut self, entry: SkbEntry) -> Result<(), RegistryError>;
    fn find_by_domain_action(&self, domain: &str, action: &str) -> Result<&[SkbEntry], RegistryError>;
}

pub trait AlrRegistryLink {
    fn link_alr(
        &mut self,
        qide: u64,
        alr_id: &str,
        proof_hash: [u8; 32],
        timestamp: u64,
    ) -> Result<(), RegistryError>;
}
