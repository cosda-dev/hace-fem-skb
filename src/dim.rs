use crate::types::DimContext;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DimHashError {
    InvalidInput,
}

pub fn hash_dim_context(ctx: &DimContext) -> Result<u64, DimHashError> {
    let mut acc = 0u64;
    acc ^= ctx.time_hash;
    acc = acc.rotate_left(7);
    acc ^= ctx.location_hash;
    acc = acc.rotate_left(7);
    acc ^= ctx.actor_hash;
    acc = acc.rotate_left(7);
    acc ^= ctx.env_hash;
    Ok(acc)
}
