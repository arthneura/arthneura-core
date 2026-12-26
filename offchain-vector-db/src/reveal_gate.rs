//! A rejected reveal_key still puts the key on chain for everyone to read, so
//! every condition the pallet checks is checked here before submitting.

/// `REVEAL_WINDOW` in pallet_vector_db.
pub const REVEAL_WINDOW: u32 = 600;
/// Blocks that must be left, for finality lag and inclusion.
pub const REVEAL_MARGIN: u32 = 30;
/// `CommitmentStatus::Active`.
pub const STATUS_ACTIVE: u8 = 1;

/// What the finalized chain state says about a deal.
pub struct RevealState {
    pub status: u8,
    pub locked_at: Option<u32>,
    pub controller: [u8; 32],
    pub key_hash: [u8; 32],
}

pub fn check_reveal(
    s: &RevealState,
    signer: [u8; 32],
    key_hash: [u8; 32],
    block: u32,
) -> Result<(), &'static str> {
    if s.status != STATUS_ACTIVE {
        return Err("Cannot reveal: buyer has not locked funds / status not Active");
    }
    if signer != s.controller {
        return Err("Cannot reveal: signer is not the seller's controller");
    }
    if key_hash != s.key_hash {
        return Err("Cannot reveal: key does not match this deal");
    }
    let locked_at = s
        .locked_at
        .ok_or("Cannot reveal: buyer has not locked funds / status not Active")?;
    if block.saturating_add(REVEAL_MARGIN) >= locked_at.saturating_add(REVEAL_WINDOW) {
        return Err("Cannot reveal: reveal window insufficient");
    }
    Ok(())
}
