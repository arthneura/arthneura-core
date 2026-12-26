use offchain_vector_db::reveal_gate::{check_reveal, RevealState, REVEAL_MARGIN, REVEAL_WINDOW};

const SELLER: [u8; 32] = [1; 32];
const HASH: [u8; 32] = [2; 32];

fn state(status: u8, locked_at: Option<u32>) -> RevealState {
    RevealState {
        status,
        locked_at,
        controller: SELLER,
        key_hash: HASH,
    }
}

#[test]
fn allows_only_an_active_deal_with_blocks_left() {
    let last = 100 + REVEAL_WINDOW - REVEAL_MARGIN - 1;
    assert!(check_reveal(&state(1, Some(100)), SELLER, HASH, 101).is_ok());
    assert!(check_reveal(&state(1, Some(100)), SELLER, HASH, last).is_ok());
    assert!(check_reveal(&state(1, Some(100)), SELLER, HASH, last + 1).is_err());
}

#[test]
fn rejects_everything_else() {
    // Every status except Active (1).
    for status in [0, 2, 3, 4, 5, 6] {
        assert!(check_reveal(&state(status, Some(100)), SELLER, HASH, 101).is_err());
    }
    assert!(check_reveal(&state(1, None), SELLER, HASH, 101).is_err());
    assert!(check_reveal(&state(1, Some(100)), [9; 32], HASH, 101).is_err());
    assert!(check_reveal(&state(1, Some(100)), SELLER, [9; 32], 101).is_err());
}
