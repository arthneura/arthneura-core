use super::*;
use crate::mock::{escrow_calls, EscrowCall};
use crate::pallet::{VectorCommitments, CHECK_WINDOW, REVEAL_WINDOW};
use crate::seal::{plain_leaf, xor_stream};
use crate::Blake2bHasher;
use rs_merkle::MerkleTree;
use sp_io::hashing::blake2_256;

const KEY: [u8; 32] = [7; 32];
const SELLER: u64 = 1;
const BUYER: u64 = 2;
const STRANGER: u64 = 3;

struct Deal {
    id: [u8; 32],
    enc: Vec<Vec<u8>>,
    leaves: Vec<[u8; 32]>,
}

fn tree(leaves: &[[u8; 32]]) -> MerkleTree<Blake2bHasher> {
    MerkleTree::from_leaves(leaves)
}

/// Registers and locks a 3 chunk deal at block 1. `bad` ships wrong bytes.
fn locked(bad: Option<usize>) -> Deal {
    register_test_agent(test_did(1), SELLER, true);
    register_test_agent(test_did(2), BUYER, true);
    let mut enc = Vec::new();
    let mut leaves = Vec::new();
    for i in 0..3u64 {
        let plain = vec![i as u8; 100];
        leaves.push(plain_leaf(&KEY, i, &plain));
        let sent = if bad == Some(i as usize) { vec![9; 100] } else { plain };
        enc.push(xor_stream(&KEY, i, &sent));
    }
    let hashes: Vec<[u8; 32]> = enc.iter().map(|c| blake2_256(c)).collect();
    assert_ok!(VectorDb::register_sealed(
        RuntimeOrigin::signed(SELLER),
        test_did(1),
        test_did(2),
        tree(&hashes).root().unwrap(),
        tree(&leaves).root().unwrap(),
        blake2_256(&KEY),
        3,
        metadata(),
        100,
        1000,
    ));
    let id = VectorCommitments::<Runtime>::iter_keys().next().unwrap();
    assert_ok!(VectorDb::acknowledge_commitment(
        RuntimeOrigin::signed(BUYER),
        id,
        test_did(2)
    ));
    Deal { id, enc, leaves }
}

fn reveal(d: &Deal) {
    assert_ok!(VectorDb::reveal_key(RuntimeOrigin::signed(SELLER), d.id, KEY));
}

fn accuse(d: &Deal, i: usize) -> frame_support::dispatch::DispatchResult {
    let hashes: Vec<[u8; 32]> = d.enc.iter().map(|c| blake2_256(c)).collect();
    VectorDb::prove_fraud(
        RuntimeOrigin::signed(BUYER),
        d.id,
        i as u64,
        d.enc[i].clone().try_into().unwrap(),
        tree(&hashes).proof(&[i]).proof_hashes().to_vec().try_into().unwrap(),
        d.leaves[i],
        tree(&d.leaves).proof(&[i]).proof_hashes().to_vec().try_into().unwrap(),
    )
}

fn settle(who: u64, d: &Deal) -> frame_support::dispatch::DispatchResult {
    VectorDb::settle_sealed(RuntimeOrigin::signed(who), d.id)
}

fn released(d: &Deal) -> bool {
    escrow_calls().contains(&EscrowCall::Release { escrow_id: d.id })
}

fn refunded(d: &Deal) -> bool {
    escrow_calls().contains(&EscrowCall::Refund { escrow_id: d.id })
}

#[test]
fn buyer_accept_pays_seller_once() {
    new_test_ext().execute_with(|| {
        let d = locked(None);
        reveal(&d);
        assert_ok!(settle(BUYER, &d));
        assert!(released(&d) && !refunded(&d));
        assert_noop!(settle(BUYER, &d), Error::<Runtime>::AlreadyFinalized);
    });
}

#[test]
fn silent_buyer_pays_only_after_check_window() {
    new_test_ext().execute_with(|| {
        let d = locked(None);
        reveal(&d);
        System::set_block_number(1 + CHECK_WINDOW as u64);
        assert_noop!(settle(STRANGER, &d), Error::<Runtime>::NotYetDue);
        System::set_block_number(2 + CHECK_WINDOW as u64);
        assert_ok!(settle(STRANGER, &d));
        assert!(released(&d));
    });
}

#[test]
fn no_key_in_time_refunds_buyer() {
    new_test_ext().execute_with(|| {
        let d = locked(None);
        assert_noop!(settle(BUYER, &d), Error::<Runtime>::NotYetDue);
        System::set_block_number(1 + REVEAL_WINDOW as u64);
        assert_noop!(
            VectorDb::reveal_key(RuntimeOrigin::signed(SELLER), d.id, KEY),
            Error::<Runtime>::RevealWindowClosed
        );
        assert_ok!(settle(STRANGER, &d));
        assert!(refunded(&d) && !released(&d));
    });
}

#[test]
fn wrong_key_or_wrong_caller_cannot_reveal() {
    new_test_ext().execute_with(|| {
        let d = locked(None);
        assert_noop!(
            VectorDb::reveal_key(RuntimeOrigin::signed(SELLER), d.id, [8; 32]),
            Error::<Runtime>::WrongKey
        );
        assert_noop!(
            VectorDb::reveal_key(RuntimeOrigin::signed(STRANGER), d.id, KEY),
            Error::<Runtime>::NotProvider
        );
    });
}

#[test]
fn only_real_fraud_refunds() {
    new_test_ext().execute_with(|| {
        let d = locked(Some(1));
        reveal(&d);
        assert_noop!(accuse(&d, 0), Error::<Runtime>::NoFraud);
        assert_ok!(accuse(&d, 1));
        assert!(refunded(&d) && !released(&d));
    });
}

#[test]
fn old_calls_refuse_sealed_deals() {
    new_test_ext().execute_with(|| {
        let d = locked(None);
        assert_noop!(
            VectorDb::close_commitment(RuntimeOrigin::signed(BUYER), d.id, test_did(2), [1; 32], 3),
            Error::<Runtime>::UseSealedCalls
        );
        assert_noop!(
            VectorDb::raise_dispute(RuntimeOrigin::signed(BUYER), d.id, test_did(2), 0, [1; 32], 3),
            Error::<Runtime>::UseSealedCalls
        );
        System::set_block_number(101);
        assert_noop!(
            VectorDb::expire_commitment(RuntimeOrigin::signed(STRANGER), d.id),
            Error::<Runtime>::UseSealedCalls
        );
    });
}

#[test]
fn late_or_foreign_fraud_proof_is_refused() {
    new_test_ext().execute_with(|| {
        let d = locked(Some(1));
        reveal(&d);
        register_test_agent(test_did(2), STRANGER, true);
        assert_noop!(accuse(&d, 1), Error::<Runtime>::NotConsumer);
        register_test_agent(test_did(2), BUYER, true);
        System::set_block_number(2 + CHECK_WINDOW as u64);
        assert_noop!(accuse(&d, 1), Error::<Runtime>::CheckWindowClosed);
        assert!(!refunded(&d));
    });
}

/// A locked and revealed deal whose committed rows are `rows`, under `schema`.
fn revealed_rows(rows: &[&[u8]], schema: &[u8]) -> Deal {
    register_test_agent(test_did(1), SELLER, true);
    register_test_agent(test_did(2), BUYER, true);
    let mut enc = Vec::new();
    let mut leaves = Vec::new();
    for (i, row) in rows.iter().enumerate() {
        leaves.push(plain_leaf(&KEY, i as u64, row));
        enc.push(xor_stream(&KEY, i as u64, row));
    }
    let hashes: Vec<[u8; 32]> = enc.iter().map(|c| blake2_256(c)).collect();
    assert_ok!(VectorDb::register_sealed(
        RuntimeOrigin::signed(SELLER),
        test_did(1),
        test_did(2),
        tree(&hashes).root().unwrap(),
        tree(&leaves).root().unwrap(),
        blake2_256(&KEY),
        rows.len() as u64,
        schema.to_vec().try_into().unwrap(),
        100,
        1000,
    ));
    let id = VectorCommitments::<Runtime>::iter_keys().next().unwrap();
    assert_ok!(VectorDb::acknowledge_commitment(
        RuntimeOrigin::signed(BUYER),
        id,
        test_did(2)
    ));
    let d = Deal { id, enc, leaves };
    reveal(&d);
    d
}

/// Shows chunk `real` of the sale while claiming it is at `claimed`.
fn challenge_as(
    who: u64,
    d: &Deal,
    real: usize,
    claimed: u64,
) -> frame_support::dispatch::DispatchResult {
    let hashes: Vec<[u8; 32]> = d.enc.iter().map(|c| blake2_256(c)).collect();
    VectorDb::prove_schema_violation(
        RuntimeOrigin::signed(who),
        d.id,
        claimed,
        d.enc[real].clone().try_into().unwrap(),
        tree(&hashes)
            .proof(&[real])
            .proof_hashes()
            .to_vec()
            .try_into()
            .unwrap(),
    )
}

fn challenge(d: &Deal, i: usize) -> frame_support::dispatch::DispatchResult {
    challenge_as(BUYER, d, i, i as u64)
}

const HEAD: &[u8] = b"company,domain,email";
const GOOD: &[u8] = b"acme,acme.example,a@acme.example";
const BAD: &[u8] = b"acme,https://acme.example,nope";

#[test]
fn a_bad_row_refunds_the_buyer_once() {
    new_test_ext().execute_with(|| {
        let d = revealed_rows(&[HEAD, GOOD, BAD], b"csv.v1");
        assert_noop!(challenge(&d, 0), Error::<Runtime>::NoViolation);
        assert_noop!(challenge(&d, 1), Error::<Runtime>::NoViolation);
        assert_ok!(challenge(&d, 2));
        assert!(refunded(&d) && !released(&d));
        System::assert_has_event(
            Event::SchemaViolationProven {
                commitment_id: d.id,
                chunk_index: 2,
            }
            .into(),
        );
        assert_noop!(challenge(&d, 2), Error::<Runtime>::NotActive);
    });
}

#[test]
fn a_bad_header_is_a_violation() {
    new_test_ext().execute_with(|| {
        let d = revealed_rows(&[b"name,site,mail", GOOD], b"csv.v1");
        assert_ok!(challenge(&d, 0));
        assert!(refunded(&d));
    });
}

#[test]
fn a_good_row_cannot_be_passed_off_as_the_header() {
    new_test_ext().execute_with(|| {
        let d = revealed_rows(&[HEAD, GOOD, GOOD], b"csv.v1");
        for real in 0..3 {
            for claimed in 0..4u64 {
                if claimed == real as u64 {
                    assert_noop!(challenge(&d, real), Error::<Runtime>::NoViolation);
                } else {
                    assert_noop!(
                        challenge_as(BUYER, &d, real, claimed),
                        Error::<Runtime>::InvalidMerkleProof
                    );
                }
            }
        }
        assert!(!refunded(&d));
    });
}

#[test]
fn only_the_buyer_can_challenge_and_only_in_time() {
    new_test_ext().execute_with(|| {
        let d = revealed_rows(&[HEAD, BAD], b"csv.v1");
        register_test_agent(test_did(2), STRANGER, true);
        assert_noop!(challenge(&d, 1), Error::<Runtime>::NotConsumer);
        register_test_agent(test_did(2), BUYER, true);
        System::set_block_number(2 + CHECK_WINDOW as u64);
        assert_noop!(challenge(&d, 1), Error::<Runtime>::CheckWindowClosed);
        assert!(!refunded(&d));
    });
}

#[test]
fn another_schema_or_spelling_cannot_be_challenged() {
    for schema in [&b"bytes.v1"[..], b" csv.v1", b"CSV.V1"] {
        new_test_ext().execute_with(|| {
            let d = revealed_rows(&[HEAD, BAD], schema);
            assert_noop!(challenge(&d, 1), Error::<Runtime>::UnsupportedSchema);
        });
    }
}
