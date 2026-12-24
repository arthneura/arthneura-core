//! Runtime-level settlement tests with REAL balances.
//!
//! Unlike the pallet unit tests (which use a mock escrow that only records
//! calls), these run against the concrete `Runtime`: real `pallet-balances`,
//! real `pallet-escrow`, real adapters. They check where the money actually
//! ends up for each way a commitment can finish.

use frame_support::{
    assert_ok,
    traits::{ConstU32, Currency, ReservableCurrency},
    BoundedVec,
};
use pallet_agent_registry::pallet::{AgentProfile, AgentProfiles, AgentStatus, QuantumScheme};
use pallet_escrow::{EscrowStatus, Escrows};
use pallet_vector_db::pallet::{
    Event as VectorDbEvent, VectorCommitments, MAX_METADATA_LEN,
};
use solochain_template_runtime::{
    AccountId, Balance, Balances, Runtime, RuntimeEvent, RuntimeOrigin, System, VectorDb, UNIT,
};
use sp_keyring::Sr25519Keyring;
use sp_runtime::BuildStorage;

// --- Constants ---

/// Starting balance of every funded test account.
const START: Balance = 100 * UNIT;
/// Price of the test deal.
const PRICE: Balance = 5 * UNIT;

// --- Accounts ---

fn alice() -> AccountId {
    Sr25519Keyring::Alice.to_account_id()
}
fn bob() -> AccountId {
    Sr25519Keyring::Bob.to_account_id()
}
fn charlie() -> AccountId {
    Sr25519Keyring::Charlie.to_account_id()
}

fn free(who: &AccountId) -> Balance {
    <Balances as Currency<AccountId>>::free_balance(who)
}
fn reserved(who: &AccountId) -> Balance {
    <Balances as ReservableCurrency<AccountId>>::reserved_balance(who)
}

// --- Harness ---

/// Runtime externalities with Alice, Bob and Charlie funded, at block 1.
fn funded_ext() -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Runtime>::default()
        .build_storage()
        .expect("frame_system genesis storage should build");
    pallet_balances::GenesisConfig::<Runtime> {
        balances: vec![(alice(), START), (bob(), START), (charlie(), START)],
        ..Default::default()
    }
    .assimilate_storage(&mut storage)
    .expect("balances genesis storage should build");

    let mut ext: sp_io::TestExternalities = storage.into();
    ext.execute_with(|| System::set_block_number(1));
    ext
}

fn test_did(n: u8) -> [u8; 32] {
    let mut did = [0u8; 32];
    did[0] = n;
    did
}

fn test_merkle_root(n: u8) -> [u8; 32] {
    sp_io::hashing::blake2_256(&[n; 64])
}

fn test_metadata() -> BoundedVec<u8, ConstU32<MAX_METADATA_LEN>> {
    BoundedVec::try_from(b"test-schema-v1".to_vec()).unwrap()
}

fn seed_agent(
    did: [u8; 32],
    controller: AccountId,
    status: AgentStatus,
    is_verified: bool,
) -> AgentProfile<Runtime> {
    AgentProfile {
        did,
        controller,
        capabilities: 0,
        reputation_score: 0,
        status,
        registered_at: System::block_number(),
        is_verified,
        quantum_scheme: QuantumScheme::MlDsa65,
        metadata: BoundedVec::default(),
        label: BoundedVec::default(),
    }
}

struct Deal {
    id: [u8; 32],
    consumer_did: [u8; 32],
    root: [u8; 32],
}

/// Provider = Alice, consumer = Bob, price = PRICE. Registers the commitment.
fn register_deal(expires_in_blocks: u32) -> Deal {
    let provider_did = test_did(1);
    let consumer_did = test_did(2);
    AgentProfiles::<Runtime>::insert(
        provider_did,
        seed_agent(provider_did, alice(), AgentStatus::Active, true),
    );
    AgentProfiles::<Runtime>::insert(
        consumer_did,
        seed_agent(consumer_did, bob(), AgentStatus::Active, true),
    );

    let root = test_merkle_root(1);
    assert_ok!(VectorDb::register_commitment(
        RuntimeOrigin::signed(alice()),
        provider_did,
        consumer_did,
        root,
        10,
        test_metadata(),
        expires_in_blocks,
        PRICE,
    ));

    let id = System::events()
        .into_iter()
        .find_map(|record| match record.event {
            RuntimeEvent::VectorDb(VectorDbEvent::CommitmentRegistered {
                commitment_id, ..
            }) => Some(commitment_id),
            _ => None,
        })
        .expect("a CommitmentRegistered event should have been emitted");

    Deal { id, consumer_did, root }
}

/// Bob acknowledges the deal, which locks PRICE in escrow.
fn acknowledge(deal: &Deal) {
    assert_ok!(VectorDb::acknowledge_commitment(
        RuntimeOrigin::signed(bob()),
        deal.id,
        deal.consumer_did,
    ));
}

fn escrow_status(deal: &Deal) -> Option<EscrowStatus> {
    Escrows::<Runtime>::get(deal.id).map(|record| record.status)
}

// --- Tests ---

#[test]
fn active_expiry_pays_the_provider() {
    funded_ext().execute_with(|| {
        let deal = register_deal(10);

        assert_eq!(free(&bob()), START);
        assert_eq!(reserved(&bob()), 0);

        acknowledge(&deal);

        // Price is now held in escrow, not yet paid.
        assert_eq!(free(&bob()), START - PRICE);
        assert_eq!(reserved(&bob()), PRICE);
        assert_eq!(free(&alice()), START);
        assert_eq!(escrow_status(&deal), Some(EscrowStatus::Locked));

        // The consumer does nothing; the deal lapses and anyone cleans it up.
        System::set_block_number(12);
        assert_ok!(VectorDb::expire_commitment(
            RuntimeOrigin::signed(charlie()),
            deal.id
        ));

        assert_eq!(reserved(&bob()), 0, "consumer funds must not stay locked");
        assert_eq!(free(&bob()), START - PRICE);
        assert_eq!(free(&alice()), START + PRICE, "provider must be paid");
        assert_eq!(escrow_status(&deal), Some(EscrowStatus::Released));
        assert!(VectorCommitments::<Runtime>::get(deal.id).is_none());
    });
}

#[test]
fn close_pays_the_provider() {
    funded_ext().execute_with(|| {
        let deal = register_deal(10);
        acknowledge(&deal);

        assert_ok!(VectorDb::close_commitment(
            RuntimeOrigin::signed(bob()),
            deal.id,
            deal.consumer_did,
            deal.root,
            10,
        ));

        assert_eq!(reserved(&bob()), 0);
        assert_eq!(free(&bob()), START - PRICE);
        assert_eq!(free(&alice()), START + PRICE);
        assert_eq!(escrow_status(&deal), Some(EscrowStatus::Released));
    });
}

#[test]
fn finalize_dispute_refunds_the_consumer() {
    funded_ext().execute_with(|| {
        let deal = register_deal(10);
        acknowledge(&deal);

        System::set_block_number(2);
        assert_ok!(VectorDb::raise_dispute(
            RuntimeOrigin::signed(bob()),
            deal.id,
            deal.consumer_did,
            0,
            [0xEEu8; 32],
            10,
        ));

        // The provider never answers; once the window is over anyone can finalize.
        let window = VectorDb::effective_dispute_window();
        System::set_block_number(2 + window + 1);
        assert_ok!(VectorDb::finalize_dispute(
            RuntimeOrigin::signed(charlie()),
            deal.id
        ));

        assert_eq!(reserved(&bob()), 0);
        assert_eq!(free(&bob()), START, "consumer must get the full price back");
        assert_eq!(free(&alice()), START, "provider must not be paid");
        assert_eq!(escrow_status(&deal), Some(EscrowStatus::Refunded));
    });
}

#[test]
fn pending_expiry_locks_nothing() {
    funded_ext().execute_with(|| {
        let deal = register_deal(10);

        System::set_block_number(12);
        assert_ok!(VectorDb::expire_commitment(
            RuntimeOrigin::signed(charlie()),
            deal.id
        ));

        assert_eq!(free(&bob()), START);
        assert_eq!(reserved(&bob()), 0);
        assert_eq!(free(&alice()), START);
        assert_eq!(escrow_status(&deal), None, "no escrow was ever created");
    });
}

/// A second, sealed deal between the same agents. Bob locks it.
fn locked_sealed_deal() -> Deal {
    let other = register_deal(10);
    assert_ok!(VectorDb::register_sealed(
        RuntimeOrigin::signed(alice()),
        test_did(1),
        other.consumer_did,
        test_merkle_root(2),
        test_merkle_root(3),
        sp_io::hashing::blake2_256(&[7u8; 32]),
        3,
        test_metadata(),
        100,
        PRICE,
    ));
    let id = pallet_vector_db::pallet::SealedTerms::<Runtime>::iter_keys()
        .next()
        .expect("the sealed deal should be stored");
    let deal = Deal { id, consumer_did: other.consumer_did, root: test_merkle_root(2) };
    acknowledge(&deal);
    assert_eq!(reserved(&bob()), PRICE);
    deal
}

#[test]
fn sealed_without_key_refunds_the_consumer() {
    funded_ext().execute_with(|| {
        let deal = locked_sealed_deal();
        System::set_block_number(1 + pallet_vector_db::pallet::REVEAL_WINDOW);
        assert_ok!(VectorDb::settle_sealed(RuntimeOrigin::signed(charlie()), deal.id));
        assert_eq!(reserved(&bob()), 0);
        assert_eq!(free(&bob()), START);
        assert_eq!(free(&alice()), START);
        assert_eq!(escrow_status(&deal), Some(EscrowStatus::Refunded));
    });
}

#[test]
fn sealed_accept_pays_the_provider() {
    funded_ext().execute_with(|| {
        let deal = locked_sealed_deal();
        assert_ok!(VectorDb::reveal_key(RuntimeOrigin::signed(alice()), deal.id, [7u8; 32]));
        assert_ok!(VectorDb::settle_sealed(RuntimeOrigin::signed(bob()), deal.id));
        assert_eq!(reserved(&bob()), 0);
        assert_eq!(free(&bob()), START - PRICE);
        assert_eq!(free(&alice()), START + PRICE);
        assert_eq!(escrow_status(&deal), Some(EscrowStatus::Released));
    });
}
