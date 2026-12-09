//! A slashed registry deposit must never be paid out of someone else's escrow.
//!
//! The registry deposit and the escrow both live in the same unnamed `reserved`
//! balance of the controller's account. A deposit slash, and the full-deposit
//! unreserve on `deregister_agent`, are therefore not tied to the deposit: they
//! can eat into funds that are escrowed for a deal, and the provider ends up
//! underpaid while the escrow record still says "Released" for the full price.

use frame_support::{
    assert_ok,
    traits::{ConstU32, Currency, Get, NamedReservableCurrency, ReservableCurrency},
    BoundedVec,
};
use pallet_agent_registry::pallet::{
    AgentProfile, AgentProfiles, AgentStatus, QuantumScheme, REGISTRY_RESERVE_ID,
};
use pallet_vector_db::pallet::{Event as VectorDbEvent, MAX_METADATA_LEN};
use solochain_template_runtime::{
    AccountId, AgentRegistry, Balance, Balances, Runtime, RuntimeEvent, RuntimeOrigin, System,
    VectorDb,
};
use sp_keyring::Sr25519Keyring;
use sp_runtime::BuildStorage;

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

fn funded_ext(start: Balance) -> sp_io::TestExternalities {
    let mut storage = frame_system::GenesisConfig::<Runtime>::default()
        .build_storage()
        .expect("frame_system genesis storage should build");
    pallet_balances::GenesisConfig::<Runtime> {
        balances: vec![(alice(), start), (bob(), start), (charlie(), start)],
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

fn test_metadata() -> BoundedVec<u8, ConstU32<MAX_METADATA_LEN>> {
    BoundedVec::try_from(b"test-schema-v1".to_vec()).unwrap()
}

fn seed_agent(did: [u8; 32], controller: AccountId) -> AgentProfile<Runtime> {
    AgentProfile {
        did,
        controller,
        capabilities: 0,
        reputation_score: 0,
        status: AgentStatus::Active,
        registered_at: System::block_number(),
        is_verified: true,
        quantum_scheme: QuantumScheme::MlDsa65,
        metadata: BoundedVec::default(),
        label: BoundedVec::default(),
    }
}

// --- Test ---

#[test]
fn slashed_deposit_must_not_eat_escrowed_funds() {
    let deposit: Balance = <Runtime as pallet_agent_registry::Config>::RegistrationDeposit::get();
    let slash: Balance = <Runtime as pallet_agent_registry::Config>::DepositSlashPerStrike::get();
    let threshold: u32 = <Runtime as pallet_agent_registry::Config>::StrikeThreshold::get();
    let price: Balance = 10 * slash;
    let start: Balance = 10 * (deposit + price);

    funded_ext(start).execute_with(|| {
        // Alice has exactly ONE agent (did1), which is both a provider that
        // collects strikes and the consumer in a deal with Bob (did2).
        let did1 = test_did(1);
        let did2 = test_did(2);
        AgentProfiles::<Runtime>::insert(did1, seed_agent(did1, alice()));
        AgentProfiles::<Runtime>::insert(did2, seed_agent(did2, bob()));

        // Stand-in for a real registration: the deposit sits in Alice's reserved balance.
        assert_ok!(<Balances as NamedReservableCurrency<AccountId>>::reserve_named(
            &REGISTRY_RESERVE_ID,
            &alice(),
            deposit,
        ));

        // Bob (provider) opens a deal with Alice (consumer); Alice acknowledges it.
        let root = sp_io::hashing::blake2_256(&[1u8; 64]);
        assert_ok!(VectorDb::register_commitment(
            RuntimeOrigin::signed(bob()),
            did2,
            did1,
            root,
            10,
            test_metadata(),
            10,
            price,
        ));
        let commitment_id = System::events()
            .into_iter()
            .find_map(|record| match record.event {
                RuntimeEvent::VectorDb(VectorDbEvent::CommitmentRegistered {
                    commitment_id, ..
                }) => Some(commitment_id),
                _ => None,
            })
            .expect("a CommitmentRegistered event should have been emitted");
        assert_ok!(VectorDb::acknowledge_commitment(
            RuntimeOrigin::signed(alice()),
            commitment_id,
            did1,
        ));
        assert_eq!(reserved(&alice()), deposit + price);

        // Alice's agent racks up enough guilty verdicts to trigger one deposit slash.
        for _ in 0..threshold {
            AgentRegistry::slash_reputation_for_guilty_delivery(&did1, 1);
        }
        assert_eq!(
            reserved(&alice()),
            deposit + price - slash,
            "exactly one deposit slash should have fired"
        );

        // She deregisters to take her deposit back, then the deal runs out.
        assert_ok!(AgentRegistry::deregister_agent(
            RuntimeOrigin::signed(alice()),
            did1
        ));
        System::set_block_number(12);
        assert_ok!(VectorDb::expire_commitment(
            RuntimeOrigin::signed(charlie()),
            commitment_id
        ));

        assert_eq!(
            free(&bob()),
            start + price,
            "the provider must receive the full escrowed price"
        );
        assert_eq!(
            free(&alice()),
            start - price - slash,
            "the slash must be borne by the agent that earned it"
        );
    });
}
