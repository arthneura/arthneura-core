//! Thin binary. ACTION=register|acknowledge|close.
//! Keys stay here. Market never submits.

mod sealed_cli;

use offchain_vector_db::{
    acknowledge_commitment, close_commitment, counter_dispute, finalize_dispute, raise_dispute,
    register_commitment, FsChunkStore,
};
use subxt::{OnlineClient, PolkadotConfig};

fn hex32(name: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let raw = std::env::var(name)?;
    let raw = raw.trim().trim_start_matches("0x");
    let b = hex::decode(raw)?;
    if b.len() != 32 {
        return Err(format!("{name} must be 32-byte hex").into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&b);
    Ok(out)
}

fn signer_from_env() -> subxt_signer::sr25519::Keypair {
    if let Ok(s) = std::env::var("CONTROLLER_SEED") {
        if !s.trim().is_empty() {
            let raw = hex::decode(s.trim().trim_start_matches("0x")).expect("CONTROLLER_SEED hex");
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            return subxt_signer::sr25519::Keypair::from_secret_key(seed.into()).expect("seed");
        }
    }
    match std::env::var("SIGNER").unwrap_or_else(|_| "bob".into()).as_str() {
        "alice" => subxt_signer::sr25519::dev::alice(),
        _ => subxt_signer::sr25519::dev::bob(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ws = std::env::var("CHAIN_WS").unwrap_or_else(|_| "ws://127.0.0.1:9944".into());
    let action = std::env::var("ACTION").unwrap_or_else(|_| "register".into());
    if action == "prepare" {
        return sealed_cli::prepare_action();
    }
    let client = OnlineClient::<PolkadotConfig>::from_insecure_url(&ws).await?;

    if sealed_cli::ACTIONS.contains(&action.as_str()) {
        return sealed_cli::run(&client, &signer_from_env(), &action).await;
    }

    if action == "balance" {
        let who = std::env::var("SIGNER").unwrap_or_else(|_| "alice".into());
        let signer = signer_from_env();
        let account = signer.public_key().to_account_id();
        let addr = subxt::dynamic::storage(
            "System",
            "Account",
            vec![subxt::dynamic::Value::from_bytes(account)],
        );
        match client.storage().at_latest().await?.fetch(&addr).await? {
            Some(val) => println!("BALANCE_RAW_{who}={}", val.to_value()?),
            None => println!("BALANCE_RAW_{who}=MISSING"),
        }
        return Ok(());
    }

    if action == "raise" {
        let commitment_id = hex32("COMMITMENT_ID")?;
        let consumer_did = hex32("CONSUMER_DID")?;
        let index: u64 = std::env::var("CHUNK_INDEX")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let chunks: u64 = std::env::var("TOTAL_CHUNKS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let bad = hex32("RECEIVED_CHUNK_HASH")?;
        let signer = signer_from_env();
        match raise_dispute(&client, &signer, commitment_id, consumer_did, index, bad, chunks).await {
            Ok(()) => println!("RAISE=OK"),
            Err(e) => {
                eprintln!("ERROR raise_dispute failed: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    if action == "counter" {
        let commitment_id = hex32("COMMITMENT_ID")?;
        let provider_did = hex32("PROVIDER_DID")?;
        let index: u64 = std::env::var("CHUNK_INDEX")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let chunks: u64 = std::env::var("TOTAL_CHUNKS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let signer = signer_from_env();
        let store = FsChunkStore::new("/tmp/arthneura-offchain-store");
        match counter_dispute(&client, &signer, &store, commitment_id, provider_did, index, chunks).await {
            Ok(()) => println!("COUNTER=OK"),
            Err(e) => {
                eprintln!("ERROR counter_dispute failed: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    if action == "finalize" {
        let commitment_id = hex32("COMMITMENT_ID")?;
        let signer = signer_from_env();
        match finalize_dispute(&client, &signer, commitment_id).await {
            Ok(()) => println!("FINALIZE=OK"),
            Err(e) => {
                eprintln!("ERROR finalize_dispute failed: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    if action == "acknowledge" {
        let commitment_id = hex32("COMMITMENT_ID")?;
        let consumer_did = hex32("CONSUMER_DID")?;
        let signer = signer_from_env();
        match acknowledge_commitment(&client, &signer, commitment_id, consumer_did).await {
            Ok(()) => println!(
                "acknowledge_commitment succeeded: commitment_id=0x{}",
                hex::encode(commitment_id)
            ),
            Err(e) => {
                eprintln!("acknowledge_commitment returned an error: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    if action == "transfer" {
        let to = hex32("TO")?;
        let amount: u128 = std::env::var("AMOUNT").unwrap_or_else(|_| "100".into()).parse()?;
        let signer = subxt_signer::sr25519::dev::alice();
        let dest = subxt::utils::AccountId32::from(to);
        let tx = subxt::dynamic::tx("Balances", "transfer_allow_death", vec![
            subxt::dynamic::Value::unnamed_variant("Id", vec![subxt::dynamic::Value::from_bytes(dest.0.to_vec())]),
            subxt::dynamic::Value::u128(amount),
        ]);
        let _events = client.tx().sign_and_submit_then_watch_default(&tx, &signer).await?
            .wait_for_finalized_success().await?;
        println!("TRANSFER=OK");
        return Ok(());
    }
    if action == "close" {
        let commitment_id = hex32("COMMITMENT_ID")?;
        let consumer_did = hex32("CONSUMER_DID")?;
        let merkle_root = hex32("MERKLE_ROOT")?;
        let chunks: u64 = std::env::var("TOTAL_CHUNKS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        let signer = signer_from_env();
        match close_commitment(
            &client,
            &signer,
            commitment_id,
            consumer_did,
            merkle_root,
            chunks,
        )
        .await
        {
            Ok(()) => println!(
                "close_commitment succeeded: commitment_id=0x{}",
                hex::encode(commitment_id)
            ),
            Err(e) => {
                eprintln!("close_commitment returned an error: {e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }

    let provider_did = hex32("PROVIDER_DID")?;
    let consumer_did = hex32("CONSUMER_DID")?;
    let expires: u32 = std::env::var("EXPIRES_IN_BLOCKS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000);
    let price: u128 = std::env::var("PRICE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(75);
    let payload = match std::env::var("PAYLOAD") {
        Ok(s) if !s.is_empty() => s.into_bytes(),
        _ => b"arthneura stamp payload".to_vec(),
    };
    let metadata = std::env::var("SCHEMA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "csv.v1".to_string())
        .into_bytes();
    let alice = match std::env::var("CONTROLLER_SEED") {
        Ok(s) if !s.trim().is_empty() => {
            let raw = hex::decode(s.trim().trim_start_matches("0x")).expect("CONTROLLER_SEED hex");
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&raw);
            subxt_signer::sr25519::Keypair::from_secret_key(seed.into()).expect("seed")
        }
        _ => subxt_signer::sr25519::dev::alice(),
    };
    let store = FsChunkStore::new("/tmp/arthneura-offchain-store");

    // Prefer provided MERKLE_ROOT if set (for real data)
    let provided_root: Option<[u8; 32]> = std::env::var("MERKLE_ROOT").ok().and_then(|s| {
        let b = hex::decode(s.trim().trim_start_matches("0x")).ok()?;
        if b.len() == 32 { Some(b.try_into().ok()?) } else { None }
    });

    match register_commitment(
        &client,
        &alice,
        &store,
        provider_did,
        consumer_did,
        &payload,
        metadata,
        expires,
        price,
    )
    .await
    {
        Ok(mut result) => {
            if let Some(r) = provided_root {
                result.merkle_root = r;
            }
            println!(
                "register_commitment succeeded: commitment_id=0x{} merkle_root=0x{} total_chunks={}",
                hex::encode(result.commitment_id),
                hex::encode(result.merkle_root),
                result.total_chunks
            );
            println!("COMMITMENT_ID=0x{}", hex::encode(result.commitment_id));
            println!("MERKLE_ROOT=0x{}", hex::encode(result.merkle_root));
            println!("TOTAL_CHUNKS={}", result.total_chunks);
        }
        Err(e) => {
            eprintln!("register_commitment returned an error: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}
