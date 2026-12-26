//! ACTION=register_sealed|lock|reveal|check|settle for pay-on-key-reveal.

use codec::Decode;
use offchain_vector_db::merkle::{build_merkle_tree, Blake2bHasher};
use offchain_vector_db::seal::{find_fraud, seal, xor_stream};
use offchain_vector_db::sealed_calls::{
    fraud_proof, prove_fraud, register_sealed, reveal_key, settle_sealed,
};
use offchain_vector_db::{acknowledge_commitment, ChunkStore, FsChunkStore, MAX_CHUNK_LEN};
use rs_merkle::MerkleTree;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use subxt::dynamic::Value;
use subxt::{OnlineClient, PolkadotConfig};

pub const ACTIONS: [&str; 5] = ["register_sealed", "lock", "reveal", "check", "settle"];

type Res<T> = Result<T, Box<dyn std::error::Error>>;
type Id = [u8; 32];

fn store_dir() -> PathBuf {
    std::env::var("ARTHNEURA_CHUNK_STORE")
        .unwrap_or_else(|_| "/tmp/arthneura-offchain-store".into())
        .into()
}

fn key_path(key_hash: &[u8; 32]) -> Res<PathBuf> {
    let home = PathBuf::from(std::env::var("HOME")?);
    Ok(home
        .join(".arthneura/seal-keys")
        .join(hex::encode(key_hash)))
}

/// Saved before registering, so a registered deal never lacks its key.
fn save_key(key: &[u8; 32]) -> Res<()> {
    let path = key_path(&sp_core::blake2_256(key))?;
    std::fs::create_dir_all(path.parent().ok_or("bad key path")?)?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(hex::encode(key).as_bytes())?;
    f.sync_all()?;
    Ok(())
}

async fn fetch(client: &OnlineClient<PolkadotConfig>, map: &str, id: Id) -> Res<Vec<u8>> {
    let addr = subxt::dynamic::storage("VectorDb", map, vec![Value::from_bytes(id)]);
    let value = client.storage().at_latest().await?.fetch(&addr).await?;
    Ok(value
        .ok_or_else(|| format!("{map}: not found on chain"))?
        .encoded()
        .to_vec())
}

struct Deal {
    enc_root: [u8; 32],
    total: u64,
    price: u128,
    plain_root: [u8; 32],
    key_hash: [u8; 32],
    key: Option<[u8; 32]>,
}

async fn read_deal(client: &OnlineClient<PolkadotConfig>, id: Id) -> Res<Deal> {
    let c = fetch(client, "VectorCommitments", id).await?;
    let (_, _, _, enc_root, total, _, _, _, _, _, price) = <(
        Id,
        Id,
        Id,
        Id,
        u64,
        Vec<u8>,
        u8,
        u32,
        u32,
        Option<u32>,
        u128,
    )>::decode(&mut &c[..])?;
    let s = fetch(client, "SealedTerms", id).await?;
    let (plain_root, key_hash, key) = <(Id, Id, Option<Id>)>::decode(&mut &s[..])?;
    Ok(Deal {
        enc_root,
        total,
        price,
        plain_root,
        key_hash,
        key,
    })
}

fn matches_roots(chunks: &[Vec<u8>], leaves: &[Id], enc_root: Id, plain_root: Id) -> bool {
    !chunks.is_empty()
        && chunks.len() == leaves.len()
        && build_merkle_tree(chunks).0 == enc_root
        && MerkleTree::<Blake2bHasher>::from_leaves(leaves).root() == Some(plain_root)
}

/// The downloaded files, only if they are what the chain committed to.
fn load_checked(id: Id, deal: &Deal) -> Res<(Vec<Vec<u8>>, Vec<Id>)> {
    let store = FsChunkStore::new(store_dir());
    let chunks = (0..deal.total)
        .map(|i| store.load_chunk(id, i))
        .collect::<std::io::Result<Vec<_>>>()?;
    let raw = std::fs::read(store_dir().join(hex::encode(id)).join("leaves.bin"))?;
    let leaves = raw
        .chunks(32)
        .map(Id::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    if !matches_roots(&chunks, &leaves, deal.enc_root, deal.plain_root) {
        return Err("files do not match the chain: do not pay".into());
    }
    Ok((chunks, leaves))
}

pub async fn run(
    client: &OnlineClient<PolkadotConfig>,
    signer: &subxt_signer::sr25519::Keypair,
    action: &str,
) -> Res<()> {
    if action == "register_sealed" {
        let provider = crate::hex32("PROVIDER_DID")?;
        let consumer = crate::hex32("CONSUMER_DID")?;
        let data = std::fs::read(std::env::var("PAYLOAD_FILE")?)?;
        let chunks: Vec<Vec<u8>> = data.chunks(MAX_CHUNK_LEN).map(|c| c.to_vec()).collect();
        let mut key = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
        let mut sale = seal(&key, &chunks).ok_or("payload file is empty")?;
        if let Ok(i) = std::env::var("TEST_CHEAT_CHUNK") {
            let i: usize = i.parse()?;
            let bad = sale.enc_chunks.get_mut(i).ok_or("no such chunk")?;
            *bad = xor_stream(&key, i as u64, b"junk");
            sale.enc_root = build_merkle_tree(&sale.enc_chunks).0;
            eprintln!("WARNING: test mode, chunk {i} is junk");
        }
        save_key(&key)?;
        let price = std::env::var("PRICE")?.parse()?;
        let schema = std::env::var("SCHEMA").unwrap_or_else(|_| "bytes.v1".into());
        let id = register_sealed(
            client,
            signer,
            provider,
            consumer,
            &sale,
            schema.into_bytes(),
            1000,
            price,
        )
        .await?;
        FsChunkStore::new(store_dir()).persist(id, &sale.enc_chunks)?;
        std::fs::write(
            store_dir().join(hex::encode(id)).join("leaves.bin"),
            sale.plain_leaves.concat(),
        )?;
        println!("COMMITMENT_ID={}", hex::encode(id));
        return Ok(());
    }

    let id = crate::hex32("COMMITMENT_ID")?;
    match action {
        "lock" => {
            let deal = read_deal(client, id).await?;
            load_checked(id, &deal)?;
            let max: u128 = std::env::var("PRICE")?.parse()?;
            if deal.price > max {
                return Err(format!("price {} is above {max}", deal.price).into());
            }
            acknowledge_commitment(client, signer, id, crate::hex32("CONSUMER_DID")?).await?;
            println!("LOCK=OK price={}", deal.price);
        }
        "reveal" => {
            let deal = read_deal(client, id).await?;
            let text = std::fs::read_to_string(key_path(&deal.key_hash)?)?;
            let key = Id::try_from(hex::decode(text.trim())?.as_slice())?;
            reveal_key(client, signer, id, key).await?;
            println!("REVEAL=OK");
        }
        "check" => {
            let deal = read_deal(client, id).await?;
            let key = deal.key.ok_or("key not revealed yet")?;
            let (chunks, leaves) = load_checked(id, &deal)?;
            match find_fraud(&key, &chunks, &leaves) {
                Some(i) => {
                    let proof = fraud_proof(&chunks, &leaves, i).ok_or("cannot build proof")?;
                    prove_fraud(client, signer, id, i, proof).await?;
                    println!("CHECK=FRAUD chunk={i} refunded");
                }
                None => {
                    let plain: Vec<u8> = chunks
                        .iter()
                        .enumerate()
                        .flat_map(|(i, c)| xor_stream(&key, i as u64, c))
                        .collect();
                    std::fs::write(std::env::var("OUT")?, plain)?;
                    println!("CHECK=OK");
                }
            }
        }
        "settle" => {
            let paid = settle_sealed(client, signer, id).await?;
            println!("SETTLE=OK paid_seller={paid}");
        }
        _ => return Err("unknown sealed action".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_must_match_both_roots() {
        let chunks = vec![vec![1u8; 10], vec![2u8; 10]];
        let sale = seal(&[7; 32], &chunks).unwrap();
        let (enc, leaves) = (sale.enc_chunks, sale.plain_leaves);
        assert!(matches_roots(&enc, &leaves, sale.enc_root, sale.plain_root));
        assert!(!matches_roots(
            &chunks,
            &leaves,
            sale.enc_root,
            sale.plain_root
        ));
        assert!(!matches_roots(&enc, &leaves, sale.enc_root, [0; 32]));
    }
}
