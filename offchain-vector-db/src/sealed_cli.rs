//! ACTION=register_sealed|lock|reveal|check|settle for pay-on-key-reveal.

use codec::Decode;
use offchain_vector_db::merkle::{build_merkle_tree, Blake2bHasher};
use offchain_vector_db::prepare::{join, load, mark_used, prepare};
use offchain_vector_db::seal::{find_fraud, plain_leaf, xor_stream};
use offchain_vector_db::sealed_calls::{
    fraud_proof, prove_fraud, prove_schema_violation, register_sealed, reveal_key, settle_sealed,
};
use offchain_vector_db::{acknowledge_commitment, ChunkStore, FsChunkStore, MAX_CHUNK_LEN};
use rs_merkle::MerkleTree;
use std::io::Read;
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

fn key_dir() -> Res<PathBuf> {
    Ok(PathBuf::from(std::env::var("HOME")?).join(".arthneura/seal-keys"))
}

fn key_path(key_hash: &[u8; 32]) -> Res<PathBuf> {
    Ok(key_dir()?.join(hex::encode(key_hash)))
}

/// New random key, encrypted chunks and leaves on disk. Nothing goes on chain.
fn prepare_new() -> Res<Id> {
    let data = std::fs::read(std::env::var("PAYLOAD_FILE")?)?;
    let schema = std::env::var("SCHEMA").unwrap_or_else(|_| "bytes.v1".into());
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    let (key_hash, _) = prepare(&store_dir(), &key_dir()?, &key, schema.trim(), &data)?;
    Ok(key_hash)
}

pub fn prepare_action() -> Result<(), Box<dyn std::error::Error>> {
    let key_hash = prepare_new()?;
    let (sale, _) = load(&store_dir(), &key_dir()?, key_hash)?;
    println!("ENC_ROOT={}", hex::encode(sale.enc_root));
    println!("PLAIN_ROOT={}", hex::encode(sale.plain_root));
    println!("TOTAL_CHUNKS={}", sale.enc_chunks.len());
    println!("KEY_HASH={}", hex::encode(key_hash));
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
    schema: String,
}

async fn read_deal(client: &OnlineClient<PolkadotConfig>, id: Id) -> Res<Deal> {
    let c = fetch(client, "VectorCommitments", id).await?;
    let (_, _, _, enc_root, total, metadata, _, _, _, _, price) = <(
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
        schema: String::from_utf8_lossy(&metadata).into_owned(),
    })
}

fn matches_roots(chunks: &[Vec<u8>], leaves: &[Id], enc_root: Id, plain_root: Id) -> bool {
    !chunks.is_empty()
        && chunks.len() == leaves.len()
        && build_merkle_tree(chunks).0 == enc_root
        && MerkleTree::<Blake2bHasher>::from_leaves(leaves).root() == Some(plain_root)
}

/// `prove_fraud` takes at most MAX_CHUNK_LEN bytes, so a larger chunk could
/// never be proven wrong. The honest splitter never makes an empty one.
fn first_bad_size(chunks: &[Vec<u8>]) -> Option<usize> {
    chunks
        .iter()
        .position(|c| c.is_empty() || c.len() > MAX_CHUNK_LEN)
}

/// Why lock must refuse a csv.v1 deal before money moves. `None` = ok.
/// Encrypted chunks keep plain length under XOR, so size/count rules apply here.
fn csv_lock_refuse(schema: &str, chunks: &[Vec<u8>]) -> Option<String> {
    if schema.trim() == "csv.v1" && schema != "csv.v1" {
        return Some(format!(
            "metadata {:?} is not exactly csv.v1: do not pay",
            schema
        ));
    }
    if schema != "csv.v1" {
        return None;
    }
    if chunks.len() < 2 {
        return Some("csv.v1 needs a header and at least one row: do not pay".into());
    }
    if chunks.len() > csv_rules::MAX_CHUNKS {
        return Some(format!(
            "csv.v1 allows at most {} lines: do not pay",
            csv_rules::MAX_CHUNKS
        ));
    }
    let joined: usize = chunks.iter().map(|c| c.len() + 1).sum();
    if joined > csv_rules::MAX_FILE_BYTES {
        return Some(format!(
            "csv.v1 allows at most {} bytes: do not pay",
            csv_rules::MAX_FILE_BYTES
        ));
    }
    None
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
        let price: u128 = std::env::var("PRICE")?.parse()?;
        let expires = match std::env::var("EXPIRES_IN_BLOCKS") {
            Ok(v) => v.parse()?,
            Err(_) => 1000,
        };
        let key_hash = match std::env::var("PREPARED") {
            Ok(v) => Id::try_from(hex::decode(v.trim())?.as_slice())?,
            Err(_) => prepare_new()?,
        };
        let (mut sale, schema) = load(&store_dir(), &key_dir()?, key_hash)?;
        if std::env::var("SCHEMA").is_ok_and(|v| v.trim() != schema) {
            return Err(format!("SCHEMA differs from the prepared schema {schema}").into());
        }
        let deal = format!(
            "{} {} {} {price}",
            hex::encode(sale.enc_root),
            hex::encode(provider),
            hex::encode(consumer)
        );
        mark_used(&key_dir()?, key_hash, &deal)?;
        let store = FsChunkStore::new(store_dir());
        if let Ok(i) = std::env::var("TEST_CHEAT_CHUNK") {
            let i: usize = i.parse()?;
            let text = std::fs::read_to_string(key_path(&key_hash)?)?;
            let key = Id::try_from(hex::decode(text.trim())?.as_slice())?;
            let bad = sale.enc_chunks.get_mut(i).ok_or("no such chunk")?;
            *bad = xor_stream(&key, i as u64, b"junk");
            sale.enc_root = build_merkle_tree(&sale.enc_chunks).0;
            store.persist(key_hash, &sale.enc_chunks)?;
            eprintln!("WARNING: test mode, chunk {i} is junk");
        }
        // Bad CSV row that still opens to its plain leaf (schema proof path).
        if let Ok(i) = std::env::var("TEST_CHEAT_ROW") {
            let i: usize = i.parse()?;
            let text = std::fs::read_to_string(key_path(&key_hash)?)?;
            let key = Id::try_from(hex::decode(text.trim())?.as_slice())?;
            let bad_plain = b"acme,https://evil.example,not-an-email";
            let enc = sale.enc_chunks.get_mut(i).ok_or("no such chunk")?;
            *enc = xor_stream(&key, i as u64, bad_plain);
            let leaf = sale.plain_leaves.get_mut(i).ok_or("no such leaf")?;
            *leaf = plain_leaf(&key, i as u64, bad_plain);
            sale.enc_root = build_merkle_tree(&sale.enc_chunks).0;
            sale.plain_root = MerkleTree::<Blake2bHasher>::from_leaves(&sale.plain_leaves)
                .root()
                .ok_or("empty plain tree")?;
            store.persist(key_hash, &sale.enc_chunks)?;
            let leaves_path = store_dir().join(hex::encode(key_hash)).join("leaves.bin");
            let mut flat = Vec::with_capacity(sale.plain_leaves.len() * 32);
            for l in &sale.plain_leaves {
                flat.extend_from_slice(l);
            }
            // After rekey, leaves live under commitment id; write under key_hash too for now.
            if let Some(parent) = leaves_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&leaves_path, &flat);
            eprintln!("WARNING: test mode, row {i} breaks csv.v1 on purpose");
        }
        let id = register_sealed(
            client,
            signer,
            provider,
            consumer,
            &sale,
            schema.into_bytes(),
            expires,
            price,
        )
        .await?;
        store.rekey(key_hash, id)?;
        println!("COMMITMENT_ID={}", hex::encode(id));
        return Ok(());
    }

    let id = crate::hex32("COMMITMENT_ID")?;
    match action {
        "lock" => {
            let deal = read_deal(client, id).await?;
            let (chunks, _) = load_checked(id, &deal)?;
            if let Some(i) = first_bad_size(&chunks) {
                return Err(format!(
                    "chunk {i} is empty or over {MAX_CHUNK_LEN} bytes: do not pay"
                )
                .into());
            }
            if let Some(why) = csv_lock_refuse(&deal.schema, &chunks) {
                return Err(why.into());
            }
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
                    let opened: Vec<Vec<u8>> = chunks
                        .iter()
                        .enumerate()
                        .map(|(i, c)| xor_stream(&key, i as u64, c))
                        .collect();
                    if deal.schema == "csv.v1" {
                        for (i, row) in opened.iter().enumerate() {
                            if csv_rules::check_chunk(i as u64, row).is_err() {
                                let proof = fraud_proof(&chunks, &leaves, i as u64)
                                    .ok_or("cannot build schema proof")?;
                                prove_schema_violation(
                                    client,
                                    signer,
                                    id,
                                    i as u64,
                                    proof.enc_chunk,
                                    proof.enc_proof,
                                )
                                .await?;
                                println!("CHECK=SCHEMA chunk={i} refunded");
                                return Ok(());
                            }
                        }
                    }
                    let plain = join(&deal.schema, &opened);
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
    use offchain_vector_db::seal::{find_fraud, seal, xor_stream};
    use offchain_vector_db::sealed_calls::fraud_proof;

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

    /// Why the size check is needed: these files match both roots and hold
    /// fraud, and no proof can be built for it.
    #[test]
    fn oversized_chunk_cannot_be_proven_so_it_is_refused() {
        let key = [7; 32];
        let mut sale = seal(&key, &[vec![1u8; 10], vec![2u8; 10]]).unwrap();
        sale.enc_chunks[1] = xor_stream(&key, 1, &vec![9u8; MAX_CHUNK_LEN + 1]);
        sale.enc_root = build_merkle_tree(&sale.enc_chunks).0;
        let (enc, leaves) = (sale.enc_chunks, sale.plain_leaves);
        assert!(matches_roots(&enc, &leaves, sale.enc_root, sale.plain_root));
        assert_eq!(find_fraud(&key, &enc, &leaves), Some(1));
        assert!(fraud_proof(&enc, &leaves, 1).is_none());
        assert_eq!(first_bad_size(&enc), Some(1));
    }

    #[test]
    fn chunk_size_limits() {
        assert_eq!(first_bad_size(&[vec![0; 1], vec![0; MAX_CHUNK_LEN]]), None);
        assert_eq!(first_bad_size(&[vec![0; 1], Vec::new()]), Some(1));
        assert_eq!(first_bad_size(&[vec![0; MAX_CHUNK_LEN + 1]]), Some(0));
    }

    #[test]
    fn lock_refuses_spaced_csv_metadata() {
        let chunks = vec![vec![1u8; 3], vec![2u8; 3]];
        let why = csv_lock_refuse(" csv.v1", &chunks).expect("must refuse");
        assert!(why.contains("exactly csv.v1"), "{why}");
    }

    #[test]
    fn lock_refuses_single_csv_chunk() {
        let why = csv_lock_refuse("csv.v1", &[vec![1u8; 3]]).expect("must refuse");
        assert!(why.contains("header and at least one row"), "{why}");
    }

    #[test]
    fn lock_accepts_two_small_csv_chunks() {
        let chunks = vec![vec![1u8; 3], vec![2u8; 3]];
        assert_eq!(csv_lock_refuse("csv.v1", &chunks), None);
    }

    #[test]
    fn lock_ignores_non_csv_schema() {
        assert_eq!(csv_lock_refuse("bytes.v1", &[vec![1u8; 3]]), None);
    }
}
