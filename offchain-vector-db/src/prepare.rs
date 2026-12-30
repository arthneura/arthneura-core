//! Prepare a sealed sale before registering it, so that its roots can go into
//! the market's offer spec first.

use crate::merkle::{build_merkle_tree, Blake2bHasher};
use crate::seal::{plain_leaf, seal, xor_stream, SealedSale};
use crate::{ChunkStore, FsChunkStore, MAX_CHUNK_LEN};
use rs_merkle::MerkleTree;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const MAX_CHUNKS: usize = 10000;

type Res<T> = Result<T, Box<dyn std::error::Error>>;
type Id = [u8; 32];

/// Same rules as the market's `internal/payload`: csv.v1 is one chunk per row,
/// every other schema is pieces of MAX_CHUNK_LEN bytes.
pub fn split(schema: &str, data: &[u8]) -> Res<Vec<Vec<u8>>> {
    let chunks: Vec<Vec<u8>> = if schema == "csv.v1" {
        data.split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .filter(|l| !l.is_empty())
            .map(|l| l.to_vec())
            .collect()
    } else {
        data.chunks(MAX_CHUNK_LEN).map(|c| c.to_vec()).collect()
    };
    if chunks.is_empty() {
        return Err("payload is empty".into());
    }
    if chunks.len() > MAX_CHUNKS || chunks.iter().any(|c| c.len() > MAX_CHUNK_LEN) {
        return Err("too many chunks, or a row longer than a chunk".into());
    }
    Ok(chunks)
}

/// Rebuilds the file from decrypted chunks. CSV rows get their newline back.
pub fn join(schema: &str, chunks: &[Vec<u8>]) -> Vec<u8> {
    if schema == "csv.v1" {
        chunks
            .iter()
            .flat_map(|c| c.iter().copied().chain([b'\n']))
            .collect()
    } else {
        chunks.concat()
    }
}

fn create_new(path: &Path, data: &[u8]) -> Res<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Saves the key, the encrypted chunks and the leaves. Returns the key hash,
/// which names the prepared sale.
pub fn prepare(
    store: &Path,
    keys: &Path,
    key: &Id,
    schema: &str,
    data: &[u8],
) -> Res<(Id, SealedSale)> {
    let chunks = split(schema, data)?;
    // A sale that breaks the schema is refused before a key or a file exists.
    if schema == "csv.v1" {
        csv_rules::check_sale(&chunks)?;
    }
    let sale = seal(key, &chunks).ok_or("payload is empty")?;
    fs::create_dir_all(keys)?;
    create_new(
        &keys.join(hex::encode(sale.key_hash)),
        hex::encode(key).as_bytes(),
    )?;
    FsChunkStore::new(store).persist(sale.key_hash, &sale.enc_chunks)?;
    let dir = store.join(hex::encode(sale.key_hash));
    fs::write(dir.join("leaves.bin"), sale.plain_leaves.concat())?;
    let meta = format!(
        "{}\n{}\n{}\n{schema}\n",
        hex::encode(sale.enc_root),
        hex::encode(sale.plain_root),
        sale.enc_chunks.len()
    );
    fs::write(dir.join("meta"), meta)?;
    Ok((sale.key_hash, sale))
}

/// Loads a prepared sale and checks that the files still match each other.
pub fn load(store: &Path, keys: &Path, key_hash: Id) -> Res<(SealedSale, String)> {
    let name = hex::encode(key_hash);
    let dir = store.join(&name);
    let meta = fs::read_to_string(dir.join("meta"))?;
    let m: Vec<&str> = meta.lines().collect();
    if m.len() != 4 {
        return Err("bad meta file".into());
    }
    let total: usize = m[2].parse()?;
    if total == 0 || total > MAX_CHUNKS {
        return Err("bad chunk count".into());
    }
    let key = Id::try_from(hex::decode(fs::read_to_string(keys.join(&name))?.trim())?.as_slice())?;
    let chunks = FsChunkStore::new(store);
    let enc_chunks = (0..total)
        .map(|i| chunks.load_chunk(key_hash, i as u64))
        .collect::<std::io::Result<Vec<_>>>()?;
    let plain_leaves = fs::read(dir.join("leaves.bin"))?
        .chunks(32)
        .map(Id::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    let enc_root = build_merkle_tree(&enc_chunks).0;
    let plain_root = MerkleTree::<Blake2bHasher>::from_leaves(&plain_leaves)
        .root()
        .ok_or("no leaves")?;
    let opens = plain_leaves.len() == total
        && enc_chunks.iter().enumerate().all(|(i, c)| {
            let i = i as u64;
            plain_leaf(&key, i, &xor_stream(&key, i, c)) == plain_leaves[i as usize]
        });
    if sp_core::blake2_256(&key) != key_hash
        || hex::encode(enc_root) != m[0]
        || hex::encode(plain_root) != m[1]
        || !opens
    {
        return Err("prepared files do not match: run prepare again".into());
    }
    let sale = SealedSale {
        enc_chunks,
        plain_leaves,
        enc_root,
        plain_root,
        key_hash,
    };
    Ok((sale, m[3].to_string()))
}

/// A key belongs to one deal: after a reveal it is public. `deal` names the
/// root, seller, buyer and price. The same deal may be tried again after a
/// failed submit; any other deal is refused.
pub fn mark_used(keys: &Path, key_hash: Id, deal: &str) -> Res<()> {
    let name = hex::encode(key_hash);
    let path = keys.join(format!("{name}.used"));
    let tmp = keys.join(format!("{name}.{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    create_new(&tmp, deal.as_bytes())?;
    // hard_link is atomic and never replaces an existing record.
    let linked = fs::hard_link(&tmp, &path);
    fs::remove_file(&tmp)?;
    match linked {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if fs::read_to_string(&path)? == deal {
                Ok(())
            } else {
                Err("key already used for another deal".into())
            }
        }
        Err(e) => Err(e.into()),
    }
}
