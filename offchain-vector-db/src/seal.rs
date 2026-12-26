//! Off-chain side of pay-on-key-reveal. Must match `pallet_vector_db::seal`
//! byte for byte (see tests/seal_parity.rs).

use crate::merkle::build_merkle_tree;
use rs_merkle::MerkleTree;
use sp_core::blake2_256;

fn tagged(tag: &[u8], key: &[u8; 32], index: u64) -> Vec<u8> {
    let mut b = tag.to_vec();
    b.extend_from_slice(key);
    b.extend_from_slice(&index.to_le_bytes());
    b
}

/// Encrypts or decrypts chunk `index`. The same call does both.
pub fn xor_stream(key: &[u8; 32], index: u64, data: &[u8]) -> Vec<u8> {
    let base = tagged(b"arthneura-stream-v1", key, index);
    let mut out = Vec::with_capacity(data.len());
    for (j, block) in data.chunks(32).enumerate() {
        let mut input = base.clone();
        input.extend_from_slice(&(j as u32).to_le_bytes());
        let pad = blake2_256(&input);
        out.extend(block.iter().zip(pad.iter()).map(|(d, k)| d ^ k));
    }
    out
}

/// Salted leaf of the plain tree.
pub fn plain_leaf(key: &[u8; 32], index: u64, plain: &[u8]) -> [u8; 32] {
    let mut b = blake2_256(&tagged(b"arthneura-salt-v1", key, index)).to_vec();
    b.extend_from_slice(plain);
    blake2_256(&b)
}

/// What the seller needs to register and serve a sealed deal.
pub struct SealedSale {
    pub enc_chunks: Vec<Vec<u8>>,
    pub plain_leaves: Vec<[u8; 32]>,
    pub enc_root: [u8; 32],
    pub plain_root: [u8; 32],
    pub key_hash: [u8; 32],
}

/// Returns `None` for an empty chunk list. The key must be new and random
/// for every deal.
pub fn seal(key: &[u8; 32], chunks: &[Vec<u8>]) -> Option<SealedSale> {
    if chunks.is_empty() {
        return None;
    }
    let mut enc_chunks = Vec::new();
    let mut plain_leaves = Vec::new();
    for (i, c) in chunks.iter().enumerate() {
        enc_chunks.push(xor_stream(key, i as u64, c));
        plain_leaves.push(plain_leaf(key, i as u64, c));
    }
    let (enc_root, _) = build_merkle_tree(&enc_chunks);
    let plain_root =
        MerkleTree::<crate::merkle::Blake2bHasher>::from_leaves(&plain_leaves).root()?;
    Some(SealedSale {
        enc_chunks,
        plain_leaves,
        enc_root,
        plain_root,
        key_hash: blake2_256(key),
    })
}

/// Buyer's check after the reveal: the first chunk that does not open to the
/// promised leaf. Both roots must already have been checked against the chain.
pub fn find_fraud(key: &[u8; 32], enc_chunks: &[Vec<u8>], leaves: &[[u8; 32]]) -> Option<u64> {
    enc_chunks
        .iter()
        .zip(leaves)
        .enumerate()
        .find(|(i, (enc, leaf))| {
            let i = *i as u64;
            plain_leaf(key, i, &xor_stream(key, i, enc)) != **leaf
        })
        .map(|(i, _)| i as u64)
}
