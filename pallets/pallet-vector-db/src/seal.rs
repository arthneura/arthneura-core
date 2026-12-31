//! Pay-on-key-reveal: the pure checks behind the fraud proof.
//! See docs/pay-on-delivery.md.

use crate::Blake2bHasher;
use rs_merkle::MerkleProof;
use sp_io::hashing::blake2_256;
use sp_std::vec::Vec;

fn tagged(tag: &[u8], key: &[u8; 32], index: u64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(tag);
    b.extend_from_slice(key);
    b.extend_from_slice(&index.to_le_bytes());
    b
}

/// Encrypts or decrypts chunk `index`. The same call does both.
pub fn xor_stream(key: &[u8; 32], index: u64, data: &[u8]) -> Vec<u8> {
    let base = tagged(b"arthneura-stream-v1", key, index);
    let mut out = Vec::new();
    for (j, block) in data.chunks(32).enumerate() {
        let mut input = base.clone();
        input.extend_from_slice(&(j as u32).to_le_bytes());
        let pad = blake2_256(&input);
        out.extend(block.iter().zip(pad.iter()).map(|(d, k)| d ^ k));
    }
    out
}

/// Leaf of the plain tree. Salted from the key, so the plain data cannot be
/// guessed from the leaf before the key is revealed.
pub fn plain_leaf(key: &[u8; 32], index: u64, plain: &[u8]) -> [u8; 32] {
    let salt = blake2_256(&tagged(b"arthneura-salt-v1", key, index));
    let mut b = salt.to_vec();
    b.extend_from_slice(plain);
    blake2_256(&b)
}

/// One of the two Merkle proofs does not match its root.
#[derive(Debug, PartialEq, Eq)]
pub struct BadProof;

/// `Ok(true)` means the seller cheated at `index`: the encrypted chunk it
/// committed to does not open to the plain leaf it committed to.
pub fn is_fraud(
    key: &[u8; 32],
    enc_root: [u8; 32],
    plain_root: [u8; 32],
    total: u64,
    index: u64,
    enc_chunk: &[u8],
    enc_proof: Vec<[u8; 32]>,
    leaf: [u8; 32],
    leaf_proof: Vec<[u8; 32]>,
) -> Result<bool, BadProof> {
    if index >= total {
        return Err(BadProof);
    }
    let at = [index as usize];
    let n = total as usize;
    let enc_ok = MerkleProof::<Blake2bHasher>::new(enc_proof).verify(
        enc_root,
        &at,
        &[blake2_256(enc_chunk)],
        n,
    );
    let plain_ok =
        MerkleProof::<Blake2bHasher>::new(leaf_proof).verify(plain_root, &at, &[leaf], n);
    if !enc_ok || !plain_ok {
        return Err(BadProof);
    }
    Ok(plain_leaf(key, index, &xor_stream(key, index, enc_chunk)) != leaf)
}

/// The plain bytes of chunk `index`, only if `enc_chunk` is what the seller
/// committed to at that position.
pub fn opened_chunk(
    key: &[u8; 32],
    enc_root: [u8; 32],
    total: u64,
    index: u64,
    enc_chunk: &[u8],
    enc_proof: Vec<[u8; 32]>,
) -> Result<Vec<u8>, BadProof> {
    if index >= total {
        return Err(BadProof);
    }
    let ok = MerkleProof::<Blake2bHasher>::new(enc_proof).verify(
        enc_root,
        &[index as usize],
        &[blake2_256(enc_chunk)],
        total as usize,
    );
    if !ok {
        return Err(BadProof);
    }
    Ok(xor_stream(key, index, enc_chunk))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rs_merkle::MerkleTree;
    use sp_std::vec;

    const KEY: [u8; 32] = [7; 32];
    const N: u64 = 7;

    struct Sale {
        enc: Vec<Vec<u8>>,
        leaves: Vec<[u8; 32]>,
        enc_tree: MerkleTree<Blake2bHasher>,
        plain_tree: MerkleTree<Blake2bHasher>,
    }

    /// A seller with 7 chunks of up to 1024 bytes. `bad` ships other bytes
    /// for that chunk than the ones it committed to in the plain tree.
    fn sale(bad: Option<u64>) -> Sale {
        let mut enc = Vec::new();
        let mut leaves = Vec::new();
        for i in 0..N {
            let plain = vec![i as u8; 1024 - i as usize];
            leaves.push(plain_leaf(&KEY, i, &plain));
            let sent = if bad == Some(i) { vec![0xEE; 10] } else { plain };
            enc.push(xor_stream(&KEY, i, &sent));
        }
        let hashes: Vec<[u8; 32]> = enc.iter().map(|c| blake2_256(c)).collect();
        Sale {
            enc_tree: MerkleTree::from_leaves(&hashes),
            plain_tree: MerkleTree::from_leaves(&leaves),
            enc,
            leaves,
        }
    }

    fn claim(s: &Sale, i: u64) -> Result<bool, BadProof> {
        let at = [i as usize];
        is_fraud(
            &KEY,
            s.enc_tree.root().unwrap(),
            s.plain_tree.root().unwrap(),
            N,
            i,
            &s.enc[i as usize],
            s.enc_tree.proof(&at).proof_hashes().to_vec(),
            s.leaves[i as usize],
            s.plain_tree.proof(&at).proof_hashes().to_vec(),
        )
    }

    #[test]
    fn cipher_round_trips_and_hides() {
        let plain = vec![5u8; 1024];
        let enc = xor_stream(&KEY, 0, &plain);
        assert_ne!(enc, plain);
        assert_ne!(enc, xor_stream(&KEY, 1, &plain));
        assert_eq!(xor_stream(&KEY, 0, &enc), plain);
    }

    #[test]
    fn honest_seller_cannot_be_accused() {
        let s = sale(None);
        for i in 0..N {
            assert_eq!(claim(&s, i), Ok(false));
        }
    }

    #[test]
    fn wrong_chunk_is_proven_only_at_its_index() {
        for bad in 0..N {
            let s = sale(Some(bad));
            for i in 0..N {
                assert_eq!(claim(&s, i), Ok(i == bad));
            }
        }
    }

    #[test]
    fn buyer_cannot_forge_the_chunk_or_the_leaf() {
        let mut s = sale(None);
        s.enc[2][0] ^= 1;
        assert_eq!(claim(&s, 2), Err(BadProof));
        let mut s = sale(None);
        s.leaves[2] = [1; 32];
        assert_eq!(claim(&s, 2), Err(BadProof));
    }

    #[test]
    fn leaf_depends_on_the_key() {
        assert_ne!(plain_leaf(&KEY, 0, b"a"), plain_leaf(&[8; 32], 0, b"a"));
    }
}
