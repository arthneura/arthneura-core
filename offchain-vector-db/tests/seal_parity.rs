use offchain_vector_db::merkle::{build_merkle_tree, generate_inclusion_proof, Blake2bHasher};
use offchain_vector_db::seal::{find_fraud, plain_leaf, seal, xor_stream};
use pallet_vector_db::seal as onchain;
use rs_merkle::MerkleTree;

const KEY: [u8; 32] = [7; 32];

fn chunks() -> Vec<Vec<u8>> {
    (0..5u8).map(|i| vec![i; 1024 - i as usize * 7]).collect()
}

#[test]
fn cipher_and_leaf_match_the_pallet() {
    for (i, c) in chunks().iter().enumerate() {
        let i = i as u64;
        assert_eq!(xor_stream(&KEY, i, c), onchain::xor_stream(&KEY, i, c));
        assert_eq!(plain_leaf(&KEY, i, c), onchain::plain_leaf(&KEY, i, c));
    }
}

#[test]
fn pallet_agrees_with_the_buyer_check() {
    let mut sale = seal(&KEY, &chunks()).unwrap();
    assert_eq!(find_fraud(&KEY, &sale.enc_chunks, &sale.plain_leaves), None);

    // Seller cheats: commits to other bytes for chunk 3.
    sale.enc_chunks[3] = xor_stream(&KEY, 3, b"junk");
    assert_eq!(
        find_fraud(&KEY, &sale.enc_chunks, &sale.plain_leaves),
        Some(3)
    );

    let (enc_root, enc_tree) = build_merkle_tree(&sale.enc_chunks);
    let plain_tree = MerkleTree::<Blake2bHasher>::from_leaves(&sale.plain_leaves);
    for i in 0..5 {
        let verdict = onchain::is_fraud(
            &KEY,
            enc_root,
            sale.plain_root,
            5,
            i as u64,
            &sale.enc_chunks[i],
            generate_inclusion_proof(&enc_tree, i),
            sale.plain_leaves[i],
            generate_inclusion_proof(&plain_tree, i),
        );
        assert_eq!(verdict, Ok(i == 3));
    }
}
