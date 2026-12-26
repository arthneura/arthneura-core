use offchain_vector_db::seal::{seal, xor_stream};
use offchain_vector_db::sealed_calls::fraud_proof;
use pallet_vector_db::seal::is_fraud;

#[test]
fn pallet_accepts_the_proof_we_build() {
    let key = [9; 32];
    for n in [1u8, 2, 5, 8] {
        let chunks: Vec<Vec<u8>> = (0..n).map(|i| vec![i; 100]).collect();
        let mut sale = seal(&key, &chunks).unwrap();
        // The seller ships junk as the last chunk.
        let bad = n as u64 - 1;
        sale.enc_chunks[bad as usize] = xor_stream(&key, bad, b"junk");
        let (enc_root, _) = offchain_vector_db::merkle::build_merkle_tree(&sale.enc_chunks);
        let p = fraud_proof(&sale.enc_chunks, &sale.plain_leaves, bad).unwrap();
        let verdict = is_fraud(
            &key,
            enc_root,
            sale.plain_root,
            n as u64,
            bad,
            &p.enc_chunk,
            p.enc_proof,
            p.plain_leaf,
            p.plain_proof,
        );
        assert_eq!(verdict, Ok(true), "n={n}");
        assert!(fraud_proof(&sale.enc_chunks, &sale.plain_leaves, n as u64).is_none());
    }
}
