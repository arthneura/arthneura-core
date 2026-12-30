use offchain_vector_db::merkle::build_merkle_tree;
use offchain_vector_db::prepare::{join, load, mark_used, prepare, split};
use std::path::PathBuf;

const CSV: &[u8] = b"company,domain,email\nAcme,acme.com,ops@acme.com\nBeta,beta.io,hi@beta.io\n";

fn root_hex(schema: &str, data: &[u8]) -> String {
    hex::encode(build_merkle_tree(&split(schema, data).unwrap()).0)
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("prepare-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Roots the market's Go tests expect for the same bytes.
#[test]
fn chunking_matches_the_market() {
    assert_eq!(
        root_hex("csv.v1", CSV),
        "471f8c2f416383e77d2ac60528d57b448131832add777af8a571697e22e46212"
    );
    assert_eq!(
        root_hex("bytes.v1", b"arthneura stamp payload"),
        "9142ff269362d78a4ed27fae5a2a0a28bc9f9f278508139f45ccad8bb0ef326f"
    );
}

#[test]
fn csv_ignores_crlf_and_blank_lines_and_joins_back() {
    let messy =
        b"company,domain,email\r\n\r\nAcme,acme.com,ops@acme.com\r\nBeta,beta.io,hi@beta.io";
    assert_eq!(
        split("csv.v1", messy).unwrap(),
        split("csv.v1", CSV).unwrap()
    );
    assert_eq!(join("csv.v1", &split("csv.v1", CSV).unwrap()), CSV);
    assert!(split("csv.v1", b"\n\n").is_err());
}

#[test]
fn prepared_sale_reloads_once_and_detects_changes() {
    let (store, keys) = (dir("store"), dir("keys"));
    let (hash, sale) = prepare(&store, &keys, &[5; 32], "csv.v1", CSV).unwrap();
    let (again, schema) = load(&store, &keys, hash).unwrap();
    assert_eq!(
        (again.enc_root, again.plain_root),
        (sale.enc_root, sale.plain_root)
    );
    assert_eq!(schema, "csv.v1");
    // The same key cannot be prepared or registered twice.
    assert!(prepare(&store, &keys, &[5; 32], "csv.v1", CSV).is_err());
    mark_used(&keys, hash, "root seller buyer 10").unwrap();
    // A retry of the same deal is allowed, anything else is not.
    mark_used(&keys, hash, "root seller buyer 10").unwrap();
    assert!(mark_used(&keys, hash, "root seller other 10").is_err());
    assert!(mark_used(&keys, hash, "root seller buyer 9").is_err());
    assert!(mark_used(&keys, hash, "other seller buyer 10").is_err());

    std::fs::write(store.join(hex::encode(hash)).join("1.bin"), b"changed").unwrap();
    assert!(load(&store, &keys, hash).is_err());
}

#[test]
fn a_bad_csv_row_is_refused_and_nothing_is_written() {
    let dir = std::env::temp_dir().join(format!("prepare-bad-{}", std::process::id()));
    let (store, keys) = (dir.join("store"), dir.join("keys"));
    let bad = b"company,domain,email\nacme,https://acme.example,not-an-email\n";
    let Err(err) = prepare(&store, &keys, &[9; 32], "csv.v1", bad) else {
        panic!("a bad row was accepted");
    };
    assert_eq!(err.to_string(), "csv.v1 row 1 is not valid: Domain");
    assert!(!store.exists() && !keys.exists());
}
