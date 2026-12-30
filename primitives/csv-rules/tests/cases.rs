use csv_rules::{check_chunk, check_sale, SaleError, Violation, MAX_FILE_BYTES};
use sha2::{Digest, Sha256};

const CASES: &str = include_str!("../cases.tsv");
/// The market carries a copy of the file and pins the same hash.
const CASES_SHA256: &str = "99cf60b412232f87aeeed837f821ccce28d8398e69469f18df76d19bf1a247b7";

#[test]
fn shared_cases() {
    assert_eq!(hex::encode(Sha256::digest(CASES)), CASES_SHA256);
    for line in CASES.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let [name, index, data, want] = f[..] else {
            panic!("bad line: {line}");
        };
        let got = match check_chunk(index.parse().unwrap(), &hex::decode(data).unwrap()) {
            Ok(()) => "ok".to_string(),
            Err(v) => format!("{v:?}"),
        };
        assert_eq!(got, want, "{name}");
    }
}

#[test]
fn whole_sale_limits() {
    let head = b"company,domain,email".to_vec();
    let row = b"acme,acme.example,a@acme.example".to_vec();
    assert_eq!(check_sale(&[head.clone(), row.clone()]), Ok(()));
    assert_eq!(check_sale(&[head.clone()]), Err(SaleError::TooFewRows));
    assert_eq!(
        check_sale(&vec![head.clone(); 10_001]),
        Err(SaleError::TooManyRows)
    );
    let mut big = vec![head.clone()];
    big.resize(2 + MAX_FILE_BYTES / (row.len() + 1), row.clone());
    assert_eq!(check_sale(&big), Err(SaleError::TooLarge));
    assert_eq!(
        check_sale(&[head, row, b"acme".to_vec()]),
        Err(SaleError::Row(2, Violation::Columns))
    );
}
