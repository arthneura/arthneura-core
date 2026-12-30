//! The csv.v1 rules for a sealed sale, one chunk per row. The client runs them
//! before a sale is prepared, and the pallet is meant to run the same code on
//! one revealed chunk. The market has its own Go copy; `cases.tsv` holds both
//! to the same answers.
#![no_std]

/// Same as the chain's MAX_CHUNK_LEN.
pub const MAX_CHUNK_BYTES: usize = 1024;
pub const MAX_CHUNKS: usize = 10_000;
/// Limit on the joined file, where every row gets a newline.
pub const MAX_FILE_BYTES: usize = 256 * 1024;

/// Why one chunk breaks the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    Empty,
    TooLong,
    Newline,
    LoneCr,
    Nul,
    Utf8,
    Header,
    Columns,
    Company,
    Domain,
    Email,
}

/// Why a whole sale breaks the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaleError {
    TooFewRows,
    TooManyRows,
    TooLarge,
    /// Chunk index (0 is the header) and what is wrong with it.
    Row(usize, Violation),
}

impl core::fmt::Display for SaleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SaleError::TooFewRows => f.write_str("csv.v1 needs a header and at least one row"),
            SaleError::TooManyRows => write!(f, "csv.v1 allows at most {MAX_CHUNKS} lines"),
            SaleError::TooLarge => write!(f, "csv.v1 allows at most {MAX_FILE_BYTES} bytes"),
            SaleError::Row(0, v) => write!(f, "csv.v1 header is not valid: {v:?}"),
            SaleError::Row(i, v) => write!(f, "csv.v1 row {i} is not valid: {v:?}"),
        }
    }
}

impl core::error::Error for SaleError {}

/// Rules for the chunk at `index`. Chunk 0 is the header.
pub fn check_chunk(index: u64, chunk: &[u8]) -> Result<(), Violation> {
    if chunk.is_empty() {
        return Err(Violation::Empty);
    }
    if chunk.len() > MAX_CHUNK_BYTES {
        return Err(Violation::TooLong);
    }
    if chunk.contains(&b'\n') {
        return Err(Violation::Newline);
    }
    if chunk == b"\r" {
        return Err(Violation::LoneCr);
    }
    if chunk.contains(&0) {
        return Err(Violation::Nul);
    }
    let text = core::str::from_utf8(chunk).map_err(|_| Violation::Utf8)?;
    let mut fields = text.split(',').map(str::trim);
    let (Some(company), Some(domain), Some(email)) = (fields.next(), fields.next(), fields.next())
    else {
        return Err(if index == 0 {
            Violation::Header
        } else {
            Violation::Columns
        });
    };
    if index == 0 {
        return if (company, domain, email) == ("company", "domain", "email") {
            Ok(())
        } else {
            Err(Violation::Header)
        };
    }
    if company.is_empty() {
        return Err(Violation::Company);
    }
    if domain.is_empty() || domain.contains("://") {
        return Err(Violation::Domain);
    }
    if !email.contains('@') || email.starts_with('@') || email.ends_with('@') {
        return Err(Violation::Email);
    }
    Ok(())
}

/// Rules for all chunks of a sale.
pub fn check_sale<T: AsRef<[u8]>>(chunks: &[T]) -> Result<(), SaleError> {
    if chunks.len() < 2 {
        return Err(SaleError::TooFewRows);
    }
    if chunks.len() > MAX_CHUNKS {
        return Err(SaleError::TooManyRows);
    }
    if chunks.iter().map(|c| c.as_ref().len() + 1).sum::<usize>() > MAX_FILE_BYTES {
        return Err(SaleError::TooLarge);
    }
    for (i, c) in chunks.iter().enumerate() {
        check_chunk(i as u64, c.as_ref()).map_err(|v| SaleError::Row(i, v))?;
    }
    Ok(())
}
