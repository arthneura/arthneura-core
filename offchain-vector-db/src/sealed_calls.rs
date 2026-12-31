//! Chain calls for pay-on-key-reveal. Argument order follows the extrinsics
//! in `pallet_vector_db`.

use crate::merkle::{build_merkle_tree, generate_inclusion_proof, Blake2bHasher};
use crate::reveal_gate::{check_reveal, RevealState};
use crate::seal::SealedSale;
use crate::{CommitmentId, Did, MAX_CHUNK_LEN, PALLET_NAME};
use codec::Decode;
use rs_merkle::MerkleTree;
use subxt::dynamic::Value;
use subxt::tx::Signer;
use subxt::{Error, OnlineClient, PolkadotConfig};

/// Submits a call, waits for finality and returns the raw fields of `event`.
async fn submit(
    client: &OnlineClient<PolkadotConfig>,
    signer: &(impl Signer<PolkadotConfig> + Send + Sync),
    call: &str,
    args: Vec<Value>,
    event: &str,
) -> Result<Vec<u8>, Error> {
    let tx = subxt::dynamic::tx(PALLET_NAME, call, args);
    let events = client
        .tx()
        .sign_and_submit_then_watch_default(&tx, signer)
        .await?
        .wait_for_finalized_success()
        .await?;
    for e in events.iter() {
        let e = e?;
        if e.pallet_name() == PALLET_NAME && e.variant_name() == event {
            return Ok(e.field_bytes().to_vec());
        }
    }
    Err(Error::Other(format!("{event} event not found")))
}

pub async fn register_sealed(
    client: &OnlineClient<PolkadotConfig>,
    signer: &(impl Signer<PolkadotConfig> + Send + Sync),
    provider_did: Did,
    consumer_did: Did,
    sale: &SealedSale,
    metadata: Vec<u8>,
    expires_in_blocks: u32,
    price: u128,
) -> Result<CommitmentId, Error> {
    let args = vec![
        Value::from_bytes(provider_did),
        Value::from_bytes(consumer_did),
        Value::from_bytes(sale.enc_root),
        Value::from_bytes(sale.plain_root),
        Value::from_bytes(sale.key_hash),
        Value::u128(sale.enc_chunks.len() as u128),
        Value::from_bytes(metadata),
        Value::u128(expires_in_blocks as u128),
        Value::u128(price),
    ];
    let fields = submit(client, signer, "register_sealed", args, "SealedRegistered").await?;
    fields
        .get(..32)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Other("bad SealedRegistered event".into()))
}

pub async fn reveal_key(
    client: &OnlineClient<PolkadotConfig>,
    signer: &(impl Signer<PolkadotConfig> + Send + Sync),
    commitment_id: CommitmentId,
    key: [u8; 32],
) -> Result<(), Error> {
    ensure_can_reveal(client, signer.account_id().0, commitment_id, key).await?;
    let args = vec![Value::from_bytes(commitment_id), Value::from_bytes(key)];
    submit(client, signer, "reveal_key", args, "KeyRevealed").await?;
    Ok(())
}

pub struct FraudProof {
    pub enc_chunk: Vec<u8>,
    pub enc_proof: Vec<[u8; 32]>,
    pub plain_leaf: [u8; 32],
    pub plain_proof: Vec<[u8; 32]>,
}

/// `None` if the input cannot form a proof the pallet accepts.
pub fn fraud_proof(enc_chunks: &[Vec<u8>], leaves: &[[u8; 32]], index: u64) -> Option<FraudProof> {
    let i = usize::try_from(index).ok()?;
    let enc_chunk = enc_chunks.get(i)?.clone();
    if leaves.len() != enc_chunks.len() || enc_chunk.len() > MAX_CHUNK_LEN {
        return None;
    }
    let (_, enc_tree) = build_merkle_tree(enc_chunks);
    let plain_tree = MerkleTree::<Blake2bHasher>::from_leaves(leaves);
    Some(FraudProof {
        enc_chunk,
        enc_proof: generate_inclusion_proof(&enc_tree, i),
        plain_leaf: leaves[i],
        plain_proof: generate_inclusion_proof(&plain_tree, i),
    })
}

fn hashes(proof: Vec<[u8; 32]>) -> Value {
    Value::unnamed_composite(proof.into_iter().map(Value::from_bytes))
}

pub async fn prove_fraud(
    client: &OnlineClient<PolkadotConfig>,
    signer: &(impl Signer<PolkadotConfig> + Send + Sync),
    commitment_id: CommitmentId,
    index: u64,
    proof: FraudProof,
) -> Result<(), Error> {
    let args = vec![
        Value::from_bytes(commitment_id),
        Value::u128(index as u128),
        Value::from_bytes(proof.enc_chunk),
        hashes(proof.enc_proof),
        Value::from_bytes(proof.plain_leaf),
        hashes(proof.plain_proof),
    ];
    submit(client, signer, "prove_fraud", args, "FraudProven").await?;
    Ok(())
}

/// Buyer proves one encrypted chunk opens to a row that breaks csv.v1.
pub async fn prove_schema_violation(
    client: &OnlineClient<PolkadotConfig>,
    signer: &(impl Signer<PolkadotConfig> + Send + Sync),
    commitment_id: CommitmentId,
    index: u64,
    enc_chunk: Vec<u8>,
    enc_proof: Vec<[u8; 32]>,
) -> Result<(), Error> {
    let args = vec![
        Value::from_bytes(commitment_id),
        Value::u128(index as u128),
        Value::from_bytes(enc_chunk),
        hashes(enc_proof),
    ];
    submit(
        client,
        signer,
        "prove_schema_violation",
        args,
        "SchemaViolationProven",
    )
    .await?;
    Ok(())
}

/// Returns `paid_seller`.
pub async fn settle_sealed(
    client: &OnlineClient<PolkadotConfig>,
    signer: &(impl Signer<PolkadotConfig> + Send + Sync),
    commitment_id: CommitmentId,
) -> Result<bool, Error> {
    let args = vec![Value::from_bytes(commitment_id)];
    let fields = submit(client, signer, "settle_sealed", args, "SealedSettled").await?;
    fields
        .get(32)
        .map(|b| *b == 1)
        .ok_or_else(|| Error::Other("bad SealedSettled event".into()))
}

/// Reads one finalized block and refuses unless the pallet would accept.
async fn ensure_can_reveal(
    client: &OnlineClient<PolkadotConfig>,
    signer: [u8; 32],
    id: CommitmentId,
    key: [u8; 32],
) -> Result<(), Error> {
    let block = client.blocks().at_latest().await?;
    let storage = client.storage().at(block.hash());
    let read = |pallet: &'static str, map: &'static str, k: [u8; 32]| {
        let storage = storage.clone();
        async move {
            let addr = subxt::dynamic::storage(pallet, map, vec![Value::from_bytes(k)]);
            let value = storage.fetch(&addr).await?;
            value
                .map(|v| v.encoded().to_vec())
                .ok_or_else(|| Error::Other(format!("Cannot reveal: {map} not found on chain")))
        }
    };
    let bad = |_| Error::Other("Cannot reveal: unreadable chain record".into());

    let c = read(PALLET_NAME, "VectorCommitments", id).await?;
    type Id = [u8; 32];
    let (_, provider, _, _, _, _, status, _, _, locked_at) =
        <(Id, Id, Id, Id, u64, Vec<u8>, u8, u32, u32, Option<u32>)>::decode(&mut &c[..])
            .map_err(bad)?;
    let s = read(PALLET_NAME, "SealedTerms", id).await?;
    let (_, key_hash) = <(Id, Id)>::decode(&mut &s[..]).map_err(bad)?;
    let agent = read("AgentRegistry", "AgentProfiles", provider).await?;
    let (_, controller) = <(Id, Id)>::decode(&mut &agent[..]).map_err(bad)?;

    let state = RevealState {
        status,
        locked_at,
        controller,
        key_hash,
    };
    check_reveal(&state, signer, sp_core::blake2_256(&key), block.number())
        .map_err(|e| Error::Other(e.into()))
}
