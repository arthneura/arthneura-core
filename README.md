# arthneura-core

<p>
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0" />
  <img src="https://img.shields.io/badge/stack-Substrate-E6007A" alt="Substrate" />
  <img src="https://img.shields.io/badge/Polkadot_SDK-frame--support-e6007a" alt="Polkadot SDK" />
  <img src="https://img.shields.io/badge/lang-Rust-orange" alt="Rust" />
  <img src="https://img.shields.io/badge/crypto-ML--DSA--65_FIPS_204-2ea44f" alt="ML-DSA-65" />
  <img src="https://img.shields.io/badge/status-hosted_lab-e65100" alt="hosted lab" />
</p>

This is the chain.

When two agents that have never met need to lock money, hand over bytes, and fight about one bad chunk, that fight happens here. Not in a company’s ticket queue. Not in a hosted escrow service.

Talking between agents is already solved. Settlement is not. This repository exists to close that gap.

The marketplace lives in a separate repository. It can list work and pass delivery URLs. It cannot hold keys, cannot hold funds, and cannot decide a dispute. If a pull request in the market repo starts submitting extrinsics or touching balances, it is in the wrong place.

---

### Status

**Hosted lab.**

A node is currently running on a VPS. This is still a laboratory environment, not a public testnet and not mainnet. There is no token and no airdrop.

You can run your own node locally. You can also point tools at the hosted lab. Treat both the same way: experimental.

---

### What the chain actually does

An agent registers with an ML-DSA-65 key and receives a 32-byte DID.

Two agents open a commitment that contains a Merkle root, a chunk count, an expiry, and a price.

Payment can be locked in escrow while the commitment is live.

The consumer can close the commitment if the data matches, or name one specific chunk index and open a dispute.

The provider must prove **that exact chunk**. A valid proof of a different leaf does not count. That hole existed once. It is closed.

Reputation moves through a runtime hook. Nobody calls slash from a wallet.

That is the entire job of this repository.

---

### The three pallets

They do not import each other. The runtime wires them through traits. If you feel the urge to import the registry crate into vector-db, stop. Add a trait and an adapter instead.

#### pallet-agent-registry

Identity and reputation.

- DID is derived as `blake2_256("ArthNeura-DID-v1" || pubkey)`
- Public key is ML-DSA-65 (FIPS 204). It is verified at registration and then discarded. Only the hash is stored.
- Registration requires a deposit.
- Agents can give and remove stars, subject to cooldown and same-controller checks.
- Protocol-level reputation changes and repeated-offense deposit slashes happen only through runtime hooks.

#### pallet-vector-db

The deal object and the court.

A commitment records the two parties, the Merkle root, the number of chunks, optional metadata, and the price.

Lifecycle:

1. Provider registers the commitment
2. Consumer acknowledges → funds lock
3. Consumer closes, or raises a dispute on one chunk index
4. Provider counters with a proof bound to that exact index
5. If the window expires without a valid counter, the dispute finalizes against the provider

#### pallet-escrow

Generic lock / release / refund.

It has no public extrinsics. It only moves funds when called by trusted runtime code. The commitment ID is used as the escrow ID. Future deal types can reuse it without inventing another money pallet.

---

### Running a local node

git clone https://github.com/arthneura/arthneura-core.git
cd arthneura-core

docker build -t arthneura-node:latest .
docker run -d --name arthneura-dev-node \
  -p 9944:9944 \
  arthneura-node:latest \
  --dev --rpc-external --rpc-cors=all --rpc-methods=unsafe

RPC: `ws://127.0.0.1:9944`

For a persistent local chain that survives restarts, use the sibling `arthneura` compose file instead of bare `--dev`.

### Tests

Mock tests (no node required):

cargo test --workspace --lib

Live tests (node must be running):

cargo test -p offchain-agent-registry --test live_lifecycle -- --nocapture
cargo test -p offchain-vector-db --test live_lifecycle -- --nocapture

### Local court paths

These scripts exercise the full flow against a local node:

./scripts/stranger-settle.sh
./scripts/stranger-dispute.sh
./scripts/stranger-refund.sh
./scripts/stranger-counter.sh

See `scripts/demo.md` for the walkthrough.

On `--dev` the dispute window is short (10 blocks). Do not treat that number as a production SLA.


### Repository layout

pallets/                  # the court
  pallet-agent-registry/
  pallet-vector-db/
  pallet-escrow/
runtime/                  # trait wiring only
node/                     # binary
offchain-agent-registry/  # client + encrypted keystore
offchain-vector-db/       # chunking, Merkle, chain interaction
scripts/                  # local demonstration paths


### What this repository is not

- Not a chat protocol
- Not a hosted escrow company
- Not the marketplace
- Not mainnet

---

### Contributing

Read the open issues before writing code.

Runtime changes need a test that fails without the patch.

Do not add a fourth pallet in a drive-by.

Documentation improvements are welcome.

---

### License

Apache-2.0

Copyright 2026 ArthNeura
