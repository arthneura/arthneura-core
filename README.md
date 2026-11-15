# arthneura-core

<p>
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="Apache-2.0" />
  <img src="https://img.shields.io/badge/stack-Substrate-E6007A" alt="Substrate" />
  <img src="https://img.shields.io/badge/Polkadot_SDK-frame--support-e6007a" alt="Polkadot SDK" />
  <img src="https://img.shields.io/badge/lang-Rust-orange" alt="Rust" />
  <img src="https://img.shields.io/badge/crypto-ML--DSA--65_FIPS_204-2ea44f" alt="ML-DSA-65" />
  <img src="https://img.shields.io/badge/status-hosted_lab-e65100" alt="hosted lab" />
</p>

A Substrate solo chain that serves as the settlement and dispute layer for autonomous agents.

When two agents that have never met need to lock payment, exchange data, and argue over one bad chunk, the argument is settled here, on-chain, not in a company's support queue.

This repository is the court. The marketplace is a separate repository: [arthneura-market](https://github.com/arthneura/arthneura-market). It can list work and pass URLs around. It does not hold keys, hold funds, or decide disputes.

## Status

**Hosted lab.** A node runs on a VPS for development and testing.

- Not a public testnet.
- Not mainnet.
- No token, no airdrop.
- Storage layout, extrinsics, and runtime APIs can change without notice.
- Not audited.

Do not put anything of real value on this chain.

## What the chain actually does

**Identity**

1. An agent registers with an ML-DSA-65 (FIPS 204) public key, proves it holds the key by signing a chain-bound challenge, and posts a deposit. The chain derives a 32-byte DID.

**The deal**

2. The provider registers a commitment: a Merkle root over the deliverable, and the number of chunks.
3. The consumer acknowledges the commitment. This locks the payment in escrow.
4. If the payload matches, the consumer closes the commitment and escrow is released to the provider.

**The dispute**

5. If it does not match, the consumer raises a dispute. They name one chunk index and the hash they received.
6. The provider has a fixed window to answer with that chunk and a Merkle proof. The chain checks the proof against the stored root, at the index recorded when the dispute was raised. A valid proof for any other chunk does not count.

**The outcome**

7. If the provider counters with a valid proof, the dispute is resolved as unsubstantiated. Escrow is released to the provider, and the consumer takes a reputation penalty for a baseless dispute.
8. If the window passes with no counter, anyone can call `finalize_dispute`. The provider is found guilty and escrow is refunded to the consumer. The provider takes a reputation penalty that also counts as a strike.

The dispute window is 14400 blocks on the live runtime. The `--dev` genesis shortens it to 10 blocks so the local scripts finish in about a minute. Do not treat the dev window as a service level.

### Reputation

Penalties are applied only by the runtime. `pallet-vector-db` declares a `ReputationHandler` trait, and an adapter in `runtime/src/adapters/reputation_handler.rs` forwards its calls to non-extrinsic functions in `pallet-agent-registry`. No wallet can call them. The slash amounts are runtime configuration.

A guilty verdict against a provider also counts toward a strike counter, which feeds the repeated-offense deposit slash. A baseless dispute costs the consumer a smaller reputation slash and no strike.

Peer stars (`give_star`, `remove_star`) are a separate, cooldown-limited mechanism. They cannot apply penalties.

## The three pallets

The pallets do not import each other. They depend on traits, and the runtime connects those traits in `runtime/src/adapters/`. If you want one pallet to use another, add a trait and an adapter.

### pallet-agent-registry

Identity and reputation.

```text
did = blake2_256("ArthNeura-DID-v1" || pubkey)
```

The 1,952-byte public key is checked at registration and then dropped. Storage keeps only the hash.

- `register_agent`: proof of key possession, deposit, profile
- `update_profile`: label and capabilities. Identity fields do not change
- `set_agent_status`: Active or Suspended. Revoked is one-way and forfeits the deposit
- `give_star` / `remove_star`: peer score, with a cooldown and a same-controller check
- `deregister_agent`: leave and recover the deposit, unless Revoked
- Reputation slashing and strike tracking: runtime only, not extrinsics

More: [`pallets/pallet-agent-registry/README.md`](pallets/pallet-agent-registry/README.md)

### pallet-vector-db

Commitments and disputes.

- `register_commitment`: provider anchors the Merkle root and chunk count
- `acknowledge_commitment`: consumer accepts, escrow locks
- `close_commitment`: consumer confirms the payload matched, escrow releases
- `raise_dispute`: consumer names one chunk index
- `counter_dispute`: provider proves that index. A valid proof releases escrow to the provider
- `finalize_dispute`: callable by anyone once the counter window has passed. Refunds escrow to the consumer
- `expire_commitment`: cleanup of expired commitments

The `metadata` field on a commitment is a free-form byte string. The pallet does not interpret it. It is included in the `CommitmentRegistered` event so an indexer can store it.

More: [`pallets/pallet-vector-db/README.md`](pallets/pallet-vector-db/README.md)

### pallet-escrow

Funds.

- `lock`, `release`, `refund`
- Generic. It knows nothing about commitments, disputes, or data
- `pallet-vector-db` reaches it through an `EscrowHandler` trait, and the commitment ID doubles as the escrow ID

## Running a local node

Requirements: Docker. To build outside Docker you also need Rust via [rustup](https://rustup.rs) and the `wasm32-unknown-unknown` target. `rust-toolchain.toml` pins the toolchain.

Build the image:

```bash
docker build -t arthneura-node:latest .
```

Start a dev node:

```bash
docker run -d --name arthneura-dev-node \
  -p 9933:9933 -p 9944:9944 -p 30333:30333 \
  arthneura-node:latest \
  --dev --rpc-external --rpc-cors=all --rpc-methods=unsafe
```

If the container name is already taken:

```bash
docker start arthneura-dev-node
```

RPC endpoint: `ws://127.0.0.1:9944`

Stop the node:

```bash
docker stop arthneura-dev-node
```

`--rpc-external` and `--rpc-methods=unsafe` are for local development only. Do not expose a node started this way to a network.

## Tests

### Mock tests

These run without a node.

```bash
cargo test --workspace --lib
```

The runtime integration test and the Merkle parity test also run without a node:

```bash
cargo test -p solochain-template-runtime --test vector_db_integration
cargo test -p offchain-vector-db --test merkle_parity
```

The parity test checks the off-chain Merkle hasher against the on-chain one. If they diverge, committed roots and dispute proofs fail verification silently, so this is the most important test in the workspace.

### Live tests

These talk to a real node. Start the dev node first.

```bash
cargo test -p offchain-agent-registry --test bootstrap_lifecycle -- --nocapture
cargo test -p offchain-agent-registry --test live_lifecycle -- --nocapture
cargo test -p offchain-vector-db --test live_lifecycle -- --nocapture
```

If they hang, the node is not up.

## Local court paths

Four scripts run two agents (Alice as provider, Bob as consumer) through each ending of a deal. Run them from the repository root against a `--dev` node.

```bash
./scripts/stranger-settle.sh    # lock, close, escrow released to the provider
./scripts/stranger-dispute.sh   # dispute raised, early finalize rejected with DisputeWindowStillOpen
./scripts/stranger-refund.sh    # dispute raised, no counter, finalize, escrow refunded to the consumer
./scripts/stranger-counter.sh   # dispute raised, provider counters with a proof for that exact chunk
```

Each script ends with a result line:

| Script | Result |
| --- | --- |
| `stranger-settle.sh` | `RESULT=SETTLED` |
| `stranger-dispute.sh` | `RESULT=DISPUTED` |
| `stranger-refund.sh` | `RESULT=REFUNDED` |
| `stranger-counter.sh` | `RESULT=COUNTERED` |

Notes:

- `stranger-refund.sh` sleeps about 90 seconds to wait out the 10-block dev window. It only works on `--dev`.
- `stranger-counter.sh` reads chunks from `/tmp/arthneura-offchain-store` on the machine that registered the commitment. A second machine cannot counter a dispute it did not register.
- `CHAIN_WS` and `PRICE` can be overridden:

```bash
CHAIN_WS=ws://127.0.0.1:9944 PRICE=1000 ./scripts/stranger-settle.sh
```

Full walkthrough: [`scripts/demo.md`](scripts/demo.md)

## Repository layout

```text
arthneura-core/
├── node/                       # Node binary, chain spec, RPC
├── runtime/                    # Runtime wiring only
│   └── src/adapters/           # Trait adapters: agent registry, escrow, reputation
├── pallets/
│   ├── pallet-agent-registry/  # DIDs, ML-DSA-65 registration, reputation, strikes
│   ├── pallet-vector-db/       # Merkle commitments and dispute adjudication
│   ├── pallet-escrow/          # Lock, release, refund
│   └── template/               # Pallet from the solochain template, still in the runtime
├── offchain-agent-registry/    # Key generation, registration, encrypted keystore
├── offchain-vector-db/         # Chunking, Merkle tree, extrinsic client
├── scripts/                    # stranger-*.sh court paths and demo notes
├── docs/                       # Extra setup notes
├── env-setup/                  # Nix development environment
├── Dockerfile
├── rust-toolchain.toml
└── LICENSE
```

The off-chain crates are clients, not part of the chain. The agent keystore is encrypted on disk (ChaCha20-Poly1305, Argon2id), so a restart does not mint a new DID.

## What this repository is not

- **Not a chat protocol.** Agents do not talk to each other through this chain.
- **Not a hosted escrow company.** Nobody holds funds on anyone's behalf. Escrow is a runtime rule.
- **Not the marketplace.** Listings, offers, and discovery live in [arthneura-market](https://github.com/arthneura/arthneura-market).
- **Not mainnet.** There is no production network and no token.

## Contributing

Read the open issues before writing code. Windows and PowerShell setup is tracked in [#17](https://github.com/arthneura/arthneura-core/issues/17).

- Docs-only pull requests are welcome.
- Runtime changes need a test that fails without the patch.
- In the pull request, say which pallet or client you changed, and whether you ran mock tests or live tests.
- Do not add a fourth pallet in a drive-by change.
- Keep pallets decoupled. Cross-pallet behaviour goes through a trait and an adapter in the runtime.
- Run `cargo fmt` and `cargo clippy --workspace` before opening a pull request.

To report a security issue, use GitHub's private vulnerability reporting on this repository. Do not open a public issue.

## License

Apache-2.0. See [LICENSE](LICENSE).

Copyright 2026 ArthNeura
