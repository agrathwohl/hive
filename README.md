# Hive

Append-only Merkle logs for [hiveswarm](https://github.com/agrathwohl/hiveswarm),
in Elixir.

Hive implements the append-only log concept pioneered by the Hypercore team at
Holepunch — a signed, Merkle-verified, replicatable log identified by an
Ed25519 public key — built natively on hiveswarm's crypto, transports, and
Kademlia DHT. It is not a port of Hypercore: Hive speaks its own binary
protocol over hiveswarm transports and keeps its own storage format. Its
Merkle tree, keys, and signatures, however, are byte-for-byte compatible with
Hypercore 11, so a Hive log and a Hypercore verify each other's data — see
[Hypercore Compatibility](#hypercore-compatibility).

## Features

- **Signed append-only logs** — each log is an Ed25519 key pair; every append
  re-signs a Merkle tree head, so any reader holding only the public key can
  verify every block
- **Merkle-verified replication** — blocks travel with flat-tree Merkle proofs;
  readers verify against the signed head before persisting anything
- **Hypercore-compatible crypto** — BLAKE2b Merkle tree, Hypercore 11
  manifest-v1 keys, discovery keys, and head signatures; a stock Hypercore
  accepts Hive proofs and Hive accepts Hypercore proofs (`examples/hypercore`)
- **Durable storage** — per-log directory with append-only data/index files,
  fsync-before-head ordering, atomic head replacement, crash recovery by
  truncating to the last signed head
- **Live replication** — persistent symmetric sessions; writers push new signed
  heads to connected peers, and any peer serves the blocks it has (readers
  re-seed other readers)
- **Encrypted transport by default** — `Hiveswarm.Transport.TcpNoise`
  (X25519 + ChaCha20-Poly1305)
- **DHT discovery** — announce and find replication endpoints through the
  hiveswarm Kademlia DHT with periodic re-announcement

## Architecture

```
Hive.Application (Supervisor)
├── Hive.Registry                (cores by {discovery_key, path})
├── Hive.CoreSupervisor          (DynamicSupervisor for Hive.Core)
├── Hive.SessionSupervisor       (DynamicSupervisor for replication sessions)
├── Hive.AnnouncerSupervisor     (DynamicSupervisor for DHT announcers)
└── Hive.Replication.Listener    (accept loop for inbound replication)
```

| Module | Purpose |
|--------|---------|
| `Hive` | Facade: `create/2`, `open/1`, `reader/2`, `append/2`, `get/2`, `length/1`, `head_length/1`, `info/1`, `public_key/1`, `discovery_key/1`, `whereis/1`, `replicate/3,4`, `close/1`, `announce/1`, `unannounce/1`, `lookup/1`, `connect/1` |
| `Hive.Core` | Per-log GenServer: appends, verified inserts, head adoption (sole signature verifier), session head pushes |
| `Hive.FlatTree` | Flat-tree index arithmetic (depth/offset/index/parent/sibling/children/spans/full_roots) |
| `Hive.MerkleTree` | Hypercore-compatible leaf/parent/root hashing, keys, proof generation and verification, head signing |
| `Hive.Blake2b` | 32-byte keyed BLAKE2b, equal to libsodium `crypto_generichash` (pure Elixir) |
| `Hive.Storage` | Per-log directory: `data`, `index`, `tree`, `head`, `key.pub`, `key.secret` |
| `Hive.Protocol` | Binary codec: OPEN, HEAD, REQUEST, DATA, ERROR |
| `Hive.Replication` | Symmetric session loop: sync, retry, live head updates |
| `Hive.Replication.Listener` | Inbound accept loop (Task per connection) |
| `Hive.Swarm` | DHT announce/lookup/connect via hiveswarm |
| `Hive.Swarm.Announcer` | Per-log 30-minute re-announcement |

## Quick Start

Writer:

```elixir
{:ok, log} = Hive.create("/var/data/my-log")
{:ok, 3} = Hive.append(log, ["one", "two", "three"])
:ok = Hive.announce(log)

Hive.public_key(log)
# => share this 32-byte key with readers
```

Reader (any node on the same hiveswarm network):

```elixir
{:ok, log} = Hive.reader(public_key, "/var/data/my-log-replica")
{:ok, _session} = Hive.connect(log)

# blocks arrive verified; poll or check:
Hive.length(log)        # locally verified blocks
Hive.head_length(log)   # length of the newest signed head seen
{:ok, "one"} = Hive.get(log, 0)
```

Replication without the DHT (direct endpoint):

```elixir
{:ok, _session} = Hive.replicate(log, "203.0.113.7", 49838)
```

## How Verification Works
`H` is 32-byte BLAKE2b (`Hive.Blake2b`) and integers are little-endian,
exactly as in Hypercore 11 (`hypercore-crypto`, `hypercore/lib/caps.js`).


- Block `i` hashes to leaf `2i` of a flat tree:
  `leaf = H(<<0x00, size::64, block>>)`. Every node also carries `size`, the
  byte length of all blocks under it:
  `parent = H(<<0x01, (left_size + right_size)::64, left::32-bytes, right::32-bytes>>)`.
- A log of length `n` has
  `root_hash = H(<<0x02>> <> for each full root: <<hash::32-bytes, index::64, size::64>>)`.
- The log's Hypercore key is the hash of Hypercore's default manifest v1 for
  the writer's Ed25519 public key (`Hive.MerkleTree.key/1`); the discovery key
  is `H("hypercore")` keyed with that key (`Hive.MerkleTree.discovery_key/1`).
- The writer signs Hypercore's `treeSignable`,
  `<<TREE::32-bytes, key::32-bytes, root_hash::32-bytes, n::64, 0::64>>`
  (fork is always 0), with the log's Ed25519 secret key.
- Replicated blocks arrive with their sibling path and other-root hashes;
  `Hive.Core` verifies the head signature and the proof before anything is
  persisted. Because the tree is append-only, proofs remain valid under every
  newer head.

## Storage Layout

One directory per log: `key.pub` (32 B), `key.secret` (32 B, writers only,
mode 0600), `data` (concatenated blocks), `index` (12 B per block:
offset u64 + length u32), `tree` (40 B Merkle node records, size u64 + hash,
at `flat_index * 40`), `head` (104 B: length u64 + root hash + signature,
replaced atomically via temp file + rename after data/index/tree are fsynced).
On open, anything beyond the signed head is truncated (crash recovery).

## Wire Protocol

Envelope `<<1::8, type::8, payload::binary>>`, one message per transport frame:
OPEN (0x01, discovery key), HEAD (0x02, optional signed head), REQUEST (0x03,
block index), DATA (0x04, block + proof nodes, each `flat_index u64, size u64,
hash`), ERROR (0x05, code + message;
400/404/416). Sessions are symmetric after the OPEN/HEAD handshake: either
side may request, serve, or push heads. Frames over 2 MiB are rejected
(inbound also at the socket level via `packet_size`); blocks are capped at
1 MiB. Replication sessions — inbound and outbound combined — run under a

## Hypercore Compatibility

Hive's tree, keys, and signatures match Hypercore 11 (manifest v1, one
Ed25519 signer). A Hive log and a Hypercore with the same key pair and the same
blocks have the same key, discovery key, root hash, and signatures.
`test/hive/hypercore_compat_test.exs` pins this against values produced by
`hypercore@11.40.5`.

| Layer | Hive | Hypercore |
|-------|------|-----------|
| Tree, key, discovery key, signed bytes | same | same |
| Proof for one block | sibling path, then the other full roots | `block.nodes`, then `upgrade.nodes` (same nodes, same order) |
| Signature encoding | raw 64-byte Ed25519 | one-signer multisig: `<<1, 0>> <> sig <> <<0, 0>>` |
| Wire protocol | Hive OPEN/HEAD/REQUEST/DATA | protomux `hypercore/alpha` over Noise |
| Network | hiveswarm (Kademlia over TCP) | Hyperswarm / HyperDHT (UDX over UDP) |
| Storage | Hive files (above) | hypercore-storage |

Because the cryptography is shared, a bridge only translates the wire format.
It never needs the writer's secret key, and readers on either side verify every
block against the original writer's key. The bridge uses Hypercore's public
`core.proof()` and `core.applyProof()`.

### Example: Hive ⇄ Hypercore bridge

`examples/hypercore/` has a Node.js bridge (`bridge.js`, stock
`hypercore@11.40.5`) and an Elixir driver (`demo.exs`). It runs locally over
plain TCP:

```bash
(cd examples/hypercore && npm install)
mix run --no-start examples/hypercore/demo.exs
```

```
== Hive writer -> Hypercore ==
hive key:       770e2806a2592cebd58ae1183319446f366015133f031ba64b28fa28a68f84bd
hypercore key:  770e2806a2592cebd58ae1183319446f366015133f031ba64b28fa28a68f84bd
hypercore verified 3 blocks from hive
hypercore peer block 0: hello
hypercore peer block 1: from
hypercore peer block 2: hive

== Hypercore writer -> Hive reader ==
hypercore key:  c4bab4c66b0104b4259f478243465951e9ce7f832e1bb1956a3ce9e4edba04d5
hive reader block 0: hello
hive reader block 1: from
hive reader block 2: hypercore
```

1. **Hive → Hypercore** (`bridge.js pull`): the bridge opens a stock Hypercore
   with `Hypercore.key(hivePublicKey)`, requests each block from the Hive
   replication listener, and applies it with `core.applyProof()`. The first
   proof carries the upgrade: the other full roots, the wrapped signature, and
   the manifest. A second Hypercore that knows only the key then replicates
   from it over the normal Hypercore protocol.
2. **Hypercore → Hive** (`bridge.js serve`): the bridge creates an ordinary
   Hypercore writer and serves it over the Hive protocol. Each DATA frame comes
   from `core.proof({ block, upgrade: { start: 0, length } })`. `Hive.reader/2`
   with the Hypercore's signer public key replicates and verifies it like any
   Hive log.

Using it from your own code:

```elixir
# The Hypercore identity of a Hive log: give this key to Hypercore peers.
{:ok, log} = Hive.create("/var/data/my-log")
hypercore_key = Hive.MerkleTree.key(Hive.public_key(log))

# Read a Hypercore through a bridge. Pass the signer's Ed25519 public key
# (core.manifest.signers[0].publicKey), not the Hypercore key.
{:ok, reader} = Hive.reader(signer_public_key, "/var/data/replica")

{:ok, _session} =
  Hive.replicate(reader, "127.0.0.1", bridge_port, transport: Hiveswarm.Transport.TcpPlain)
```

Limits:

- Only Hypercore's default manifest v1: one Ed25519 signer, no patches, no
  prologue. Multisig, legacy compat-mode cores, block encryption, and truncated
  (forked) Hypercores are not supported.
- `Hive.reader/2` needs the signer's public key. A Hypercore key alone (a
  manifest hash) is not enough, because Hive does not fetch manifests.
- Hive does not speak Hypercore's wire protocol or join Hyperswarm; the bridge
  is the connection point. The example bridge uses plain TCP and is for local
  use.
- `Hive.Blake2b` is pure Elixir: about 100 µs per single-block hash on OTP 28,
  much slower than a native hash.
supervisor capped at 256 concurrent sessions.

## Configuration

| Key | Default | Description |
|-----|---------|-------------|
| `:port` | `0` | Replication listener port (0 = ephemeral; `Hive.Replication.Listener.port/0` returns the bound port) |
| `:transport` | `Hiveswarm.Transport.TcpNoise` | Any `Hiveswarm.Transport` implementation |

DHT announcements store the endpoint under `H("hive-ep" <> discovery_key)`
and join the topic `Base.encode16(discovery_key, case: :lower)`; the announced
host comes from hiveswarm's `:host` config (default `"127.0.0.1"` — set it to
your reachable address for cross-node discovery).

## Limitations

- Replication is sequential and contiguous: a reader's local store is always a
  verified prefix `[0, length)`. The protocol carries per-block proofs, so
  sparse sync is possible at the wire level, but the built-in sync strategy
  requests blocks in order, one in flight per session.
- One log per replication connection (no multiplexing).
- DHT discovery inherits hiveswarm's one-value-per-key limitation: only one
  endpoint per log is discoverable at a time (last announcer wins).
- `Hiveswarm.Transport.TcpNoise` performs an ephemeral-only X25519 handshake
  (no static-key authentication — see hiveswarm's own docs); transport
  encryption does not authenticate peers. Log integrity never depends on the
  transport: every block is verified against the signed head.
- No multiwriter; a log has exactly one writing key pair.

## Development

Requires Elixir 1.18+ and OTP 27+. Expects a sibling checkout of hiveswarm at
`../hiveswarm` (or edit `mix.exs` to use the git dependency).

```bash
cd hive
nix develop   # optional, NixOS users
mix deps.get
mix test
```

## License

MIT
