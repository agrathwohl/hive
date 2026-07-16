# Hive

Append-only Merkle logs for [hiveswarm](https://github.com/agrathwohl/hiveswarm),
in Elixir.

Hive implements the append-only log concept pioneered by the Hypercore team at
Holepunch — a signed, Merkle-verified, replicatable log identified by an
Ed25519 public key — built natively on hiveswarm's crypto, transports, and
Kademlia DHT. It is a conceptual sibling of Hypercore, not a wire- or
storage-compatible port: Hive speaks its own binary protocol over hiveswarm
transports, just as Hypercore pairs with Hyperswarm.

## Features

- **Signed append-only logs** — each log is an Ed25519 key pair; every append
  re-signs a Merkle tree head, so any reader holding only the public key can
  verify every block
- **Merkle-verified replication** — blocks travel with flat-tree Merkle proofs;
  readers verify against the signed head before persisting anything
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
| `Hive.MerkleTree` | Leaf/parent/root hashing, proof generation and verification, head signing |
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

- Block `i` hashes to leaf `2i` of a flat tree:
  `leaf = H(<<0x00, byte_size(block)::64, block>>)`,
  `parent = H(<<0x01, left::32-bytes, right::32-bytes>>)` (SHA-256 via
  `Hiveswarm.Crypto`).
- A log of length `n` has `root_hash = H(<<0x02, n::64>> <> roots)` over its
  full-subtree roots, and the writer signs
  `<<"hive-head-v1", n::64, root_hash>>` with the log's Ed25519 secret key.
- Replicated blocks arrive with their sibling path and other-root hashes;
  `Hive.Core` verifies the head signature and the proof before anything is
  persisted. Because the tree is append-only, proofs remain valid under every
  newer head.

## Storage Layout

One directory per log: `key.pub` (32 B), `key.secret` (32 B, writers only,
mode 0600), `data` (concatenated blocks), `index` (12 B per block:
offset u64 + length u32), `tree` (32 B Merkle node records at
`flat_index * 32`), `head` (104 B: length u64 + root hash + signature,
replaced atomically via temp file + rename after data/index/tree are fsynced).
On open, anything beyond the signed head is truncated (crash recovery).

## Wire Protocol

Envelope `<<1::8, type::8, payload::binary>>`, one message per transport frame:
OPEN (0x01, discovery key), HEAD (0x02, optional signed head), REQUEST (0x03,
block index), DATA (0x04, block + proof nodes), ERROR (0x05, code + message;
400/404/416). Sessions are symmetric after the OPEN/HEAD handshake: either
side may request, serve, or push heads. Frames over 2 MiB are rejected
(inbound also at the socket level via `packet_size`); blocks are capped at
1 MiB. Replication sessions — inbound and outbound combined — run under a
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
