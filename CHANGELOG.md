# Changelog

## v0.2.0

- **Breaking:** the Merkle tree, keys, and signatures use Hypercore 11's scheme
  (BLAKE2b, sized nodes, manifest-v1 key, `treeSignable`) instead of SHA-256.
  Logs written by v0.1.0 are incompatible.
- `Hive.Blake2b`: pure-Elixir 32-byte keyed BLAKE2b, equal to libsodium
  `crypto_generichash`
- `Hive.MerkleTree.key/1` and `discovery_key/1`: Hypercore key and discovery key
- Storage `tree` records are 40 bytes (size + hash); DATA proof nodes carry size
- `examples/hypercore`: Node.js bridge and demo that replicate Hive ⇄
  `hypercore@11.40.5` in both directions
- **Breaking:** DHT discovery uses hiveswarm v0.2.0's BEP5-style per-topic
  peer sets: `announce/1` registers the Hive replication port under a
  hex-encoded discovery-key topic; `lookup/1` returns all announcing peers
  (`{:ok, [endpoint]}`); `connect/1` fans out replication sessions to every
  discovered endpoint (`{:ok, [pid]}`); hiveswarm's 15-minute reannounce loop
  replaces `Hive.Swarm.Announcer`. Requires hiveswarm v0.2.0.

## v0.1.0

Initial release.

- Ed25519-identified append-only logs with signed Merkle tree heads
- Flat-tree indexing and SHA-256 Merkle proofs (via hiveswarm crypto)
- Durable per-log storage: append-only data/index, sparse tree file, atomic
  signed-head replacement, crash recovery by truncation to the signed head
- Binary replication protocol (OPEN/HEAD/REQUEST/DATA/ERROR) over any
  `Hiveswarm.Transport`; TcpNoise (X25519 + ChaCha20-Poly1305) by default
- Symmetric replication sessions: sequential verified sync with bounded
  retries, live signed-head pushes, peers serve whatever prefix they hold
- DHT discovery through hiveswarm: topic join plus endpoint records with
  30-minute re-announcement
- Property-based tests for the tree/proof core; integration tests for
  replication over both transports and DHT-discovered replication
