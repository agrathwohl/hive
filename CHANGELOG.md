# Changelog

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
