// Bridge between Hive logs and stock Hypercore 11 cores, for the local demo.
//
// It speaks Hive's wire protocol over plain TCP (Hiveswarm.Transport.TcpPlain
// framing: 4-byte big-endian length) and moves signed heads, blocks and Merkle
// proofs in and out of Hypercores with core.proof() / core.applyProof().
// It never holds a Hive secret key: every block is checked by the receiving
// side against the original writer's Ed25519 key.
//
//   node bridge.js pull <host> <port> <hive-public-key-hex>   Hive log -> Hypercore
//   node bridge.js serve <block>...                            Hypercore -> Hive reader

const fs = require('fs')
const net = require('net')
const os = require('os')
const path = require('path')
const flat = require('flat-tree')
const Hypercore = require('hypercore')

const OPEN = 1
const HEAD = 2
const REQUEST = 3
const DATA = 4
const ERROR = 5

const dirs = []
function tmpdir (name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `hive-bridge-${name}-`))
  dirs.push(dir)
  return dir
}

const hex = (buf) => buf.toString('hex')
const msg = (type, ...parts) => Buffer.concat([Buffer.from([1, type]), ...parts])
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b }
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b }
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b }

// Hypercore signs with a one-signer multisig wrapper; Hive keeps the raw Ed25519 signature.
const wrapSignature = (sig) => Buffer.concat([Buffer.from([1, 0]), sig, Buffer.from([0, 0])])
function unwrapSignature (sig) {
  if (sig.length !== 68 || sig[0] !== 1 || sig[1] !== 0 || sig[66] !== 0 || sig[67] !== 0) {
    throw new Error('expected a one-signer Hypercore signature without patches')
  }
  return sig.subarray(2, 66)
}

function framed (socket) {
  let buf = Buffer.alloc(0)
  const frames = []
  const waiting = []
  socket.on('data', (data) => {
    buf = Buffer.concat([buf, data])
    while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
      const frame = buf.subarray(4, 4 + buf.readUInt32BE(0))
      buf = buf.subarray(4 + frame.length)
      if (waiting.length) waiting.shift()(frame)
      else frames.push(frame)
    }
  })
  socket.on('close', () => { while (waiting.length) waiting.shift()(null) })
  return {
    send: (payload) => socket.write(Buffer.concat([u32(payload.length), payload])),
    recv: () => frames.length
      ? Promise.resolve(frames.shift())
      : new Promise((resolve) => waiting.push(resolve))
  }
}

function decode (frame) {
  if (frame === null) throw new Error('hive peer closed the connection')
  const type = frame[1]
  if (type === HEAD && frame[2] === 1) {
    return {
      type,
      length: Number(frame.readBigUInt64BE(3)),
      rootHash: frame.subarray(11, 43),
      signature: frame.subarray(43, 107)
    }
  }
  if (type === DATA) {
    const index = Number(frame.readBigUInt64BE(2))
    const blockLength = frame.readUInt32BE(10)
    const block = frame.subarray(14, 14 + blockLength)
    const count = frame.readUInt16BE(14 + blockLength)
    const nodes = []
    for (let i = 0, o = 16 + blockLength; i < count; i++, o += 48) {
      nodes.push({
        index: Number(frame.readBigUInt64BE(o)),
        size: Number(frame.readBigUInt64BE(o + 8)),
        hash: frame.subarray(o + 16, o + 48)
      })
    }
    return { type, index, block, nodes }
  }
  if (type === ERROR) throw new Error(`hive error ${frame.readUInt16BE(2)}: ${frame.subarray(6)}`)
  return { type }
}

function encodeData (index, block, nodes) {
  const encoded = nodes.map((n) => Buffer.concat([u64(n.index), u64(n.size), n.hash]))
  return msg(DATA, u64(index), u32(block.length), block, u16(nodes.length), ...encoded)
}

async function pull (host, port, publicKeyHex) {
  const publicKey = Buffer.from(publicKeyHex, 'hex')
  const manifest = Hypercore.parseManifest({ signers: [{ publicKey }] })
  const core = new Hypercore(tmpdir('pull'), Hypercore.key(publicKey))
  await core.ready()
  console.log(`hypercore key:  ${hex(core.key)}`)

  const socket = net.connect(port, host)
  const hive = framed(socket)
  hive.send(msg(OPEN, core.discoveryKey))

  const head = decode(await hive.recv())
  if (head.type !== HEAD) throw new Error('expected a signed HEAD from hive')
  const roots = new Set(flat.fullRoots(2 * head.length))

  for (let i = 0; i < head.length; i++) {
    hive.send(msg(REQUEST, u64(i)))
    const data = decode(await hive.recv())
    // Hive proof = sibling path to the block's full root, then the other full roots.
    const upgrade = i === 0
      ? {
          start: 0,
          length: head.length,
          nodes: data.nodes.filter((n) => roots.has(n.index)),
          additionalNodes: [],
          signature: wrapSignature(head.signature)
        }
      : null
    const applied = await core.applyProof({
      fork: 0,
      block: { index: i, value: data.block, nodes: data.nodes.filter((n) => !roots.has(n.index)) },
      hash: null,
      seek: null,
      upgrade,
      manifest: i === 0 ? manifest : null
    })
    if (!applied) throw new Error(`hypercore rejected block ${i}`)
  }
  socket.end()
  console.log(`hypercore verified ${core.length} blocks from hive`)

  // A second stock Hypercore that knows only the key replicates over the normal Hypercore protocol.
  const peer = new Hypercore(tmpdir('peer'), core.key)
  const a = core.replicate(true)
  const b = peer.replicate(false)
  a.pipe(b).pipe(a)
  await peer.update({ wait: true })
  for (let i = 0; i < peer.length; i++) {
    console.log(`hypercore peer block ${i}: ${await peer.get(i)}`)
  }
  await peer.close()
  await core.close()
}

async function serve (blocks) {
  const core = new Hypercore(tmpdir('serve'))
  await core.append(blocks)
  const signer = core.manifest.signers[0].publicKey

  const server = net.createServer(async (socket) => {
    try {
      const hive = framed(socket)
      const open = await hive.recv()
      if (open === null || open[1] !== OPEN || !open.subarray(2).equals(core.discoveryKey)) {
        return socket.destroy()
      }
      const { upgrade } = await core.proof({ upgrade: { start: 0, length: core.length } })
      hive.send(msg(HEAD, Buffer.from([1]), u64(core.length), await core.treeHash(), unwrapSignature(upgrade.signature)))

      for (let frame; (frame = await hive.recv()) !== null;) {
        if (frame[1] !== REQUEST) continue
        const index = Number(frame.readBigUInt64BE(2))
        const p = await core.proof({ block: { index, nodes: 0 }, upgrade: { start: 0, length: core.length } })
        hive.send(encodeData(index, p.block.value, [...p.block.nodes, ...p.upgrade.nodes]))
      }
    } catch (err) {
      console.error(err)
      socket.destroy()
    }
  })

  server.listen(0, '127.0.0.1', () => {
    console.log(`READY ${server.address().port} ${hex(signer)} ${hex(core.key)}`)
  })

  // The demo closes stdin when it is done.
  process.stdin.resume()
  await new Promise((resolve) => process.stdin.on('end', resolve))
  server.close()
  await core.close()
}

const [mode, ...args] = process.argv.slice(2)
const run = mode === 'pull' ? pull(args[0], Number(args[1]), args[2]) : serve(args)
run
  .then(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }) })
  .catch((err) => { console.error(err); process.exit(1) })
