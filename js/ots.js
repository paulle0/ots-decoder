// Decoder for OpenTimestamps (.ots) detached proof files.
//
// A direct port of src/main.zig from the otsdecode CLI. Instead of printing,
// decode() returns a structured result so the page can render it; the parsing
// rules, the tree walk and the reported fields are the same.

const Ots = (function () {

const { sha1, sha256, ripemd160, keccak256 } = OtsHash;

// ---------------------------------------------------------------------------
// Format constants
// ---------------------------------------------------------------------------

/// 31 magic bytes at the start of every detached .ots file.
const MAGIC = Uint8Array.from([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d,
  0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2,
  0xe8, 0x84, 0xe8, 0x92, 0x94,
]);

// Unary crypto operations
const OP_SHA1 = 0x02;
const OP_RIPEMD160 = 0x03;
const OP_SHA256 = 0x08;
const OP_KECCAK256 = 0x67;

// Binary operations (take a varbytes argument)
const OP_APPEND = 0xf0;
const OP_PREPEND = 0xf1;
const OP_REVERSE = 0xf2;
const OP_HEXLIFY = 0xf3;

// Timestamp stream markers
const TAG_ATTESTATION = 0x00;
const TAG_FORK = 0xff;

// 8-byte attestation type tags
const ATT_BITCOIN = '05 88 96 0d 73 d7 19 01';
const ATT_LITECOIN = '06 86 9a 0d 73 d7 1b 45';
const ATT_ETHEREUM = '30 fe 80 87 b5 c7 ea d7';
const ATT_PENDING = '83 df e3 0d 2e f9 0c 8e';

const MAX_DEPTH = 512;

class OtsError extends Error {}

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

/// Lowercase hex, in byte order.
function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

/// Lowercase hex, reversed - Bitcoin displays hashes in reverse byte order.
function toHexReversed(bytes) {
  let s = '';
  for (let i = bytes.length - 1; i >= 0; i--) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

const spacedHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(' ');

function concat(...parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

const bytesEqual = (a, b) =>
  a.length === b.length && a.every((v, i) => v === b[i]);

// ---------------------------------------------------------------------------
// Byte cursor
// ---------------------------------------------------------------------------

class Cursor {
  constructor(data) {
    this.data = data;
    this.i = 0;
  }

  byte() {
    if (this.i >= this.data.length) throw new OtsError('file is truncated');
    return this.data[this.i++];
  }

  take(n) {
    if (this.i + n > this.data.length) throw new OtsError('file is truncated');
    const slice = this.data.subarray(this.i, this.i + n);
    this.i += n;
    return slice;
  }

  /// base-128 varint, little endian, high bit = "more bytes follow"
  varuint() {
    let value = 0n;
    let shift = 0n;
    for (;;) {
      const b = this.byte();
      value |= BigInt(b & 0x7f) << shift;
      if ((b & 0x80) === 0) return value;
      shift += 7n;
      if (shift > 56n) throw new OtsError('varint is too long');
    }
  }

  /// varuint length prefix followed by that many raw bytes
  varbytes() {
    const n = this.varuint();
    if (n > BigInt(this.data.length)) throw new OtsError('file is truncated');
    return this.take(Number(n));
  }
}

// ---------------------------------------------------------------------------
// Walking the proof tree
// ---------------------------------------------------------------------------

function walk(ctx, c, msg, path) {
  if (path.depth > MAX_DEPTH) throw new OtsError('proof tree is nested too deeply');
  let tag = c.byte();
  // 0xff means "another branch forks off this same message"
  while (tag === TAG_FORK) {
    step(ctx, c, msg, path, c.byte());
    tag = c.byte();
  }
  step(ctx, c, msg, path, tag);
}

function step(ctx, c, msg, path, tag) {
  if (tag === TAG_ATTESTATION) return attestation(ctx, c, msg, path);

  const result = applyOp(c, msg, tag);

  const next = {
    depth: path.depth + 1,
    prevOp: tag,
    prevIn: msg,
    rawTx: path.rawTx,
    txid: path.txid,
  };

  // A Bitcoin txid is SHA256(SHA256(raw_tx)). Merkle-path steps also double
  // hash, but their input is always exactly 64 bytes, so a double SHA256 over
  // anything else is the transaction itself.
  if (tag === OP_SHA256 && path.prevOp === OP_SHA256 &&
      path.prevIn.length !== 64 && path.prevIn.length >= 60) {
    next.rawTx = path.prevIn;
    next.txid = result;
  }

  walk(ctx, c, result, next);
}

function applyOp(c, msg, tag) {
  switch (tag) {
    case OP_APPEND: return concat(msg, c.varbytes());
    case OP_PREPEND: return concat(c.varbytes(), msg);
    case OP_REVERSE: {
      const out = new Uint8Array(msg.length);
      for (let i = 0; i < msg.length; i++) out[msg.length - 1 - i] = msg[i];
      return out;
    }
    case OP_HEXLIFY: return new TextEncoder().encode(toHex(msg));
    case OP_SHA1: return sha1(msg);
    case OP_SHA256: return sha256(msg);
    case OP_RIPEMD160: return ripemd160(msg);
    case OP_KECCAK256: return keccak256(msg);
    default:
      throw new OtsError(`unknown operation 0x${tag.toString(16).padStart(2, '0')}`);
  }
}

// ---------------------------------------------------------------------------
// Attestations
// ---------------------------------------------------------------------------

function attestation(ctx, c, msg, path) {
  const tag = spacedHex(c.take(8));
  const payload = c.varbytes();

  if (tag === ATT_PENDING) {
    let uri;
    try {
      uri = new TextDecoder().decode(new Cursor(payload).varbytes());
    } catch {
      uri = new TextDecoder().decode(payload);
    }
    ctx.events.push({ type: 'pending', calendar: uri });
    return;
  }

  const chain = { [ATT_BITCOIN]: 'Bitcoin', [ATT_LITECOIN]: 'Litecoin', [ATT_ETHEREUM]: 'Ethereum' }[tag];
  if (!chain) {
    ctx.events.push({ type: 'unknown', tag });
    return;
  }

  const height = new Cursor(payload).varuint();
  ctx.anchors++;

  const event = {
    type: 'attestation',
    chain,
    height: height.toString(),
    merkleRoot: toHexReversed(msg),
    txid: null,
    rawTxSize: null,
    opReturn: null,
  };

  if (path.txid) {
    event.txid = toHexReversed(path.txid);
    event.rawTxSize = path.rawTx.length;
    const commit = findOpReturn(path.rawTx);
    event.opReturn = commit ? toHex(commit) : null;
  }

  ctx.events.push(event);
}

/// Look for OP_RETURN (0x6a) followed by a 32-byte push (0x20).
function findOpReturn(tx) {
  for (let i = 0; i + 34 <= tx.length; i++) {
    if (tx[i] === 0x6a && tx[i + 1] === 0x20) return tx.subarray(i + 2, i + 34);
  }
  return null;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

function opName(tag) {
  return { [OP_SHA1]: 'sha1', [OP_RIPEMD160]: 'ripemd160', [OP_SHA256]: 'sha256', [OP_KECCAK256]: 'keccak256' }[tag]
    ?? 'unknown';
}

/**
 * Decode a detached .ots proof.
 * @param {Uint8Array} bytes raw file contents
 * @returns {{version: string, fileOp: string, fileDigest: string, events: Array, anchors: number}}
 * @throws {OtsError} if the file is not a well-formed proof
 */
function decode(bytes) {
  const c = new Cursor(bytes);

  if (bytes.length < MAGIC.length || !bytesEqual(c.take(MAGIC.length), MAGIC)) {
    throw new OtsError('not an OpenTimestamps proof file');
  }

  const version = c.varuint();
  const fileOp = c.byte();
  const digestLen = { [OP_SHA1]: 20, [OP_RIPEMD160]: 20, [OP_SHA256]: 32, [OP_KECCAK256]: 32 }[fileOp];
  if (digestLen === undefined) {
    throw new OtsError(`unknown file digest operation 0x${fileOp.toString(16).padStart(2, '0')}`);
  }
  const fileDigest = c.take(digestLen);

  const ctx = { events: [], anchors: 0 };
  walk(ctx, c, fileDigest, { depth: 0, prevOp: 0, prevIn: new Uint8Array(0), rawTx: null, txid: null });

  return {
    version: version.toString(),
    fileOp: opName(fileOp),
    fileDigest: toHex(fileDigest),
    events: ctx.events,
    anchors: ctx.anchors,
  };
}

return { decode, OtsError, toHex, toHexReversed };

})();
