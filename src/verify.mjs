// verify.mjs - pure checks of CareerCity chain headers + tx hashes (no network, no files)
import { createHash, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto';

export const sha256Hex = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

/** block hash = sha256(prev_hash|merkle_root|height|ts|tx_count|first_seq|last_seq) */
export function blockHash(b) {
  return sha256Hex(`${b.prev_hash}|${b.merkle_root}|${b.height}|${b.ts}|${b.tx_count}|${b.first_seq}|${b.last_seq}`);
}

/** merkle root: pairwise sha256(left_hex + right_hex), odd last leaf paired with itself, empty = sha256('') */
export function merkleRoot(leaves) {
  if (leaves.length === 0) return sha256Hex('');
  let level = leaves.slice();
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256Hex(level[i] + (i + 1 < level.length ? level[i + 1] : level[i])));
    level = next;
  }
  return level[0];
}

/**
 * check a contiguous run of headers (+ their leaves) that follows `prev` (the checkpoint header, or null
 * when starting at block 1). Returns { errors, blocks, txs, last }.
 */
export function verifyRange(prev, headers, leavesByHeight) {
  const errors = [];
  let txs = 0;
  let p = prev;
  for (const h of headers) {
    const height = Number(h.height);
    const expectH = p ? Number(p.height) + 1 : 1;
    if (height !== expectH) errors.push(`block ${height}: expected height ${expectH}`);
    const expectPrev = p ? p.hash : '';
    if (h.prev_hash !== expectPrev) errors.push(`block ${height}: prev_hash does not link to block ${expectH - 1}`);
    if (blockHash(h) !== h.hash) errors.push(`block ${height}: block hash does not match its header`);
    const n = Number(h.tx_count);
    if (Number(h.last_seq) - Number(h.first_seq) + 1 !== n) errors.push(`block ${height}: seq range does not match tx_count`);
    if (p && Number(h.first_seq) !== Number(p.last_seq) + 1) errors.push(`block ${height}: first_seq does not follow block ${height - 1}`);
    const leaves = leavesByHeight.get(height);
    if (!leaves) errors.push(`block ${height}: no tx hashes published`);
    else {
      if (leaves.length !== n) errors.push(`block ${height}: ${leaves.length} tx hashes, header says ${n}`);
      if (merkleRoot(leaves) !== h.merkle_root) errors.push(`block ${height}: merkle root does not match its tx hashes`);
    }
    txs += n;
    p = h;
  }
  return { errors, blocks: headers.length, txs, last: p };
}

/** canonical attestation text: FIXED key order, JSON.stringify of each value */
export const ATTESTATION_KEYS = ['v', 'server', 'from', 'to', 'hash', 'merkleRoot', 'blocks', 'txs', 'prev', 'verdict', 'errors', 'anchors', 'at', 'run'];
export function canonical(att) {
  return '{' + ATTESTATION_KEYS.map((k) => JSON.stringify(k) + ':' + JSON.stringify(k === 'anchors' ? { checked: att.anchors.checked, bitcoin: att.anchors.bitcoin } : att[k])).join(',') + '}';
}

export function loadPrivateKey(text) {
  const t = text.trim();
  const pem = t.startsWith('-----') ? t : Buffer.from(t, 'base64').toString('utf8');
  return createPrivateKey(pem);
}
export function keyIdOf(publicKey) {
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return createHash('sha256').update(der.subarray(der.length - 32)).digest('hex').slice(0, 16);
}
export function signCanonical(text, privateKey) {
  return edSign(null, Buffer.from(text, 'utf8'), privateKey).toString('base64');
}
export function verifyCanonical(text, sigB64, publicKeyPem) {
  return edVerify(null, Buffer.from(text, 'utf8'), createPublicKey(publicKeyPem), Buffer.from(sigB64, 'base64'));
}
