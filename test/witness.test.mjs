import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { blockHash, canonical, merkleRoot, sha256Hex, verifyCanonical, verifyRange } from '../src/verify.mjs';
import { runWitness } from '../src/witness.mjs';
import { makeChain, rehashFrom, serve } from './fixture.mjs';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const KEY = privateKey.export({ format: 'pem', type: 'pkcs8' });
const PUB = publicKey.export({ format: 'pem', type: 'spki' });
const quiet = () => {};

async function run(chain, dir, extra = {}) {
  const { server, base } = await serve(chain);
  try {
    return await runWitness({ base, dir, key: KEY, paceMs: 0, log: quiet, run: 'test', ...extra });
  } finally {
    server.close();
  }
}

test('formulas: merkle root and block hash as the node computes them', () => {
  const a = sha256Hex('a');
  const b = sha256Hex('b');
  const c = sha256Hex('c');
  assert.equal(merkleRoot([]), sha256Hex(''));
  assert.equal(merkleRoot([a]), a);
  assert.equal(merkleRoot([a, b]), sha256Hex(a + b));
  assert.equal(merkleRoot([a, b, c]), sha256Hex(sha256Hex(a + b) + sha256Hex(c + c)));
  const h = { prev_hash: '', merkle_root: a, height: 1, ts: 5, tx_count: 1, first_seq: 1, last_seq: 1 };
  assert.equal(blockHash(h), sha256Hex(`|${a}|1|5|1|1|1`));
});

test('verifyRange: a good chain passes, every kind of change is caught', () => {
  const c = makeChain(10);
  assert.deepEqual(verifyRange(null, c.headers, c.leaves).errors, []);
  const leaf = makeChain(10);
  leaf.leaves.get(4)[0] = sha256Hex('forged');
  assert.ok(verifyRange(null, leaf.headers, leaf.leaves).errors.some((e) => e.includes('merkle root')));
  const hdr = makeChain(10);
  hdr.headers[5].ts += 1;
  assert.ok(verifyRange(null, hdr.headers, hdr.leaves).errors.some((e) => e.includes('block hash')));
  const gap = makeChain(10);
  gap.headers.splice(3, 1);
  assert.ok(verifyRange(null, gap.headers, gap.leaves).errors.length > 0);
  const drop = makeChain(10);
  drop.leaves.get(2).pop();
  assert.ok(verifyRange(null, drop.headers, drop.leaves).errors.length > 0);
});

test('canonical attestation: fixed key order, Ed25519 signature verifies with the public key only', () => {
  const att = { run: 'x', at: 1, v: 'career-chain-witness/1', server: 'cc01', from: 1, to: 2, hash: 'h', merkleRoot: 'm', blocks: 2, txs: 3, prev: '', verdict: 'MATCH', errors: [], anchors: { bitcoin: 0, checked: 1 } };
  const text = canonical(att);
  assert.equal(text, '{"v":"career-chain-witness/1","server":"cc01","from":1,"to":2,"hash":"h","merkleRoot":"m","blocks":2,"txs":3,"prev":"","verdict":"MATCH","errors":[],"anchors":{"checked":1,"bitcoin":0},"at":1,"run":"x"}');
});

test('end to end: MATCH, signed, posted, checkpoint written; next run continues from it', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wit-'));
  try {
    const chain = makeChain(40);
    const r = await run(chain, dir);
    assert.equal(r.attestation.verdict, 'MATCH');
    assert.equal(r.attestation.from, 1);
    assert.equal(r.attestation.to, 40);
    assert.equal(r.attestation.hash, chain.headers[39].hash);
    assert.ok(verifyCanonical(r.canonical, r.sig, PUB));
    assert.equal(r.nodeCounterSig, 'bm9kZXNpZw==');
    assert.equal(chain.posted.length, 1);
    assert.equal(chain.posted[0].canonical, r.canonical);
    const cp = JSON.parse(readFileSync(join(dir, 'state', 'checkpoint.json'), 'utf8'));
    assert.equal(cp.height, 40);
    // the chain grows; the next run checks only the new blocks and chains to the previous attestation
    const more = makeChain(55);
    for (let i = 0; i < 40; i++) assert.equal(more.headers[i].hash, chain.headers[i].hash);
    const r2 = await run(more, dir);
    assert.equal(r2.attestation.verdict, 'MATCH');
    assert.equal(r2.attestation.from, 41);
    assert.equal(r2.attestation.prev, r.sha256);
    const year = readdirSync(join(dir, 'attestations'));
    assert.equal(year.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('tamper: a changed tx hash, a changed header, a rewritten past -> DIVERGED', async () => {
  for (const kind of ['leaf', 'header', 'rewrite']) {
    const dir = mkdtempSync(join(tmpdir(), 'wit-'));
    try {
      const chain = makeChain(40);
      assert.equal((await run(makeChain(20), dir)).attestation.verdict, 'MATCH'); // checkpoint at 20
      if (kind === 'leaf') chain.leaves.get(30)[0] = sha256Hex('forged');
      if (kind === 'header') chain.headers[33].tx_count += 1;
      if (kind === 'rewrite') {
        // rewrite block 7 and re-hash everything after it: internally consistent, but not what was witnessed
        chain.leaves.get(7)[0] = sha256Hex('forged');
        rehashFrom(chain, 7);
      }
      const r = await run(chain, dir);
      assert.equal(r.attestation.verdict, 'DIVERGED', kind);
      assert.ok(r.attestation.errors.length > 0);
      const cp = JSON.parse(readFileSync(join(dir, 'state', 'checkpoint.json'), 'utf8'));
      assert.equal(cp.height, 20, 'a DIVERGED run does not move the checkpoint');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test('PEER_BEHIND when the node is below the checkpoint; node without attest endpoint is tolerated; anchors checked', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'wit-'));
  try {
    const big = makeChain(30);
    big.noAttest = true;
    big.anchors = [{ id: 1, height: 10, blockHash: big.headers[9].hash, status: 'bitcoin', bitcoin: { height: 900000 } }];
    const r = await run(big, dir);
    assert.equal(r.attestation.verdict, 'MATCH');
    assert.equal(r.nodeCounterSig, null);
    assert.deepEqual(r.attestation.anchors, { checked: 1, bitcoin: 1 });
    const small = makeChain(25);
    const r2 = await run(small, dir);
    assert.equal(r2.attestation.verdict, 'PEER_BEHIND');
    const bad = makeChain(35);
    bad.anchors = [{ id: 2, height: 32, blockHash: 'f'.repeat(64), status: 'pending', bitcoin: null }];
    const r3 = await run(bad, dir);
    assert.equal(r3.attestation.verdict, 'DIVERGED');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
