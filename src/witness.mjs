#!/usr/bin/env node
// witness.mjs - daily independent check of the CareerCity chain from its PUBLIC data, signed with Ed25519
//
//   node src/witness.mjs [--base https://blockchain.gta-career.com] [--server cc01] [--dir .]
//                        [--from <height>] [--to <height>] [--dry-run] [--no-post] [--pace-ms 300]
//
// env WITNESS_ED25519_KEY = PKCS8 PEM (or base64 of it). Exit 1 when the verdict is DIVERGED.
import { createHash, createPublicKey } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { canonical, keyIdOf, loadPrivateKey, signCanonical, verifyRange } from './verify.mjs';

const args = process.argv.slice(2);
const flag = (n, d) => {
  const i = args.indexOf(`--${n}`);
  if (i === -1) return d;
  return args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : '1';
};
const has = (n) => args.includes(`--${n}`);

export async function runWitness(opts) {
  const base = opts.base.replace(/\/$/, '');
  const server = opts.server || 'cc01';
  const dir = opts.dir || '.';
  const pace = opts.paceMs ?? 300;
  const log = opts.log || ((m) => console.log(m));
  let lastReq = 0;

  async function get(path, allow404 = false) {
    for (let attempt = 0; ; attempt++) {
      const wait = lastReq + pace - Date.now();
      if (wait > 0) await new Promise((r) => setTimeout(r, wait));
      lastReq = Date.now();
      let res;
      try {
        res = await fetch(base + path, { headers: { accept: 'application/json', 'user-agent': 'career-chain-witness/1' } });
      } catch (e) {
        if (attempt >= 5) throw e;
        await new Promise((r) => setTimeout(r, 1000 * 2 ** attempt));
        continue;
      }
      if (res.status === 404 && allow404) return null;
      if ((res.status === 429 || res.status >= 500) && attempt < 6) {
        await new Promise((r) => setTimeout(r, 1000 * 2 ** attempt));
        continue;
      }
      if (!res.ok) throw new Error(`${path}: http ${res.status}`);
      return res.json();
    }
  }
  const q = `server=${encodeURIComponent(server)}`;
  const headersRange = async (a, b) => (await get(`/api/v1/headers?${q}&from=${a}&to=${b}`)).headers;

  const cpPath = join(dir, 'state', 'checkpoint.json');
  const cp = existsSync(cpPath) ? JSON.parse(readFileSync(cpPath, 'utf8')) : null;
  const errors = [];
  let prev = null;
  let from;
  // the tip, and the checkpoint block again: it must not have changed (a rewritten past is DIVERGED)
  const probeH = cp ? cp.height : opts.from ? Math.max(1, opts.from - 1) : 1;
  const probe = await get(`/api/v1/headers?${q}&from=${probeH}&to=${probeH}`);
  const tip = Number(probe.tip);
  let to = opts.to ? Math.min(Number(opts.to), tip) : tip;
  if (cp && tip < cp.height) {
    // the node is behind what we already witnessed: recorded, not a divergence by itself
    prev = null;
    from = cp.height + 1;
  } else if (cp) {
    const h = probe.headers[0];
    if (!h) errors.push(`checkpoint block ${cp.height} is gone`);
    else if (h.hash !== cp.hash) errors.push(`checkpoint block ${cp.height} changed: was ${cp.hash}, now ${h.hash}`);
    prev = h ? { ...h, hash: cp.hash } : null;
    from = cp.height + 1;
  } else if (opts.from && opts.from > 1) {
    prev = probe.headers[0]; // trusted starting point of a bounded run (tests / first look)
    from = opts.from;
  } else from = 1;

  let verdict = 'MATCH';
  let blocks = 0;
  let txs = 0;
  let last = prev;
  if (cp && tip < cp.height) verdict = 'PEER_BEHIND';
  else if (errors.length === 0) {
    const anchorHeights = new Map();
    const anchors = (await get(`/api/v1/anchors?${q}`, true))?.anchors ?? null;
    if (anchors) for (const a of anchors) if (Number(a.height) >= from && Number(a.height) <= to) anchorHeights.set(Number(a.height), null);
    for (let lo = from; lo <= to; lo += 500) {
      const hi = Math.min(to, lo + 499);
      const hs = await headersRange(lo, hi);
      const lv = await get(`/api/v1/leaves?${q}&from=${lo}&to=${hi}`);
      const byH = new Map(lv.blocks.map((b) => [Number(b.height), b.leaves]));
      const r = verifyRange(last, hs, byH);
      errors.push(...r.errors);
      if (hs.length !== hi - lo + 1) errors.push(`blocks ${lo}..${hi}: ${hs.length} headers published`);
      for (const h of hs) if (anchorHeights.has(Number(h.height))) anchorHeights.set(Number(h.height), h.hash);
      blocks += r.blocks;
      txs += r.txs;
      last = r.last;
      if (errors.length > 50) break;
      if ((lo - from) % 20000 === 0) log(`  checked up to ${hi} / ${to}`);
    }
    var anchorStats = { checked: 0, bitcoin: 0 };
    if (anchors) {
      for (const a of anchors) {
        const h = Number(a.height);
        let hash = anchorHeights.get(h);
        if (hash === undefined) {
          if (h > tip) continue;
          hash = (await headersRange(h, h))[0]?.hash ?? null;
        }
        anchorStats.checked++;
        if (a.status === 'bitcoin') anchorStats.bitcoin++;
        if (hash !== a.blockHash) errors.push(`anchor ${a.id}: block ${h} hash differs from the anchored hash`);
      }
    }
    if (errors.length) verdict = 'DIVERGED';
  }
  if (errors.length) verdict = 'DIVERGED';

  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const att = {
    v: 'career-chain-witness/1',
    server,
    from,
    to: verdict === 'PEER_BEHIND' ? tip : last ? Number(last.height) : to,
    hash: last ? last.hash : '',
    merkleRoot: last ? last.merkle_root : '',
    blocks,
    txs,
    prev: cp?.attestationSha ?? '',
    verdict,
    errors: errors.slice(0, 20),
    anchors: typeof anchorStats === 'undefined' ? { checked: 0, bitcoin: 0 } : anchorStats,
    at: now,
    run: opts.run || process.env.GITHUB_RUN_ID || 'local',
  };
  const text = canonical(att);
  const sha = createHash('sha256').update(text, 'utf8').digest('hex');
  let sig = null;
  let keyId = null;
  if (opts.key) {
    const priv = loadPrivateKey(opts.key);
    sig = signCanonical(text, priv);
    keyId = keyIdOf(createPublicKey(priv));
  } else if (!opts.dryRun) throw new Error('WITNESS_ED25519_KEY is not set');

  let nodeCounterSig = null;
  let nodeKeyId = null;
  let nodeView = null;
  if (!opts.dryRun && !opts.noPost) {
    try {
      const res = await fetch(base + '/api/v1/witness/attest', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'user-agent': 'career-chain-witness/1' },
        body: JSON.stringify({ attestation: att, canonical: text, sig, keyId }),
      });
      if (res.ok) {
        const j = await res.json();
        nodeCounterSig = j.nodeSig ?? null;
        nodeKeyId = j.nodeKeyId ?? null;
        nodeView = { verdict: j.verdict ?? null, ...(j.node ?? {}) };
      } else log(`  node did not take the attestation: http ${res.status}`);
    } catch (e) {
      log(`  node did not take the attestation: ${e.message}`);
    }
  }
  const record = { attestation: att, canonical: text, sha256: sha, sig, keyId, nodeCounterSig, nodeKeyId, nodeView };
  if (!opts.dryRun) {
    const d = new Date(now * 1000).toISOString();
    const dayDir = join(dir, 'attestations', d.slice(0, 4), d.slice(5, 7));
    mkdirSync(dayDir, { recursive: true });
    const file = join(dayDir, `${d.slice(8, 10)}.json`);
    const list = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : [];
    list.push(record);
    writeFileSync(file, JSON.stringify(list, null, 1) + '\n');
    if (verdict === 'MATCH' && last) {
      mkdirSync(join(dir, 'state'), { recursive: true });
      writeFileSync(cpPath, JSON.stringify({ height: Number(last.height), hash: last.hash, attestationSha: sha, at: now }, null, 1) + '\n');
    }
  }
  return record;
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, '/').replace(/^\//, '')}` || process.argv[1]?.endsWith('witness.mjs')) {
  runWitness({
    base: flag('base', 'https://blockchain.gta-career.com'),
    server: flag('server', 'cc01'),
    dir: flag('dir', '.'),
    from: flag('from') ? Number(flag('from')) : undefined,
    to: flag('to') ? Number(flag('to')) : undefined,
    paceMs: Number(flag('pace-ms', '300')),
    dryRun: has('dry-run'),
    noPost: has('no-post'),
    key: process.env.WITNESS_ED25519_KEY || '',
  })
    .then((r) => {
      const a = r.attestation;
      console.log(`${a.verdict}: blocks ${a.from}..${a.to} (${a.blocks} blocks, ${a.txs} tx), hash ${a.hash}, anchors ${a.anchors.checked}`);
      for (const e of a.errors) console.log(`  ! ${e}`);
      console.log(`sha256 ${r.sha256} sig ${r.sig ? 'yes' : 'no'} node counter-sig ${r.nodeCounterSig ? 'yes' : 'no'}`);
      if (a.verdict === 'DIVERGED') process.exit(1);
    })
    .catch((e) => {
      console.error(`witness failed: ${e.message}`);
      process.exit(2);
    });
}
