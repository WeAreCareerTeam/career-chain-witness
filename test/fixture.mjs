// a small fake chain built with the node's formulas, served like the node's public API
import { createServer } from 'node:http';
import { blockHash, merkleRoot, sha256Hex } from '../src/verify.mjs';

export function makeChain(nBlocks = 40, perBlock = 3) {
  const headers = [];
  const leaves = new Map();
  let prev = '';
  let seq = 1;
  for (let h = 1; h <= nBlocks; h++) {
    const n = 1 + ((h * 7) % perBlock) + (h % 2);
    const lv = [];
    for (let i = 0; i < n; i++) lv.push(sha256Hex(`row ${seq + i}`));
    const hdr = { height: h, prev_hash: prev, merkle_root: merkleRoot(lv), tx_count: n, first_seq: seq, last_seq: seq + n - 1, ts: 1795000000 + h };
    hdr.hash = blockHash(hdr);
    headers.push(hdr);
    leaves.set(h, lv);
    prev = hdr.hash;
    seq += n;
  }
  return { headers, leaves, anchors: [], posted: [] };
}

export function serve(chain) {
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const send = (code, obj) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(JSON.stringify(obj));
    };
    const from = Number(url.searchParams.get('from'));
    const to = Number(url.searchParams.get('to'));
    const tip = chain.headers.length;
    if (url.pathname === '/api/v1/headers') {
      return send(200, { server: 'cc01', from, to, tip, prunedHeight: 0, headers: chain.headers.filter((h) => h.height >= from && h.height <= Math.min(to, from + 4999)) });
    }
    if (url.pathname === '/api/v1/leaves') {
      const blocks = [];
      for (let h = from; h <= Math.min(to, tip, from + 499); h++) blocks.push({ height: h, archived: false, leaves: chain.leaves.get(h) });
      return send(200, { server: 'cc01', from, to, blocks });
    }
    if (url.pathname === '/api/v1/anchors') {
      if (!chain.anchors.length) return send(404, { ok: false });
      return send(200, { anchors: chain.anchors });
    }
    if (url.pathname === '/api/v1/witness/attest' && req.method === 'POST') {
      let body = '';
      req.on('data', (d) => (body += d));
      req.on('end', () => {
        chain.posted.push(JSON.parse(body));
        if (chain.noAttest) return send(404, { ok: false });
        send(200, { ok: true, verdict: 'MATCH', nodeSig: 'bm9kZXNpZw==', nodeKeyId: 'node0000', node: { height: tip, hash: chain.headers[tip - 1].hash, tip } });
      });
      return;
    }
    send(404, { ok: false });
  });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, base: `http://127.0.0.1:${server.address().port}` })));
}

/** re-hash every header from `from` on so a rewrite looks internally consistent */
export function rehashFrom(chain, from) {
  for (let i = from - 1; i < chain.headers.length; i++) {
    const h = chain.headers[i];
    if (i > 0) h.prev_hash = chain.headers[i - 1].hash;
    h.merkle_root = merkleRoot(chain.leaves.get(h.height));
    h.hash = blockHash(h);
  }
}
