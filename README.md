# career-chain-witness

พยานอิสระของเชน CareerCity — ตรวจเชนทุกวันจากข้อมูลสาธารณะ แล้วเซ็นผลด้วย Ed25519
An independent daily verifier of the CareerCity chain ([explorer](https://blockchain.gta-career.com)),
running on GitHub's own infrastructure (GitHub Actions of the WeAreCareerTeam organisation), separate
from the game server.

## ทำอะไร / What it does

Once a day (04:17 Thailand time, `.github/workflows/witness.yml`) it:

1. downloads the block headers (`/api/v1/headers`) and the tx hashes of every block (`/api/v1/leaves`)
   added since its last checkpoint, plus the Bitcoin anchors (`/api/v1/anchors`) when the node has them;
2. recomputes everything itself, trusting nothing the node says:
   - every block hash: `sha256(prev_hash|merkle_root|height|ts|tx_count|first_seq|last_seq)`
   - every merkle root from the published tx hashes (pairwise `sha256(left_hex + right_hex)`, odd last leaf
     paired with itself)
   - every `prev_hash` link, contiguous heights, `first_seq` = previous `last_seq + 1`,
     `tx_count` = number of tx hashes = `last_seq - first_seq + 1`
   - that the block of its previous checkpoint still has the same hash (a rewritten past = DIVERGED)
   - that every anchored block hash equals the header at that height;
3. writes a signed attestation to `attestations/YYYY/MM/DD.json`, chained to the previous one (`prev` =
   sha256 of the previous canonical attestation), and sends it to the node, which counter-signs it with
   its own Ed25519 key (`nodeCounterSig`); both signatures are kept here, in git history;
4. fails the workflow on `DIVERGED` (GitHub then e-mails the organisation).

Verdicts: `MATCH` (all checks pass), `PEER_BEHIND` (the node is below the last witnessed height),
`DIVERGED` (any check failed).

## สิ่งที่ตรวจไม่ได้ / What it cannot check

It only sees public data. What a player owns is private, so the witness **cannot**:
- check that a tx hash is the hash of its (private) row, or read any row;
- check balances, items or who holds what.

It proves that the chain's history of hashes (every block, every tx hash, every link) is the same each day
as before and as anchored in Bitcoin; the node itself checks rows against those hashes.

## ตรวจลายเซ็นเอง / Verify an attestation yourself

Witness public key (Ed25519, keyId `05e7f8c67643e85a`, also in `keys/witness-ed25519.pub.pem`):

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA0MKwPCi7cOZp823lY2USUrN9zPHsWiCAYd1LArB/F1w=
-----END PUBLIC KEY-----
```

The signed message is the exact UTF-8 text of the `canonical` field (fixed key order:
`v, server, from, to, hash, merkleRoot, blocks, txs, prev, verdict, errors, anchors{checked,bitcoin}, at, run`);
`sha256` is its hash and `sig` the base64 Ed25519 signature.

Node.js:
```
node -e "const f=require('fs'),c=require('crypto');const r=JSON.parse(f.readFileSync(process.argv[1]))[0];console.log(c.verify(null,Buffer.from(r.canonical),c.createPublicKey(f.readFileSync('keys/witness-ed25519.pub.pem')),Buffer.from(r.sig,'base64')))" attestations/2026/12/04.json
```

OpenSSL (3.x):
```
node -e "const r=JSON.parse(require('fs').readFileSync(process.argv[1]))[0];require('fs').writeFileSync('msg.txt',r.canonical);require('fs').writeFileSync('sig.bin',Buffer.from(r.sig,'base64'))" attestations/2026/12/04.json
openssl pkeyutl -verify -pubin -inkey keys/witness-ed25519.pub.pem -rawin -in msg.txt -sigfile sig.bin
```

Then compare `hash` with the block page on the explorer (`/block/<to>`): the node and the witness must
show the same block hash at that height. The node's counter-signature verifies the same way with the node
key from `https://blockchain.gta-career.com/api/v1/witness/keys`.

## Run it / Develop

```
npm test                                   # unit + tamper tests (no network)
node src/witness.mjs --dry-run             # check the live chain, sign nothing, write nothing
node src/witness.mjs --from 440000 --dry-run --base http://127.0.0.1:4100
```

No dependencies; Node 22+. The signing key lives only in the repository secret `WITNESS_ED25519_KEY`.
