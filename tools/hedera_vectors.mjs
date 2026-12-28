// Oracle for apc_hedera.py: payments built and signed by the Hedera SDK with test keys, each answered by the x402 reference facilitator (`verify`).
// Outside the repo: npm install --ignore-scripts @hiero-ledger/sdk@2.90.1 @hiero-ledger/proto@2.32.0 @x402/hedera@2.35.0 (the versions of x402 06279b2), then
//   node hedera_vectors.mjs COUNT > hedera_vectors.json
// No network: the mirror node that the facilitator asks for the key is a server of this program. The keys are made from labels and hold nothing; `public`: account, form and public key of each payer.
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { AccountId, Hbar, KeyList, PrivateKey, Timestamp, TokenId, TransactionId, TransferTransaction } from "@hiero-ledger/sdk";
import * as proto from "@hiero-ledger/proto";
import { createHederaVerifyPayerSignature } from "@x402/hedera";
import { ExactHederaScheme } from "@x402/hedera/exact/facilitator";

const sha = s => createHash("sha256").update(s).digest();
const priv = (kind, label) => (kind === "ed25519" ? PrivateKey.fromBytesED25519(sha(label)) : PrivateKey.fromBytesECDSA(sha(label)));
let state = 1;                                  // a fixed sequence: two runs give the same file
const rnd = n => { state = (state * 48271) % 2147483647; return state % n; };
const pick = a => a[rnd(a.length)];
const mirror = k => k instanceof KeyList ? { _type: "ProtobufEncoded", key: Buffer.from((proto.proto ?? proto.default.proto).Key.encode(k._toProtobufKey()).finish()).toString("hex") }
  : { _type: k.type === "secp256k1" ? "ECDSA_SECP256K1" : "ED25519", key: k.toStringRaw() };

function account(shape, n) {                    // the key of an account, and sets of signers: enough, and not enough
  const p = [0, 1, 2].map(i => priv(rnd(2) ? "ed25519" : "ecdsa", `apc hedera ${n} ${i}`)), pub = p.map(k => k.publicKey);
  if (shape === "one") return { key: pub[0], good: [p[0]], bad: [p[1]] };
  if (shape === "list") return { key: new KeyList(pub), good: p, bad: [p[0], p[2]] };
  if (shape === "two of three") return { key: new KeyList(pub, 2), good: [p[0], p[2]], bad: [p[1]] };
  return { key: new KeyList([pub[0], new KeyList([pub[1], pub[2]], 1)]), good: [p[0], p[2]], bad: [p[1], p[2]] };
}

const keys = {};
const server = createServer((q, r) => { const id = decodeURIComponent(q.url.split("/").pop()); r.setHeader("content-type", "application/json"); r.end(JSON.stringify({ account: id, key: keys[id] })); });
await new Promise(ok => server.listen(0, "127.0.0.1", ok));
const FEE = "0.0.7001", PAYEE = "0.0.7002";
const facilitator = new ExactHederaScheme({
  getAddresses: () => [FEE], resolveAccount: async () => ({ exists: true, isAlias: false }), preflightTransfer: async () => ({ ok: true }), signAndSubmitTransaction: async () => { throw new Error("never"); },
  verifyPayerSignature: createHederaVerifyPayerSignature({ mirrorNodeUrl: `http://127.0.0.1:${server.address().port}` }),
});
const DEFECTS = ["none", "none", "none", "signer", "unsigned", "more", "less", "another receiver", "fee payer named", "fee payer pays", "another token", "hbar beside", "two payers", "two payers, one signs", "receiver twice"];
const cases = [];
for (let i = 0; i < Number(process.argv[2] ?? 200); i++) {
  const defects = [pick(DEFECTS), pick(DEFECTS)], has = d => defects.includes(d), hbar = rnd(3) === 0, amount = 1 + rnd(1000000), asset = hbar ? "0.0.0" : "0.0.456858";
  const payers = has("two payers") || has("two payers, one signs") ? ["0.0.8001", "0.0.8002"] : ["0.0.8001"], who = {};
  for (const [j, p] of payers.entries()) { who[p] = account(pick(["one", "one", "list", "two of three", "nested"]), `${i} ${j}`); keys[p] = mirror(who[p].key); }
  const tx = new TransferTransaction().setTransactionId(TransactionId.withValidStart(AccountId.fromString(has("fee payer named") ? "0.0.7009" : FEE), new Timestamp(1798490000 + i, rnd(1000000000))))
    .setNodeAccountIds([3, 4, 5].slice(0, 1 + rnd(3)).map(n => new AccountId(n))).setTransactionValidDuration(15 + rnd(166)).setMaxTransactionFee(new Hbar(1));
  if (rnd(2)) tx.setTransactionMemo(pick(["order 7", "caffè", sha(`${i}`).toString("hex")]));
  const add = (a, n, t = asset) => (t === "0.0.0" ? tx.addHbarTransfer(a, Hbar.fromTinybars(n)) : tx.addTokenTransfer(TokenId.fromString(t), a, n));
  const paid = amount + (has("more") ? 1 : 0) - (has("less") ? 1 : 0), side = has("another receiver") ? 5 : 0, sponsor = has("fee payer pays") ? 1 : 0;
  if (paid > 0) add(PAYEE, paid);
  if (side) add("0.0.7003", side);
  if (sponsor) add(FEE, -sponsor);
  let owed = paid + side - sponsor;
  if (payers.length === 2) { add(payers[1], -Math.floor(owed / 2)); owed -= Math.floor(owed / 2); }
  add(payers[0], -owed);
  if (has("another token")) { add(PAYEE, 1, "0.0.999"); add(payers[0], -1, "0.0.999"); }
  if (has("hbar beside") && !hbar) { add(PAYEE, 1, "0.0.0"); add(payers[0], -1, "0.0.0"); }
  tx.freeze();
  for (const [j, p] of payers.entries()) if (!has("unsigned") && !(has("two payers, one signs") && j === 1)) for (const k of has("signer") ? who[p].bad : who[p].good) await tx.sign(k);
  const accepted = { scheme: "exact", network: "hedera:mainnet", amount: String(amount), asset, payTo: PAYEE, maxTimeoutSeconds: 180, extra: { feePayer: FEE } };
  const transaction = Buffer.from(tx.toBytes()).toString("base64");
  const answer = await facilitator.verify({ x402Version: 2, accepted, payload: { transaction } }, accepted);
  cases.push({ accepted, transaction, public: payers.map(account => [account, keys[account]._type, keys[account].key]), id: tx.transactionId.toString(), memo: tx.transactionMemo ?? "", valid: answer.isValid, reason: answer.invalidReason ?? null });
}
server.close();
process.stdout.write("[\n" + cases.map(c => JSON.stringify(c)).join(",\n") + "\n]\n");
