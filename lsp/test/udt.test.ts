/**
 * The xUDT case of RFC 0001: sizing a UDT claim cell, and the claim and refund
 * transactions for one. Pure; no network.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { ccc } from "../src/ccc.js";
import { buildClaimTx, buildRefundTx, CKB, FEE_CAP, FEE_RESERVE, KNOWN_DEPLOYMENTS, udtCellCapacity, udtClaimCellCapacity } from "../src/claim.js";

const deployment = KNOWN_DEPLOYMENTS.testnet!;
const secp = (b: number) => ccc.Script.from({ codeHash: "0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8", hashType: "type", args: "0x" + b.toString(16).padStart(2, "0").repeat(20) });
const xudt = ccc.Script.from({ codeHash: "0x25c29dc317811a6f6f3985a7a9ebc4838bd388d19d0feeecf0bcd60f6c0975bb", hashType: "type", args: "0x" + "ab".repeat(32) });
const xudtDep = { outPoint: { txHash: "0x" + "cd".repeat(32), index: 0 }, depType: "code" as const };
const amountOf = (data: ccc.HexLike) => ccc.numLeFromBytes(ccc.bytesFrom(data));

test("a UDT cell under a standard lock needs 142 CKB; the claim cell 211 CKB", () => {
  assert.equal(udtCellCapacity(secp(1), xudt), 142n * CKB);
  const sized = udtClaimCellCapacity(secp(1), secp(2), xudt);
  assert.equal(sized.receiverCapacity, 142n * CKB);
  assert.equal(sized.change, 69n * CKB);
  assert.equal(sized.capacity, 211n * CKB + FEE_RESERVE);
});

test("the UDT claim pays the receiver the whole amount in a cell of the same type, and the change back", () => {
  const sized = udtClaimCellCapacity(secp(1), secp(2), xudt);
  const tx = buildClaimTx({
    deployment,
    outPoint: { txHash: "0x" + "11".repeat(32), index: 0 },
    preimage: ("0x" + "22".repeat(32)) as ccc.Hex,
    receiverLock: secp(1),
    refundLock: secp(2),
    receiverCapacity: sized.receiverCapacity,
    change: sized.change,
    udt: { script: xudt, amount: 85_600_000_000n, cellDeps: [xudtDep] },
  });
  assert.equal(tx.inputs.length, 1);
  assert.ok(tx.outputs[0].lock.eq(secp(1)) && tx.outputs[0].type?.eq(xudt));
  assert.equal(ccc.bytesFrom(tx.outputsData[0]).length, 16);
  assert.equal(amountOf(tx.outputsData[0]), 85_600_000_000n);
  assert.ok(tx.outputs[1].lock.eq(secp(2)) && !tx.outputs[1].type && tx.outputsData[1] === "0x");
  const fee = sized.capacity - tx.outputs.reduce((n, o) => n + o.capacity, 0n);
  assert.ok(fee > 0n && fee <= FEE_CAP);
  assert.equal(tx.cellDeps.length, 2, "the lock's code and the UDT's");
});

test("the UDT refund returns the UDT and the capacity to the LSP", () => {
  const sized = udtClaimCellCapacity(secp(1), secp(2), xudt);
  const tx = buildRefundTx({
    deployment,
    outPoint: { txHash: "0x" + "11".repeat(32), index: 0 },
    expirySeconds: 1_800_000_000n,
    refundLock: secp(2),
    capacity: sized.capacity,
    udt: { script: xudt, amount: 85_600_000_000n, cellDeps: [xudtDep] },
  });
  assert.ok(tx.outputs[0].lock.eq(secp(2)) && tx.outputs[0].type?.eq(xudt));
  assert.equal(amountOf(tx.outputsData[0]), 85_600_000_000n);
  assert.ok(sized.capacity - tx.outputs[0].capacity <= FEE_CAP);
});
