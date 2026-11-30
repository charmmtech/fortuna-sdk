import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  draw,
  expectedRound,
  FortunaError,
  fromHex,
  parseClosedAt,
  pickIndex,
  QUICKNET,
  roundTime,
  toHex,
  verifyReceipt,
  type Beacon,
  type Receipt,
} from "../src/index.js";

const vectorsPath = fileURLToPath(new URL("../../../vectors/fortuna-v1.json", import.meta.url));
const vectors = JSON.parse(readFileSync(vectorsPath, "utf8"));

interface InputVector {
  subject_id: string;
  seed: string;
  tickets: string[];
  closed_at: string;
  beacon: Beacon;
}

function seedBytes(hex: string): Uint8Array {
  // Invalid-seed vectors use valid hex of the wrong length.
  return fromHex(hex);
}

function toDrawInput(input: InputVector) {
  return { subjectId: input.subject_id, seed: seedBytes(input.seed), tickets: input.tickets, closedAt: input.closed_at, beacon: input.beacon };
}

function codeOf(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (error) {
    if (error instanceof FortunaError) return error.code;
    throw error;
  }
  return undefined;
}

for (const vector of vectors.draws) {
  test(`draw: ${vector.name}`, () => {
    const result = draw(toDrawInput(vector.input));
    const want = vector.expected;
    assert.equal(result.commitment, want.commitment);
    assert.deepEqual(result.tickets, want.tickets);
    assert.equal(result.ticketsHash, want.tickets_hash);
    assert.equal(result.message, want.message);
    assert.equal(result.digest, want.digest);
    assert.equal(result.finalDigest, want.final_digest);
    assert.equal(result.attempts, want.attempts);
    assert.equal(result.index, want.index);
    assert.equal(result.winningTicket, want.winning_ticket);
    assert.equal(verifyReceipt(vector.receipt as Receipt).winningTicket, want.winning_ticket);
  });
}

for (const vector of vectors.invalid_draws) {
  test(`invalid draw: ${vector.name}`, () => {
    assert.equal(codeOf(() => draw(toDrawInput(vector.input))), vector.error);
  });
}

for (const vector of vectors.pick_index) {
  test(`pick_index: ${vector.name}`, () => {
    const result = pickIndex(fromHex(vector.digest), BigInt(vector.n));
    assert.equal(result.index.toString(), vector.index);
    assert.equal(toHex(result.finalDigest), vector.final_digest);
    assert.equal(result.attempts, vector.attempts);
  });
}

for (const vector of vectors.expected_rounds) {
  test(`expected round: ${vector.closed_at}`, () => {
    const closedAt = parseClosedAt(vector.closed_at);
    if (vector.error) {
      assert.equal(codeOf(() => expectedRound(QUICKNET, closedAt)), vector.error);
      return;
    }
    const round = expectedRound(QUICKNET, closedAt);
    assert.equal(round, vector.round);
    assert.ok(roundTime(QUICKNET, round) > closedAt);
  });
}

for (const vector of vectors.receipts) {
  test(`receipt: ${vector.name}`, () => {
    if (vector.error) {
      assert.equal(codeOf(() => verifyReceipt(vector.receipt)), vector.error);
      return;
    }
    assert.equal(verifyReceipt(vector.receipt).winningTicket, vector.winning_ticket);
  });
}

test("closed_at rejects lenient formats", () => {
  for (const value of ["2026-11-30T10:00:00.000Z", "2026-11-30T10:00:00+00:00", "2026-02-30T10:00:00Z", "2026-11-30 10:00:00Z"]) {
    assert.equal(codeOf(() => parseClosedAt(value)), "INVALID_INPUT", value);
  }
});
