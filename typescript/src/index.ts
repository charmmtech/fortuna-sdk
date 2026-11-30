/**
 * fortuna-v1: verify provably fair draws. See SPEC.md in the fortuna-sdk repository.
 */
import { hmac } from "@noble/hashes/hmac";
import { sha256 } from "@noble/hashes/sha2";

export const VERSION = "fortuna-v1";

export type ErrorCode =
  | "INVALID_INPUT"
  | "INVALID_SEED"
  | "INVALID_SUBJECT_ID"
  | "NO_TICKETS"
  | "INVALID_TICKET"
  | "DUPLICATE_TICKET"
  | "UNKNOWN_NETWORK"
  | "INVALID_BEACON"
  | "BEACON_MISMATCH"
  | "ROUND_MISMATCH"
  | "UNSUPPORTED_VERSION"
  | "COMMITMENT_MISMATCH"
  | "TICKETS_NOT_CANONICAL"
  | "TICKETS_HASH_MISMATCH"
  | "RESULT_MISMATCH";

/** A fortuna failure with a stable code shared by every fortuna-v1 library. */
export class FortunaError extends Error {
  constructor(
    readonly code: ErrorCode,
    message: string,
  ) {
    super(`${code}: ${message}`);
    this.name = "FortunaError";
  }
}

export interface Network {
  name: string;
  chainHash: string;
  publicKey: string;
  /** Unix seconds at which round 1 was published. */
  genesisTime: number;
  /** Seconds between rounds. */
  period: number;
  scheme: string;
}

/** drand's quicknet network, run by the League of Entropy. */
export const QUICKNET: Network = {
  name: "drand-quicknet",
  chainHash: "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
  publicKey:
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
  genesisTime: 1692803367,
  period: 3,
  scheme: "bls-unchained-g1-rfc9380",
};

export const NETWORKS: Readonly<Record<string, Network>> = { [QUICKNET.name]: QUICKNET };

/** One published drand round, as stored in a receipt. */
export interface Beacon {
  network: string;
  chain_hash: string;
  round: number;
  randomness: string;
  signature: string;
}

export interface DrawInput {
  subjectId: string;
  /** The 32-byte secret seed. */
  seed: Uint8Array;
  tickets: readonly string[];
  /** YYYY-MM-DDTHH:MM:SSZ */
  closedAt: string;
  beacon: Beacon;
}

export interface DrawResult {
  commitment: string;
  tickets: string[];
  ticketsHash: string;
  message: string;
  digest: string;
  finalDigest: string;
  attempts: number;
  index: number;
  winningTicket: string;
}

/** The public record of a draw. Field names match the JSON receipt. */
export interface Receipt {
  version: string;
  subject_id: string;
  commitment: string;
  seed: string;
  closed_at: string;
  tickets: string[];
  tickets_hash: string;
  beacon: Beacon;
  digest: string;
  attempts: number;
  index: number;
  winning_ticket: string;
}

const SEED_SIZE = 32;
const RANDOMNESS_SIZE = 32;
const MAX_ID_LENGTH = 128;
const MAX_ATTEMPTS = 1024;
const TWO_64 = 1n << 64n;
const CLOSED_AT_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

/** Lowercase hex SHA-256 of the seed. Published before any ticket is sold. */
export function commitment(seed: Uint8Array): string {
  if (seed.length !== SEED_SIZE) {
    throw new FortunaError("INVALID_SEED", `seed must be ${SEED_SIZE} bytes, got ${seed.length}`);
  }
  return toHex(sha256(seed));
}

/** Validates ticket codes and returns them sorted in ascending byte order. */
export function canonicalTickets(tickets: readonly string[]): string[] {
  if (tickets.length === 0) {
    throw new FortunaError("NO_TICKETS", "at least one ticket is required");
  }
  for (const code of tickets) {
    if (!isPrintableAscii(code, false)) {
      throw new FortunaError("INVALID_TICKET", `ticket ${JSON.stringify(code)} must be 1-${MAX_ID_LENGTH} printable ASCII characters`);
    }
  }
  // Codes are ASCII, so UTF-16 code unit order equals byte order.
  const sorted = [...tickets].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i] === sorted[i - 1]) {
      throw new FortunaError("DUPLICATE_TICKET", `ticket ${JSON.stringify(sorted[i])} appears more than once`);
    }
  }
  return sorted;
}

/** Lowercase hex SHA-256 of the canonical tickets joined by "\n". */
export function ticketsHash(canonical: readonly string[]): string {
  return toHex(sha256(asciiBytes(canonical.join("\n"))));
}

/** The HMAC message for a draw. */
export function drawMessage(subjectId: string, hash: string, round: number | bigint, randomness: string): string {
  return `${VERSION}|${subjectId}|${hash}|${BigInt(round).toString()}|${randomness}`;
}

/**
 * Turns a digest into an index in [0, n) without modulo bias (SPEC §4.1).
 * `n` may be up to 2^64 - 1, so it is a bigint.
 */
export function pickIndex(digest: Uint8Array, n: bigint): { index: bigint; finalDigest: Uint8Array; attempts: number } {
  if (n < 1n || n >= TWO_64) {
    throw new FortunaError("NO_TICKETS", "n must be between 1 and 2^64 - 1");
  }
  if (digest.length < 8) {
    throw new FortunaError("INVALID_INPUT", "digest must be at least 8 bytes");
  }
  const limit = TWO_64 - (TWO_64 % n);
  let current = digest;
  for (let attempts = 1; attempts <= MAX_ATTEMPTS; attempts++) {
    const x = readUint64(current);
    if (x < limit) {
      return { index: x % n, finalDigest: current, attempts };
    }
    current = sha256(current);
  }
  throw new FortunaError("INVALID_INPUT", `no unbiased value after ${MAX_ATTEMPTS} attempts`);
}

/** Parses a closed_at value; it must be exactly YYYY-MM-DDTHH:MM:SSZ. Returns unix seconds. */
export function parseClosedAt(value: string): number {
  const match = CLOSED_AT_PATTERN.exec(value);
  if (match) {
    const [year, month, day, hour, minute, second] = match.slice(1).map(Number);
    const millis = Date.UTC(year, month - 1, day, hour, minute, second);
    if (formatClosedAt(millis / 1000) === value) {
      return millis / 1000;
    }
  }
  throw new FortunaError("INVALID_INPUT", `closed_at must be YYYY-MM-DDTHH:MM:SSZ in UTC, got ${JSON.stringify(value)}`);
}

/** Formats unix seconds the way receipts store closed_at. */
export function formatClosedAt(unixSeconds: number): string {
  return new Date(Math.floor(unixSeconds) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** The first round of the network published strictly after closedAt (unix seconds). */
export function expectedRound(network: Network, closedAtUnix: number): number {
  if (closedAtUnix < network.genesisTime) {
    throw new FortunaError("INVALID_INPUT", "closed_at is before the network genesis");
  }
  return Math.floor((closedAtUnix - network.genesisTime) / network.period) + 2;
}

/** When a round of the network is published, in unix seconds. */
export function roundTime(network: Network, round: number): number {
  return network.genesisTime + (round - 1) * network.period;
}

/** Checks a beacon's format and that randomness = SHA-256(signature). Does not check the BLS signature. */
export function checkBeacon(beacon: Beacon): Network {
  const network = NETWORKS[beacon.network];
  if (!network) {
    throw new FortunaError("UNKNOWN_NETWORK", `unknown beacon network ${JSON.stringify(beacon.network)}`);
  }
  if (beacon.chain_hash !== network.chainHash) {
    throw new FortunaError("UNKNOWN_NETWORK", `chain hash does not match ${network.name}`);
  }
  if (!Number.isSafeInteger(beacon.round) || beacon.round < 1) {
    throw new FortunaError("INVALID_BEACON", "round must be at least 1");
  }
  const randomness = fromLowerHex(beacon.randomness, "INVALID_BEACON", "randomness", RANDOMNESS_SIZE);
  const signature = fromLowerHex(beacon.signature, "INVALID_BEACON", "signature");
  if (signature.length === 0) {
    throw new FortunaError("INVALID_BEACON", "signature must be non-empty lowercase hex");
  }
  if (!equalBytes(sha256(signature), randomness)) {
    throw new FortunaError("BEACON_MISMATCH", "randomness is not SHA-256(signature)");
  }
  return network;
}

/** Runs fortuna-v1 and returns the winning ticket. */
export function draw(input: DrawInput): DrawResult {
  if (!isPrintableAscii(input.subjectId, true)) {
    throw new FortunaError("INVALID_SUBJECT_ID", `subject_id must be 1-${MAX_ID_LENGTH} printable ASCII characters without '|'`);
  }
  const commit = commitment(input.seed);
  const network = checkBeacon(input.beacon);
  const required = expectedRound(network, parseClosedAt(input.closedAt));
  if (input.beacon.round !== required) {
    throw new FortunaError("ROUND_MISMATCH", `beacon round ${input.beacon.round}, but closed_at requires round ${required}`);
  }
  const tickets = canonicalTickets(input.tickets);

  const hash = ticketsHash(tickets);
  const message = drawMessage(input.subjectId, hash, input.beacon.round, input.beacon.randomness);
  const digest = hmac(sha256, input.seed, asciiBytes(message));
  const picked = pickIndex(digest, BigInt(tickets.length));
  const index = Number(picked.index);

  return {
    commitment: commit,
    tickets,
    ticketsHash: hash,
    message,
    digest: toHex(digest),
    finalDigest: toHex(picked.finalDigest),
    attempts: picked.attempts,
    index,
    winningTicket: tickets[index],
  };
}

/** Recomputes a draw from its receipt and checks every published field (SPEC §6). */
export function verifyReceipt(receipt: Receipt): DrawResult {
  if (receipt.version !== VERSION) {
    throw new FortunaError("UNSUPPORTED_VERSION", `unsupported version ${JSON.stringify(receipt.version)}`);
  }
  const seed = fromLowerHex(receipt.seed, "INVALID_SEED", "seed", SEED_SIZE);
  if (commitment(seed) !== receipt.commitment) {
    throw new FortunaError("COMMITMENT_MISMATCH", "SHA-256(seed) does not match the commitment");
  }
  parseClosedAt(receipt.closed_at);
  const canonical = canonicalTickets(receipt.tickets);
  if (canonical.some((code, i) => code !== receipt.tickets[i])) {
    throw new FortunaError("TICKETS_NOT_CANONICAL", "tickets must be listed in canonical (sorted) order");
  }
  if (ticketsHash(canonical) !== receipt.tickets_hash) {
    throw new FortunaError("TICKETS_HASH_MISMATCH", "tickets_hash does not match the tickets");
  }

  const result = draw({
    subjectId: receipt.subject_id,
    seed,
    tickets: receipt.tickets,
    closedAt: receipt.closed_at,
    beacon: receipt.beacon,
  });
  if (
    result.finalDigest !== receipt.digest ||
    result.attempts !== receipt.attempts ||
    result.index !== receipt.index ||
    result.winningTicket !== receipt.winning_ticket
  ) {
    throw new FortunaError(
      "RESULT_MISMATCH",
      `recomputed winner ${JSON.stringify(result.winningTicket)} (index ${result.index}) does not match the receipt's ${JSON.stringify(receipt.winning_ticket)} (index ${receipt.index})`,
    );
  }
  return result;
}

/** Converts bytes to lowercase hex. */
export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, "0");
  }
  return out;
}

/** Decodes lowercase hex. Throws on uppercase or invalid characters. */
export function fromHex(value: string): Uint8Array {
  return fromLowerHex(value, "INVALID_INPUT", "value");
}

function fromLowerHex(value: string, code: ErrorCode, field: string, size?: number): Uint8Array {
  if (typeof value !== "string" || value.length % 2 !== 0 || !/^[0-9a-f]*$/.test(value)) {
    throw new FortunaError(code, `${field} must be lowercase hex`);
  }
  const bytes = new Uint8Array(value.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  if (size !== undefined && bytes.length !== size) {
    throw new FortunaError(code, `${field} must be ${size} bytes, got ${bytes.length}`);
  }
  return bytes;
}

function isPrintableAscii(value: string, forbidPipe: boolean): boolean {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_ID_LENGTH) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || (forbidPipe && c === 0x7c)) {
      return false;
    }
  }
  return true;
}

function asciiBytes(value: string): Uint8Array {
  const bytes = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) {
    bytes[i] = value.charCodeAt(i);
  }
  return bytes;
}

function readUint64(bytes: Uint8Array): bigint {
  let value = 0n;
  for (let i = 0; i < 8; i++) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  return value;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
