# fortuna-v1

fortuna-v1 picks one winning ticket from a set of sold tickets in a way that anyone can
recompute and check. This document is the normative definition. Every fortuna library must
follow it exactly and reproduce [`vectors/fortuna-v1.json`](vectors/fortuna-v1.json).

## 1. Why the draw is fair

| Property | How it is achieved |
|---|---|
| Players cannot predict the winner | The operator's seed stays secret until after the draw. |
| The operator cannot change the seed after seeing the tickets | `commitment = SHA-256(seed)` is published before the first ticket is sold. |
| The operator cannot know the winner in advance | The draw also uses a drand beacon round that is published only after sales close. Knowing the seed is not enough. |
| Tickets cannot be added or removed after the draw | The canonical ticket list is hashed into the draw message. |
| A result cannot be reused for another draw | The subject ID (e.g. a campaign instance ID) is part of the message. |
| No ticket is favoured | The index is drawn with rejection sampling, which removes modulo bias. |

## 2. Inputs

| Input | Rules |
|---|---|
| `subject_id` | What is being drawn. 1–128 printable ASCII characters (`0x21`–`0x7E`), not containing `|` (`0x7C`). |
| `seed` | Exactly 32 bytes from a cryptographically secure random generator. Written as 64 lowercase hex characters. |
| `tickets` | One code per sold ticket. At least one. Each code is 1–128 printable ASCII characters (`0x21`–`0x7E`; no spaces). Codes must be unique. |
| `closed_at` | When sales closed, in UTC with whole seconds, written exactly as `YYYY-MM-DDTHH:MM:SSZ`. |
| `beacon` | One drand round: `network`, `chain_hash`, `round`, `randomness` (64 lowercase hex characters) and `signature` (lowercase hex). |

All hex in fortuna-v1 is lowercase. Uppercase hex is rejected.

## 3. Beacon networks

fortuna-v1 accepts one network:

| Field | Value |
|---|---|
| `network` | `drand-quicknet` |
| `chain_hash` | `52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971` |
| genesis time | `1692803367` (unix seconds, publication time of round 1) |
| period | `3` seconds |
| scheme | `bls-unchained-g1-rfc9380` |
| public key | `83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a` |

Round `r` is published at `genesis_time + (r - 1) × period`.

### 3.1 Which round must be used

The beacon must be the first round published **strictly after** `closed_at`:

```
round = floor((closed_at - genesis_time) / period) + 2
```

`closed_at` before `genesis_time` is invalid (`INVALID_INPUT`). Because the round is fixed by
`closed_at`, the operator cannot shop around for a convenient round.

### 3.2 Beacon checks

1. `network` is `drand-quicknet` and `chain_hash` matches (`UNKNOWN_NETWORK`).
2. `round` ≥ 1, `randomness` is 32 bytes of lowercase hex and `signature` is non-empty lowercase hex (`INVALID_BEACON`).
3. `randomness = SHA-256(signature bytes)` (`BEACON_MISMATCH`).

These checks need no network access. The beacon is **authentic** only if its BLS signature is
valid for the round under the network public key. For `bls-unchained-g1-rfc9380`, the signed
message is `SHA-256(round as an 8-byte big-endian integer)` and the hash-to-curve domain
separation tag is `BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`. Instead of checking the
signature, a verifier may fetch the round from a drand relay
(`https://api.drand.sh/{chain_hash}/public/{round}`) and compare `randomness` and `signature`.
Libraries must do the offline checks; the BLS check and the online comparison are optional
(the `fortuna` CLI does both).

## 4. The draw

```
commitment   = hex(SHA-256(seed))
tickets'     = tickets sorted in ascending byte order
tickets_hash = hex(SHA-256(join(tickets', "\n")))          # no trailing newline
message      = "fortuna-v1|" + subject_id + "|" + tickets_hash + "|" + decimal(round) + "|" + randomness
digest       = HMAC-SHA256(key = seed bytes, data = message as ASCII bytes)
index        = pick_index(digest, len(tickets'))
winner       = tickets'[index]
```

Because every code is ASCII, "ascending byte order" is the same as code-point order in every
language. Do not use locale-aware or case-insensitive sorting.

### 4.1 `pick_index(digest, n)`

```
remainder = 2^64 mod n
attempts  = 1
loop:
    x = first 8 bytes of digest as an unsigned big-endian 64-bit integer
    if x < 2^64 - remainder:
        return (x mod n, digest, attempts)
    digest   = SHA-256(digest)
    attempts = attempts + 1
```

Values of `x` at or above `2^64 - remainder` are rejected because they would make the lowest
`remainder` indexes slightly more likely. Rejection is astronomically rare for real ticket
counts, but implementations must handle it; `pick_index` vectors exercise it directly.
Implementations should use 128-bit or arbitrary-precision integers (or an equivalent unsigned
64-bit formula) and stop with an error after 1024 attempts.

## 5. Receipt

The operator publishes this JSON after the draw:

```json
{
  "version": "fortuna-v1",
  "subject_id": "7f3c2a1e-5b6d-4c8e-9f0a-1b2c3d4e5f60",
  "commitment": "<64 hex>",
  "seed": "<64 hex>",
  "closed_at": "2026-11-30T11:00:59Z",
  "tickets": ["CHM-0001", "CHM-0002", "..."],
  "tickets_hash": "<64 hex>",
  "beacon": {
    "network": "drand-quicknet",
    "chain_hash": "52db9ba7…e971",
    "round": 34411032,
    "randomness": "<64 hex>",
    "signature": "<hex>"
  },
  "digest": "<64 hex: the digest the index was taken from>",
  "attempts": 1,
  "index": 13,
  "winning_ticket": "CHM-0014"
}
```

`tickets` must be in canonical (sorted) order. Receipts contain ticket codes only, never who
bought them; each player checks that their own codes are in the list.

## 6. Verifying a receipt

Checks run in this order, and verification stops at the first failure with its code:

| # | Check | Error code |
|---|---|---|
| 1 | `version` is `fortuna-v1` | `UNSUPPORTED_VERSION` |
| 2 | `seed` is 32 bytes of lowercase hex | `INVALID_SEED` |
| 3 | `SHA-256(seed) = commitment` | `COMMITMENT_MISMATCH` |
| 4 | `closed_at` is exactly `YYYY-MM-DDTHH:MM:SSZ` | `INVALID_INPUT` |
| 5 | tickets are valid (§2) | `NO_TICKETS`, `INVALID_TICKET`, `DUPLICATE_TICKET` |
| 6 | tickets are in canonical order | `TICKETS_NOT_CANONICAL` |
| 7 | `tickets_hash` matches the tickets | `TICKETS_HASH_MISMATCH` |
| 8 | recompute the draw (§7) | the draw's error codes |
| 9 | recomputed `digest`, `attempts`, `index` and `winning_ticket` equal the receipt's | `RESULT_MISMATCH` |

## 7. Running a draw

Inputs are checked in this order:

| # | Check | Error code |
|---|---|---|
| 1 | `subject_id` (§2) | `INVALID_SUBJECT_ID` |
| 2 | `seed` is 32 bytes | `INVALID_SEED` |
| 3 | beacon checks (§3.2) | `UNKNOWN_NETWORK`, `INVALID_BEACON`, `BEACON_MISMATCH` |
| 4 | `closed_at` is not before genesis | `INVALID_INPUT` |
| 5 | `beacon.round` is the round required by `closed_at` (§3.1) | `ROUND_MISMATCH` |
| 6 | tickets (§2) | `NO_TICKETS`, `INVALID_TICKET`, `DUPLICATE_TICKET` |

## 8. Operator obligations

These are not checked by the algorithm but are required for the guarantees in §1:

1. Generate the seed with a cryptographically secure random generator, keep it secret, and
   publish the commitment before the first ticket is sold. Keep a public record of when the
   commitment was published.
2. Set `closed_at` to the moment the last ticket sold and stop accepting tickets at that moment.
3. Wait for the required beacon round to be published, then draw and publish the receipt.
4. Never draw the same subject twice. Draws are deterministic, so a retry returns the same result.

## 9. Error codes

`INVALID_INPUT`, `INVALID_SEED`, `INVALID_SUBJECT_ID`, `NO_TICKETS`, `INVALID_TICKET`,
`DUPLICATE_TICKET`, `UNKNOWN_NETWORK`, `INVALID_BEACON`, `BEACON_MISMATCH`, `ROUND_MISMATCH`,
`UNSUPPORTED_VERSION`, `COMMITMENT_MISMATCH`, `TICKETS_NOT_CANONICAL`, `TICKETS_HASH_MISMATCH`,
`RESULT_MISMATCH`.

## 10. Versioning

Any change to the inputs, message, ordering or index selection is a new version
(`fortuna-v2`, …). Libraries must keep verifying older versions so old receipts stay checkable.
