"""fortuna-v1: verify provably fair draws. See SPEC.md in the fortuna-sdk repository."""

from __future__ import annotations

import calendar
import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Sequence, Tuple

__all__ = [
    "VERSION",
    "QUICKNET",
    "NETWORKS",
    "Network",
    "DrawResult",
    "FortunaError",
    "commitment",
    "canonical_tickets",
    "tickets_hash",
    "draw_message",
    "pick_index",
    "parse_closed_at",
    "format_closed_at",
    "expected_round",
    "round_time",
    "check_beacon",
    "draw",
    "verify_receipt",
]

VERSION = "fortuna-v1"

_SEED_SIZE = 32
_RANDOMNESS_SIZE = 32
_MAX_ID_LENGTH = 128
_MAX_ATTEMPTS = 1024
_TWO_64 = 1 << 64
_CLOSED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_LOWER_HEX = re.compile(r"^(?:[0-9a-f]{2})*$")


class FortunaError(Exception):
    """A fortuna failure with a stable code shared by every fortuna-v1 library."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Network:
    name: str
    chain_hash: str
    public_key: str
    genesis_time: int
    period: int
    scheme: str


QUICKNET = Network(
    name="drand-quicknet",
    chain_hash="52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
    public_key=(
        "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d10645"
        "10d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
    ),
    genesis_time=1692803367,
    period=3,
    scheme="bls-unchained-g1-rfc9380",
)

NETWORKS: Dict[str, Network] = {QUICKNET.name: QUICKNET}


@dataclass(frozen=True)
class DrawResult:
    commitment: str
    tickets: List[str]
    tickets_hash: str
    message: str
    digest: str
    final_digest: str
    attempts: int
    index: int
    winning_ticket: str


def commitment(seed: bytes) -> str:
    """Lowercase hex SHA-256 of the seed. Published before any ticket is sold."""
    if len(seed) != _SEED_SIZE:
        raise FortunaError("INVALID_SEED", f"seed must be {_SEED_SIZE} bytes, got {len(seed)}")
    return hashlib.sha256(seed).hexdigest()


def canonical_tickets(tickets: Sequence[str]) -> List[str]:
    """Validate ticket codes and return them sorted in ascending byte order."""
    if len(tickets) == 0:
        raise FortunaError("NO_TICKETS", "at least one ticket is required")
    for code in tickets:
        if not _is_printable_ascii(code, forbid_pipe=False):
            raise FortunaError("INVALID_TICKET", f"ticket {code!r} must be 1-{_MAX_ID_LENGTH} printable ASCII characters")
    ordered = sorted(tickets)  # ASCII: code-point order is byte order
    for previous, current in zip(ordered, ordered[1:]):
        if previous == current:
            raise FortunaError("DUPLICATE_TICKET", f"ticket {current!r} appears more than once")
    return ordered


def tickets_hash(canonical: Sequence[str]) -> str:
    """Lowercase hex SHA-256 of the canonical tickets joined by a newline."""
    return hashlib.sha256("\n".join(canonical).encode("ascii")).hexdigest()


def draw_message(subject_id: str, hash_hex: str, round_number: int, randomness: str) -> str:
    """The HMAC message for a draw."""
    return f"{VERSION}|{subject_id}|{hash_hex}|{round_number}|{randomness}"


def pick_index(digest: bytes, n: int) -> Tuple[int, bytes, int]:
    """Turn a digest into an index in [0, n) without modulo bias (SPEC 4.1).

    Returns (index, final_digest, attempts).
    """
    if not 1 <= n < _TWO_64:
        raise FortunaError("NO_TICKETS", "n must be between 1 and 2^64 - 1")
    if len(digest) < 8:
        raise FortunaError("INVALID_INPUT", "digest must be at least 8 bytes")
    limit = _TWO_64 - (_TWO_64 % n)
    current = bytes(digest)
    for attempts in range(1, _MAX_ATTEMPTS + 1):
        x = int.from_bytes(current[:8], "big")
        if x < limit:
            return x % n, current, attempts
        current = hashlib.sha256(current).digest()
    raise FortunaError("INVALID_INPUT", f"no unbiased value after {_MAX_ATTEMPTS} attempts")


def parse_closed_at(value: str) -> int:
    """Parse closed_at, which must be exactly YYYY-MM-DDTHH:MM:SSZ. Returns unix seconds."""
    if isinstance(value, str) and _CLOSED_AT.match(value):
        try:
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            parsed = None
        if parsed is not None:
            return calendar.timegm(parsed.timetuple())
    raise FortunaError("INVALID_INPUT", f"closed_at must be YYYY-MM-DDTHH:MM:SSZ in UTC, got {value!r}")


def format_closed_at(unix_seconds: int) -> str:
    """Format unix seconds the way receipts store closed_at."""
    return datetime.fromtimestamp(int(unix_seconds), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expected_round(network: Network, closed_at_unix: int) -> int:
    """The first round of the network published strictly after closed_at."""
    if closed_at_unix < network.genesis_time:
        raise FortunaError("INVALID_INPUT", "closed_at is before the network genesis")
    return (closed_at_unix - network.genesis_time) // network.period + 2


def round_time(network: Network, round_number: int) -> int:
    """When a round of the network is published, in unix seconds."""
    return network.genesis_time + (round_number - 1) * network.period


def check_beacon(beacon: Mapping[str, Any]) -> Network:
    """Check a beacon's format and that randomness = SHA-256(signature). Does not check the BLS signature."""
    network = NETWORKS.get(beacon.get("network"))  # type: ignore[arg-type]
    if network is None:
        raise FortunaError("UNKNOWN_NETWORK", f"unknown beacon network {beacon.get('network')!r}")
    if beacon.get("chain_hash") != network.chain_hash:
        raise FortunaError("UNKNOWN_NETWORK", f"chain hash does not match {network.name}")
    round_number = beacon.get("round")
    if isinstance(round_number, bool) or not isinstance(round_number, int) or round_number < 1:
        raise FortunaError("INVALID_BEACON", "round must be at least 1")
    randomness = _from_lower_hex(beacon.get("randomness"), "INVALID_BEACON", "randomness", _RANDOMNESS_SIZE)
    signature = _from_lower_hex(beacon.get("signature"), "INVALID_BEACON", "signature")
    if len(signature) == 0:
        raise FortunaError("INVALID_BEACON", "signature must be non-empty lowercase hex")
    if not hmac.compare_digest(hashlib.sha256(signature).digest(), randomness):
        raise FortunaError("BEACON_MISMATCH", "randomness is not SHA-256(signature)")
    return network


def draw(subject_id: str, seed: bytes, tickets: Sequence[str], closed_at: str, beacon: Mapping[str, Any]) -> DrawResult:
    """Run fortuna-v1 and return the winning ticket."""
    if not _is_printable_ascii(subject_id, forbid_pipe=True):
        raise FortunaError("INVALID_SUBJECT_ID", f"subject_id must be 1-{_MAX_ID_LENGTH} printable ASCII characters without '|'")
    commit = commitment(seed)
    network = check_beacon(beacon)
    required = expected_round(network, parse_closed_at(closed_at))
    if beacon["round"] != required:
        raise FortunaError("ROUND_MISMATCH", f"beacon round {beacon['round']}, but closed_at requires round {required}")
    ordered = canonical_tickets(tickets)

    hash_hex = tickets_hash(ordered)
    message = draw_message(subject_id, hash_hex, beacon["round"], beacon["randomness"])
    digest = hmac.new(seed, message.encode("ascii"), hashlib.sha256).digest()
    index, final_digest, attempts = pick_index(digest, len(ordered))

    return DrawResult(
        commitment=commit,
        tickets=ordered,
        tickets_hash=hash_hex,
        message=message,
        digest=digest.hex(),
        final_digest=final_digest.hex(),
        attempts=attempts,
        index=index,
        winning_ticket=ordered[index],
    )


def verify_receipt(receipt: Mapping[str, Any]) -> DrawResult:
    """Recompute a draw from its receipt and check every published field (SPEC 6)."""
    if receipt.get("version") != VERSION:
        raise FortunaError("UNSUPPORTED_VERSION", f"unsupported version {receipt.get('version')!r}")
    seed = _from_lower_hex(receipt.get("seed"), "INVALID_SEED", "seed", _SEED_SIZE)
    if commitment(seed) != receipt.get("commitment"):
        raise FortunaError("COMMITMENT_MISMATCH", "SHA-256(seed) does not match the commitment")
    parse_closed_at(receipt.get("closed_at"))  # type: ignore[arg-type]
    tickets = list(receipt.get("tickets") or [])
    ordered = canonical_tickets(tickets)
    if ordered != tickets:
        raise FortunaError("TICKETS_NOT_CANONICAL", "tickets must be listed in canonical (sorted) order")
    if tickets_hash(ordered) != receipt.get("tickets_hash"):
        raise FortunaError("TICKETS_HASH_MISMATCH", "tickets_hash does not match the tickets")

    result = draw(receipt.get("subject_id"), seed, tickets, receipt["closed_at"], receipt["beacon"])  # type: ignore[arg-type]
    if (
        result.final_digest != receipt.get("digest")
        or result.attempts != receipt.get("attempts")
        or result.index != receipt.get("index")
        or result.winning_ticket != receipt.get("winning_ticket")
    ):
        raise FortunaError(
            "RESULT_MISMATCH",
            f"recomputed winner {result.winning_ticket!r} (index {result.index}) does not match "
            f"the receipt's {receipt.get('winning_ticket')!r} (index {receipt.get('index')})",
        )
    return result


def _is_printable_ascii(value: Any, forbid_pipe: bool) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= _MAX_ID_LENGTH:
        return False
    return all(0x21 <= ord(c) <= 0x7E and not (forbid_pipe and c == "|") for c in value)


def _from_lower_hex(value: Any, code: str, field: str, size: int = -1) -> bytes:
    if not isinstance(value, str) or not _LOWER_HEX.match(value):
        raise FortunaError(code, f"{field} must be lowercase hex")
    decoded = bytes.fromhex(value)
    if size >= 0 and len(decoded) != size:
        raise FortunaError(code, f"{field} must be {size} bytes, got {len(decoded)}")
    return decoded
