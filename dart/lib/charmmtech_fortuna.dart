/// fortuna-v1: verify provably fair draws. See SPEC.md in the fortuna-sdk repository.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// The algorithm identifier. It is part of every draw message.
const String version = 'fortuna-v1';

const int _seedSize = 32;
const int _randomnessSize = 32;
const int _maxIdLength = 128;
const int _maxAttempts = 1024;
final BigInt _two64 = BigInt.one << 64;
final RegExp _closedAtPattern = RegExp(r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$');
final RegExp _lowerHex = RegExp(r'^(?:[0-9a-f]{2})*$');

/// A fortuna failure with a stable code shared by every fortuna-v1 library,
/// e.g. `ROUND_MISMATCH`.
class FortunaException implements Exception {
  FortunaException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => '$code: $message';
}

/// A drand network whose rounds can be used as the public beacon.
class Network {
  const Network({
    required this.name,
    required this.chainHash,
    required this.publicKey,
    required this.genesisTime,
    required this.period,
    required this.scheme,
  });

  final String name;
  final String chainHash;
  final String publicKey;

  /// Unix seconds at which round 1 was published.
  final int genesisTime;

  /// Seconds between rounds.
  final int period;
  final String scheme;
}

/// drand's quicknet network, run by the League of Entropy.
const Network quicknet = Network(
  name: 'drand-quicknet',
  chainHash: '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',
  publicKey:
      '83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',
  genesisTime: 1692803367,
  period: 3,
  scheme: 'bls-unchained-g1-rfc9380',
);

/// The networks fortuna-v1 accepts, by name.
const Map<String, Network> networks = {'drand-quicknet': quicknet};

/// One published drand round.
class Beacon {
  const Beacon({
    required this.network,
    required this.chainHash,
    required this.round,
    required this.randomness,
    required this.signature,
  });

  factory Beacon.fromJson(Map<String, dynamic> json) => Beacon(
        network: json['network'] as String,
        chainHash: json['chain_hash'] as String,
        round: json['round'] as int,
        randomness: json['randomness'] as String,
        signature: json['signature'] as String,
      );

  final String network;
  final String chainHash;
  final int round;
  final String randomness;
  final String signature;

  Map<String, dynamic> toJson() => {
        'network': network,
        'chain_hash': chainHash,
        'round': round,
        'randomness': randomness,
        'signature': signature,
      };
}

/// The public record of a draw.
class Receipt {
  const Receipt({
    required this.version,
    required this.subjectId,
    required this.commitment,
    required this.seed,
    required this.closedAt,
    required this.tickets,
    required this.ticketsHash,
    required this.beacon,
    required this.digest,
    required this.attempts,
    required this.index,
    required this.winningTicket,
  });

  factory Receipt.fromJson(Map<String, dynamic> json) => Receipt(
        version: json['version'] as String,
        subjectId: json['subject_id'] as String,
        commitment: json['commitment'] as String,
        seed: json['seed'] as String,
        closedAt: json['closed_at'] as String,
        tickets: List<String>.from(json['tickets'] as List),
        ticketsHash: json['tickets_hash'] as String,
        beacon: Beacon.fromJson(json['beacon'] as Map<String, dynamic>),
        digest: json['digest'] as String,
        attempts: json['attempts'] as int,
        index: json['index'] as int,
        winningTicket: json['winning_ticket'] as String,
      );

  final String version;
  final String subjectId;
  final String commitment;
  final String seed;
  final String closedAt;
  final List<String> tickets;
  final String ticketsHash;
  final Beacon beacon;
  final String digest;
  final int attempts;
  final int index;
  final String winningTicket;
}

/// The outcome of a draw.
class DrawResult {
  const DrawResult({
    required this.commitment,
    required this.tickets,
    required this.ticketsHash,
    required this.message,
    required this.digest,
    required this.finalDigest,
    required this.attempts,
    required this.index,
    required this.winningTicket,
  });

  final String commitment;
  final List<String> tickets;
  final String ticketsHash;
  final String message;
  final String digest;
  final String finalDigest;
  final int attempts;
  final int index;
  final String winningTicket;
}

/// The result of [pickIndex].
class PickedIndex {
  const PickedIndex(this.index, this.finalDigest, this.attempts);

  final BigInt index;
  final Uint8List finalDigest;
  final int attempts;
}

/// Lowercase hex SHA-256 of the seed. Published before any ticket is sold.
String commitment(List<int> seed) {
  if (seed.length != _seedSize) {
    throw FortunaException('INVALID_SEED', 'seed must be $_seedSize bytes, got ${seed.length}');
  }
  return sha256.convert(seed).toString();
}

/// Validates ticket codes and returns them sorted in ascending byte order.
List<String> canonicalTickets(List<String> tickets) {
  if (tickets.isEmpty) {
    throw FortunaException('NO_TICKETS', 'at least one ticket is required');
  }
  for (final code in tickets) {
    if (!_isPrintableAscii(code, forbidPipe: false)) {
      throw FortunaException('INVALID_TICKET', 'ticket "$code" must be 1-$_maxIdLength printable ASCII characters');
    }
  }
  // Codes are ASCII, so code unit order equals byte order.
  final sorted = [...tickets]..sort();
  for (var i = 1; i < sorted.length; i++) {
    if (sorted[i] == sorted[i - 1]) {
      throw FortunaException('DUPLICATE_TICKET', 'ticket "${sorted[i]}" appears more than once');
    }
  }
  return sorted;
}

/// Lowercase hex SHA-256 of the canonical tickets joined by a newline.
String ticketsHash(List<String> canonical) => sha256.convert(ascii.encode(canonical.join('\n'))).toString();

/// The HMAC message for a draw.
String drawMessage(String subjectId, String hash, int round, String randomness) =>
    '$version|$subjectId|$hash|$round|$randomness';

/// Turns a digest into an index in [0, n) without modulo bias (SPEC §4.1).
/// [n] may be up to 2^64 - 1, so it is a [BigInt].
PickedIndex pickIndex(List<int> digest, BigInt n) {
  if (n < BigInt.one || n >= _two64) {
    throw FortunaException('NO_TICKETS', 'n must be between 1 and 2^64 - 1');
  }
  if (digest.length < 8) {
    throw FortunaException('INVALID_INPUT', 'digest must be at least 8 bytes');
  }
  final limit = _two64 - (_two64 % n);
  var current = Uint8List.fromList(digest);
  for (var attempts = 1; attempts <= _maxAttempts; attempts++) {
    var x = BigInt.zero;
    for (var i = 0; i < 8; i++) {
      x = (x << 8) | BigInt.from(current[i]);
    }
    if (x < limit) {
      return PickedIndex(x % n, current, attempts);
    }
    current = Uint8List.fromList(sha256.convert(current).bytes);
  }
  throw FortunaException('INVALID_INPUT', 'no unbiased value after $_maxAttempts attempts');
}

/// Parses closed_at, which must be exactly YYYY-MM-DDTHH:MM:SSZ. Returns unix seconds.
int parseClosedAt(String value) {
  final match = _closedAtPattern.firstMatch(value);
  if (match != null) {
    final parts = List.generate(6, (i) => int.parse(match.group(i + 1)!));
    final dateTime = DateTime.utc(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]);
    final seconds = dateTime.millisecondsSinceEpoch ~/ 1000;
    if (formatClosedAt(seconds) == value) {
      return seconds;
    }
  }
  throw FortunaException('INVALID_INPUT', 'closed_at must be YYYY-MM-DDTHH:MM:SSZ in UTC, got "$value"');
}

/// Formats unix seconds the way receipts store closed_at.
String formatClosedAt(int unixSeconds) {
  final d = DateTime.fromMillisecondsSinceEpoch(unixSeconds * 1000, isUtc: true);
  String two(int v) => v.toString().padLeft(2, '0');
  return '${d.year.toString().padLeft(4, '0')}-${two(d.month)}-${two(d.day)}T${two(d.hour)}:${two(d.minute)}:${two(d.second)}Z';
}

/// The first round of the network published strictly after closed_at (unix seconds).
int expectedRound(Network network, int closedAtUnix) {
  if (closedAtUnix < network.genesisTime) {
    throw FortunaException('INVALID_INPUT', 'closed_at is before the network genesis');
  }
  return (closedAtUnix - network.genesisTime) ~/ network.period + 2;
}

/// When a round of the network is published, in unix seconds.
int roundTime(Network network, int round) => network.genesisTime + (round - 1) * network.period;

/// Checks a beacon's format and that randomness = SHA-256(signature). Does not check the BLS signature.
Network checkBeacon(Beacon beacon) {
  final network = networks[beacon.network];
  if (network == null) {
    throw FortunaException('UNKNOWN_NETWORK', 'unknown beacon network "${beacon.network}"');
  }
  if (beacon.chainHash != network.chainHash) {
    throw FortunaException('UNKNOWN_NETWORK', 'chain hash does not match ${network.name}');
  }
  if (beacon.round < 1) {
    throw FortunaException('INVALID_BEACON', 'round must be at least 1');
  }
  final randomness = _fromLowerHex(beacon.randomness, 'INVALID_BEACON', 'randomness', _randomnessSize);
  final signature = _fromLowerHex(beacon.signature, 'INVALID_BEACON', 'signature');
  if (signature.isEmpty) {
    throw FortunaException('INVALID_BEACON', 'signature must be non-empty lowercase hex');
  }
  if (!_equalBytes(sha256.convert(signature).bytes, randomness)) {
    throw FortunaException('BEACON_MISMATCH', 'randomness is not SHA-256(signature)');
  }
  return network;
}

/// Runs fortuna-v1 and returns the winning ticket.
DrawResult draw({
  required String subjectId,
  required List<int> seed,
  required List<String> tickets,
  required String closedAt,
  required Beacon beacon,
}) {
  if (!_isPrintableAscii(subjectId, forbidPipe: true)) {
    throw FortunaException(
        'INVALID_SUBJECT_ID', "subject_id must be 1-$_maxIdLength printable ASCII characters without '|'");
  }
  final commit = commitment(seed);
  final network = checkBeacon(beacon);
  final required = expectedRound(network, parseClosedAt(closedAt));
  if (beacon.round != required) {
    throw FortunaException('ROUND_MISMATCH', 'beacon round ${beacon.round}, but closed_at requires round $required');
  }
  final ordered = canonicalTickets(tickets);

  final hash = ticketsHash(ordered);
  final message = drawMessage(subjectId, hash, beacon.round, beacon.randomness);
  final digest = Uint8List.fromList(Hmac(sha256, seed).convert(ascii.encode(message)).bytes);
  final picked = pickIndex(digest, BigInt.from(ordered.length));
  final index = picked.index.toInt();

  return DrawResult(
    commitment: commit,
    tickets: ordered,
    ticketsHash: hash,
    message: message,
    digest: toHex(digest),
    finalDigest: toHex(picked.finalDigest),
    attempts: picked.attempts,
    index: index,
    winningTicket: ordered[index],
  );
}

/// Recomputes a draw from its receipt and checks every published field (SPEC §6).
DrawResult verifyReceipt(Receipt receipt) {
  if (receipt.version != version) {
    throw FortunaException('UNSUPPORTED_VERSION', 'unsupported version "${receipt.version}"');
  }
  final seed = _fromLowerHex(receipt.seed, 'INVALID_SEED', 'seed', _seedSize);
  if (commitment(seed) != receipt.commitment) {
    throw FortunaException('COMMITMENT_MISMATCH', 'SHA-256(seed) does not match the commitment');
  }
  parseClosedAt(receipt.closedAt);
  final canonical = canonicalTickets(receipt.tickets);
  for (var i = 0; i < canonical.length; i++) {
    if (canonical[i] != receipt.tickets[i]) {
      throw FortunaException('TICKETS_NOT_CANONICAL', 'tickets must be listed in canonical (sorted) order');
    }
  }
  if (ticketsHash(canonical) != receipt.ticketsHash) {
    throw FortunaException('TICKETS_HASH_MISMATCH', 'tickets_hash does not match the tickets');
  }

  final result = draw(
    subjectId: receipt.subjectId,
    seed: seed,
    tickets: receipt.tickets,
    closedAt: receipt.closedAt,
    beacon: receipt.beacon,
  );
  if (result.finalDigest != receipt.digest ||
      result.attempts != receipt.attempts ||
      result.index != receipt.index ||
      result.winningTicket != receipt.winningTicket) {
    throw FortunaException(
      'RESULT_MISMATCH',
      'recomputed winner "${result.winningTicket}" (index ${result.index}) does not match '
          'the receipt\'s "${receipt.winningTicket}" (index ${receipt.index})',
    );
  }
  return result;
}

/// Encodes bytes as lowercase hex.
String toHex(List<int> bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

/// Decodes lowercase hex.
Uint8List fromHex(String value) => _fromLowerHex(value, 'INVALID_INPUT', 'value');

Uint8List _fromLowerHex(String value, String code, String field, [int? size]) {
  if (!_lowerHex.hasMatch(value)) {
    throw FortunaException(code, '$field must be lowercase hex');
  }
  final bytes = Uint8List(value.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(value.substring(i * 2, i * 2 + 2), radix: 16);
  }
  if (size != null && bytes.length != size) {
    throw FortunaException(code, '$field must be $size bytes, got ${bytes.length}');
  }
  return bytes;
}

bool _isPrintableAscii(String value, {required bool forbidPipe}) {
  if (value.isEmpty || value.length > _maxIdLength) {
    return false;
  }
  for (final c in value.codeUnits) {
    if (c < 0x21 || c > 0x7e || (forbidPipe && c == 0x7c)) {
      return false;
    }
  }
  return true;
}

bool _equalBytes(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}
