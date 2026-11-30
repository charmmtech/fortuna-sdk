import 'dart:convert';
import 'dart:io';

import 'package:charmmtech_fortuna/charmmtech_fortuna.dart' as fortuna;
import 'package:test/test.dart';

final Map<String, dynamic> vectors =
    jsonDecode(File('../vectors/fortuna-v1.json').readAsStringSync()) as Map<String, dynamic>;

String? codeOf(void Function() fn) {
  try {
    fn();
  } on fortuna.FortunaException catch (error) {
    return error.code;
  }
  return null;
}

fortuna.DrawResult runDraw(Map<String, dynamic> input) => fortuna.draw(
      subjectId: input['subject_id'] as String,
      seed: fortuna.fromHex(input['seed'] as String),
      tickets: List<String>.from(input['tickets'] as List),
      closedAt: input['closed_at'] as String,
      beacon: fortuna.Beacon.fromJson(input['beacon'] as Map<String, dynamic>),
    );

void main() {
  group('draws', () {
    for (final vector in vectors['draws'] as List) {
      test(vector['name'], () {
        final result = runDraw(vector['input'] as Map<String, dynamic>);
        final want = vector['expected'] as Map<String, dynamic>;
        expect(result.commitment, want['commitment']);
        expect(result.tickets, want['tickets']);
        expect(result.ticketsHash, want['tickets_hash']);
        expect(result.message, want['message']);
        expect(result.digest, want['digest']);
        expect(result.finalDigest, want['final_digest']);
        expect(result.attempts, want['attempts']);
        expect(result.index, want['index']);
        expect(result.winningTicket, want['winning_ticket']);
        final receipt = fortuna.Receipt.fromJson(vector['receipt'] as Map<String, dynamic>);
        expect(fortuna.verifyReceipt(receipt).winningTicket, want['winning_ticket']);
      });
    }
  });

  group('invalid draws', () {
    for (final vector in vectors['invalid_draws'] as List) {
      test(vector['name'], () {
        expect(codeOf(() => runDraw(vector['input'] as Map<String, dynamic>)), vector['error']);
      });
    }
  });

  group('pick_index', () {
    for (final vector in vectors['pick_index'] as List) {
      test(vector['name'], () {
        final picked =
            fortuna.pickIndex(fortuna.fromHex(vector['digest'] as String), BigInt.parse(vector['n'] as String));
        expect(picked.index.toString(), vector['index']);
        expect(fortuna.toHex(picked.finalDigest), vector['final_digest']);
        expect(picked.attempts, vector['attempts']);
      });
    }
  });

  group('expected rounds', () {
    for (final vector in vectors['expected_rounds'] as List) {
      test(vector['closed_at'], () {
        final closedAt = fortuna.parseClosedAt(vector['closed_at'] as String);
        expect(fortuna.formatClosedAt(closedAt), vector['closed_at']);
        if (vector['error'] != null) {
          expect(codeOf(() => fortuna.expectedRound(fortuna.quicknet, closedAt)), vector['error']);
          return;
        }
        final round = fortuna.expectedRound(fortuna.quicknet, closedAt);
        expect(round, vector['round']);
        expect(fortuna.roundTime(fortuna.quicknet, round), greaterThan(closedAt));
      });
    }
  });

  group('receipts', () {
    for (final vector in vectors['receipts'] as List) {
      test(vector['name'], () {
        final receipt = fortuna.Receipt.fromJson(vector['receipt'] as Map<String, dynamic>);
        if ((vector['error'] as String).isNotEmpty) {
          expect(codeOf(() => fortuna.verifyReceipt(receipt)), vector['error']);
        } else {
          expect(fortuna.verifyReceipt(receipt).winningTicket, vector['winning_ticket']);
        }
      });
    }
  });

  test('closed_at rejects lenient formats', () {
    for (final value in [
      '2026-11-30T10:00:00.000Z',
      '2026-11-30T10:00:00+00:00',
      '2026-02-30T10:00:00Z',
      '2026-11-30 10:00:00Z'
    ]) {
      expect(codeOf(() => fortuna.parseClosedAt(value)), 'INVALID_INPUT', reason: value);
    }
  });
}
