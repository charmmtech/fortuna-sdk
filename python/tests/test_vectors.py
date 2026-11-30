import json
import unittest
from pathlib import Path

import charmmtech_fortuna as fortuna

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "vectors" / "fortuna-v1.json").read_text())


def _code(fn):
    try:
        fn()
    except fortuna.FortunaError as error:
        return error.code
    return None


def _draw(vector_input):
    return fortuna.draw(
        vector_input["subject_id"],
        bytes.fromhex(vector_input["seed"]),
        vector_input["tickets"],
        vector_input["closed_at"],
        vector_input["beacon"],
    )


class VectorTests(unittest.TestCase):
    def test_draws(self):
        for vector in VECTORS["draws"]:
            with self.subTest(vector["name"]):
                result = _draw(vector["input"])
                want = vector["expected"]
                self.assertEqual(result.commitment, want["commitment"])
                self.assertEqual(result.tickets, want["tickets"])
                self.assertEqual(result.tickets_hash, want["tickets_hash"])
                self.assertEqual(result.message, want["message"])
                self.assertEqual(result.digest, want["digest"])
                self.assertEqual(result.final_digest, want["final_digest"])
                self.assertEqual(result.attempts, want["attempts"])
                self.assertEqual(result.index, want["index"])
                self.assertEqual(result.winning_ticket, want["winning_ticket"])
                self.assertEqual(fortuna.verify_receipt(vector["receipt"]).winning_ticket, want["winning_ticket"])

    def test_invalid_draws(self):
        for vector in VECTORS["invalid_draws"]:
            with self.subTest(vector["name"]):
                self.assertEqual(_code(lambda: _draw(vector["input"])), vector["error"])

    def test_pick_index(self):
        for vector in VECTORS["pick_index"]:
            with self.subTest(vector["name"]):
                index, final_digest, attempts = fortuna.pick_index(bytes.fromhex(vector["digest"]), int(vector["n"]))
                self.assertEqual(str(index), vector["index"])
                self.assertEqual(final_digest.hex(), vector["final_digest"])
                self.assertEqual(attempts, vector["attempts"])

    def test_expected_rounds(self):
        for vector in VECTORS["expected_rounds"]:
            with self.subTest(vector["closed_at"]):
                closed_at = fortuna.parse_closed_at(vector["closed_at"])
                if vector.get("error"):
                    self.assertEqual(_code(lambda: fortuna.expected_round(fortuna.QUICKNET, closed_at)), vector["error"])
                    continue
                round_number = fortuna.expected_round(fortuna.QUICKNET, closed_at)
                self.assertEqual(round_number, vector["round"])
                self.assertGreater(fortuna.round_time(fortuna.QUICKNET, round_number), closed_at)
                self.assertEqual(fortuna.format_closed_at(closed_at), vector["closed_at"])

    def test_receipts(self):
        for vector in VECTORS["receipts"]:
            with self.subTest(vector["name"]):
                if vector["error"]:
                    self.assertEqual(_code(lambda: fortuna.verify_receipt(vector["receipt"])), vector["error"])
                else:
                    self.assertEqual(fortuna.verify_receipt(vector["receipt"]).winning_ticket, vector["winning_ticket"])

    def test_closed_at_rejects_lenient_formats(self):
        for value in ["2026-11-30T10:00:00.000Z", "2026-11-30T10:00:00+00:00", "2026-02-30T10:00:00Z", "2026-11-30 10:00:00Z"]:
            with self.subTest(value):
                self.assertEqual(_code(lambda: fortuna.parse_closed_at(value)), "INVALID_INPUT")


if __name__ == "__main__":
    unittest.main()
