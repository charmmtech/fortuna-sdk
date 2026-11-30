use charmmtech_fortuna::{
    draw, expected_round, format_closed_at, from_hex, parse_closed_at, pick_index, round_time,
    to_hex, verify_receipt, Beacon, DrawInput, Error, Receipt, QUICKNET,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/fortuna-v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read vectors"))
        .expect("parse vectors")
}

fn code<T>(result: Result<T, Error>) -> Option<&'static str> {
    result.err().map(|e| e.code.as_str())
}

fn run_draw(input: &Value) -> Result<charmmtech_fortuna::DrawResult, Error> {
    let seed = from_hex(input["seed"].as_str().unwrap()).unwrap();
    let tickets: Vec<String> = serde_json::from_value(input["tickets"].clone()).unwrap();
    let beacon: Beacon = serde_json::from_value(input["beacon"].clone()).unwrap();
    draw(&DrawInput {
        subject_id: input["subject_id"].as_str().unwrap(),
        seed: &seed,
        tickets: &tickets,
        closed_at: input["closed_at"].as_str().unwrap(),
        beacon: &beacon,
    })
}

#[test]
fn draws() {
    for vector in vectors()["draws"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let result = run_draw(&vector["input"]).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = &vector["expected"];
        assert_eq!(result.commitment, want["commitment"], "{name}");
        assert_eq!(
            serde_json::to_value(&result.tickets).unwrap(),
            want["tickets"],
            "{name}"
        );
        assert_eq!(result.tickets_hash, want["tickets_hash"], "{name}");
        assert_eq!(result.message, want["message"], "{name}");
        assert_eq!(result.digest, want["digest"], "{name}");
        assert_eq!(result.final_digest, want["final_digest"], "{name}");
        assert_eq!(
            result.attempts as u64,
            want["attempts"].as_u64().unwrap(),
            "{name}"
        );
        assert_eq!(result.index, want["index"].as_u64().unwrap(), "{name}");
        assert_eq!(result.winning_ticket, want["winning_ticket"], "{name}");

        let receipt: Receipt = serde_json::from_value(vector["receipt"].clone()).unwrap();
        assert_eq!(
            verify_receipt(&receipt).unwrap().winning_ticket,
            want["winning_ticket"],
            "{name}"
        );
    }
}

#[test]
fn invalid_draws() {
    for vector in vectors()["invalid_draws"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        assert_eq!(
            code(run_draw(&vector["input"])),
            vector["error"].as_str(),
            "{name}"
        );
    }
}

#[test]
fn pick_index_vectors() {
    for vector in vectors()["pick_index"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let digest = from_hex(vector["digest"].as_str().unwrap()).unwrap();
        let n: u64 = vector["n"].as_str().unwrap().parse().unwrap();
        let (index, final_digest, attempts) = pick_index(&digest, n).unwrap();
        assert_eq!(
            index.to_string(),
            vector["index"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            to_hex(&final_digest),
            vector["final_digest"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            attempts as u64,
            vector["attempts"].as_u64().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn expected_rounds() {
    for vector in vectors()["expected_rounds"].as_array().unwrap() {
        let closed_at_text = vector["closed_at"].as_str().unwrap();
        let closed_at = parse_closed_at(closed_at_text).unwrap();
        assert_eq!(format_closed_at(closed_at), closed_at_text);
        if let Some(error) = vector.get("error").and_then(Value::as_str) {
            assert_eq!(
                code(expected_round(&QUICKNET, closed_at)),
                Some(error),
                "{closed_at_text}"
            );
            continue;
        }
        let round = expected_round(&QUICKNET, closed_at).unwrap();
        assert_eq!(round, vector["round"].as_u64().unwrap(), "{closed_at_text}");
        assert!(round_time(&QUICKNET, round) > closed_at);
    }
}

#[test]
fn receipts() {
    for vector in vectors()["receipts"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let receipt: Receipt = serde_json::from_value(vector["receipt"].clone()).unwrap();
        let error = vector["error"].as_str().unwrap();
        if error.is_empty() {
            assert_eq!(
                verify_receipt(&receipt).unwrap().winning_ticket,
                vector["winning_ticket"],
                "{name}"
            );
        } else {
            assert_eq!(code(verify_receipt(&receipt)), Some(error), "{name}");
        }
    }
}

#[test]
fn closed_at_rejects_lenient_formats() {
    for value in [
        "2026-11-30T10:00:00.000Z",
        "2026-11-30T10:00:00+00:00",
        "2026-02-30T10:00:00Z",
        "2026-11-30 10:00:00Z",
        "2026-11-30T24:00:00Z",
    ] {
        assert_eq!(
            code(parse_closed_at(value)),
            Some("INVALID_INPUT"),
            "{value}"
        );
    }
}
