//! fortuna-v1: verify provably fair draws. See SPEC.md in the fortuna-sdk repository.
//!
//! ```no_run
//! let receipt: charmmtech_fortuna::Receipt = serde_json::from_str(&std::fs::read_to_string("receipt.json").unwrap()).unwrap();
//! let result = charmmtech_fortuna::verify_receipt(&receipt).expect("receipt is valid");
//! println!("winning ticket: {}", result.winning_ticket);
//! ```

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// The algorithm identifier. It is part of every draw message.
pub const VERSION: &str = "fortuna-v1";

const SEED_SIZE: usize = 32;
const RANDOMNESS_SIZE: usize = 32;
const MAX_ID_LENGTH: usize = 128;
const MAX_ATTEMPTS: u32 = 1024;

/// Stable error codes shared by every fortuna-v1 library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidInput,
    InvalidSeed,
    InvalidSubjectId,
    NoTickets,
    InvalidTicket,
    DuplicateTicket,
    UnknownNetwork,
    InvalidBeacon,
    BeaconMismatch,
    RoundMismatch,
    UnsupportedVersion,
    CommitmentMismatch,
    TicketsNotCanonical,
    TicketsHashMismatch,
    ResultMismatch,
}

impl ErrorCode {
    /// The code as written in the spec and test vectors, e.g. `"ROUND_MISMATCH"`.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidInput => "INVALID_INPUT",
            ErrorCode::InvalidSeed => "INVALID_SEED",
            ErrorCode::InvalidSubjectId => "INVALID_SUBJECT_ID",
            ErrorCode::NoTickets => "NO_TICKETS",
            ErrorCode::InvalidTicket => "INVALID_TICKET",
            ErrorCode::DuplicateTicket => "DUPLICATE_TICKET",
            ErrorCode::UnknownNetwork => "UNKNOWN_NETWORK",
            ErrorCode::InvalidBeacon => "INVALID_BEACON",
            ErrorCode::BeaconMismatch => "BEACON_MISMATCH",
            ErrorCode::RoundMismatch => "ROUND_MISMATCH",
            ErrorCode::UnsupportedVersion => "UNSUPPORTED_VERSION",
            ErrorCode::CommitmentMismatch => "COMMITMENT_MISMATCH",
            ErrorCode::TicketsNotCanonical => "TICKETS_NOT_CANONICAL",
            ErrorCode::TicketsHashMismatch => "TICKETS_HASH_MISMATCH",
            ErrorCode::ResultMismatch => "RESULT_MISMATCH",
        }
    }
}

/// A fortuna failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for Error {}

fn err<T>(code: ErrorCode, message: impl Into<String>) -> Result<T, Error> {
    Err(Error {
        code,
        message: message.into(),
    })
}

/// A drand network whose rounds can be used as the public beacon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub name: &'static str,
    pub chain_hash: &'static str,
    pub public_key: &'static str,
    /// Unix seconds at which round 1 was published.
    pub genesis_time: i64,
    /// Seconds between rounds.
    pub period: i64,
    pub scheme: &'static str,
}

/// drand's quicknet network, run by the League of Entropy.
pub const QUICKNET: Network = Network {
    name: "drand-quicknet",
    chain_hash: "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
    public_key: "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
    genesis_time: 1692803367,
    period: 3,
    scheme: "bls-unchained-g1-rfc9380",
};

/// The networks fortuna-v1 accepts.
pub const NETWORKS: &[Network] = &[QUICKNET];

/// One published drand round.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Beacon {
    pub network: String,
    pub chain_hash: String,
    pub round: u64,
    pub randomness: String,
    pub signature: String,
}

/// The public record of a draw. Field names match the JSON receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Receipt {
    pub version: String,
    pub subject_id: String,
    pub commitment: String,
    pub seed: String,
    pub closed_at: String,
    pub tickets: Vec<String>,
    pub tickets_hash: String,
    pub beacon: Beacon,
    pub digest: String,
    pub attempts: u32,
    pub index: u64,
    pub winning_ticket: String,
}

/// Everything needed to run a draw.
#[derive(Debug, Clone)]
pub struct DrawInput<'a> {
    pub subject_id: &'a str,
    pub seed: &'a [u8],
    pub tickets: &'a [String],
    /// `YYYY-MM-DDTHH:MM:SSZ`
    pub closed_at: &'a str,
    pub beacon: &'a Beacon,
}

/// The outcome of a draw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrawResult {
    pub commitment: String,
    pub tickets: Vec<String>,
    pub tickets_hash: String,
    pub message: String,
    pub digest: String,
    pub final_digest: String,
    pub attempts: u32,
    pub index: u64,
    pub winning_ticket: String,
}

/// Lowercase hex SHA-256 of the seed. Published before any ticket is sold.
pub fn commitment(seed: &[u8]) -> Result<String, Error> {
    if seed.len() != SEED_SIZE {
        return err(
            ErrorCode::InvalidSeed,
            format!("seed must be {SEED_SIZE} bytes, got {}", seed.len()),
        );
    }
    Ok(to_hex(&Sha256::digest(seed)))
}

/// Validates ticket codes and returns them sorted in ascending byte order.
pub fn canonical_tickets(tickets: &[String]) -> Result<Vec<String>, Error> {
    if tickets.is_empty() {
        return err(ErrorCode::NoTickets, "at least one ticket is required");
    }
    for code in tickets {
        if !is_printable_ascii(code, false) {
            return err(
                ErrorCode::InvalidTicket,
                format!("ticket {code:?} must be 1-{MAX_ID_LENGTH} printable ASCII characters"),
            );
        }
    }
    let mut sorted = tickets.to_vec();
    sorted.sort(); // byte-wise
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return err(
                ErrorCode::DuplicateTicket,
                format!("ticket {:?} appears more than once", pair[1]),
            );
        }
    }
    Ok(sorted)
}

/// Lowercase hex SHA-256 of the canonical tickets joined by `"\n"`.
pub fn tickets_hash(canonical: &[String]) -> String {
    to_hex(&Sha256::digest(canonical.join("\n").as_bytes()))
}

/// The HMAC message for a draw.
pub fn draw_message(subject_id: &str, tickets_hash: &str, round: u64, randomness: &str) -> String {
    format!("{VERSION}|{subject_id}|{tickets_hash}|{round}|{randomness}")
}

/// Turns a digest into an index in `[0, n)` without modulo bias (SPEC §4.1).
/// Returns `(index, final_digest, attempts)`.
pub fn pick_index(digest: &[u8], n: u64) -> Result<(u64, Vec<u8>, u32), Error> {
    if n == 0 {
        return err(ErrorCode::NoTickets, "n must be at least 1");
    }
    if digest.len() < 8 {
        return err(ErrorCode::InvalidInput, "digest must be at least 8 bytes");
    }
    let two_64: u128 = 1 << 64;
    let limit = two_64 - (two_64 % n as u128);
    let mut current = digest.to_vec();
    for attempts in 1..=MAX_ATTEMPTS {
        let x = u64::from_be_bytes(current[..8].try_into().expect("8 bytes"));
        if (x as u128) < limit {
            return Ok((x % n, current, attempts));
        }
        current = Sha256::digest(&current).to_vec();
    }
    err(
        ErrorCode::InvalidInput,
        format!("no unbiased value after {MAX_ATTEMPTS} attempts"),
    )
}

/// Parses `closed_at`, which must be exactly `YYYY-MM-DDTHH:MM:SSZ`. Returns unix seconds.
pub fn parse_closed_at(value: &str) -> Result<i64, Error> {
    let invalid = || {
        err(
            ErrorCode::InvalidInput,
            format!("closed_at must be YYYY-MM-DDTHH:MM:SSZ in UTC, got {value:?}"),
        )
    };
    let b = value.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return invalid();
    }
    let number = |range: std::ops::Range<usize>| -> Option<i64> {
        let part = &value[range];
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0..4),
        number(5..7),
        number(8..10),
        number(11..13),
        number(14..16),
        number(17..19),
    ) else {
        return invalid();
    };
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return invalid();
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Formats unix seconds the way receipts store `closed_at`.
pub fn format_closed_at(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let seconds = unix_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

/// The first round of the network published strictly after `closed_at` (unix seconds).
pub fn expected_round(network: &Network, closed_at_unix: i64) -> Result<u64, Error> {
    if closed_at_unix < network.genesis_time {
        return err(
            ErrorCode::InvalidInput,
            "closed_at is before the network genesis",
        );
    }
    Ok(((closed_at_unix - network.genesis_time) / network.period) as u64 + 2)
}

/// When a round of the network is published, in unix seconds.
pub fn round_time(network: &Network, round: u64) -> i64 {
    network.genesis_time + (round as i64 - 1) * network.period
}

/// Checks a beacon's format and that randomness = SHA-256(signature). Does not check the BLS signature.
pub fn check_beacon(beacon: &Beacon) -> Result<&'static Network, Error> {
    let Some(network) = NETWORKS.iter().find(|n| n.name == beacon.network) else {
        return err(
            ErrorCode::UnknownNetwork,
            format!("unknown beacon network {:?}", beacon.network),
        );
    };
    if beacon.chain_hash != network.chain_hash {
        return err(
            ErrorCode::UnknownNetwork,
            format!("chain hash does not match {}", network.name),
        );
    }
    if beacon.round == 0 {
        return err(ErrorCode::InvalidBeacon, "round must be at least 1");
    }
    let randomness = from_lower_hex(
        &beacon.randomness,
        ErrorCode::InvalidBeacon,
        "randomness",
        Some(RANDOMNESS_SIZE),
    )?;
    let signature = from_lower_hex(
        &beacon.signature,
        ErrorCode::InvalidBeacon,
        "signature",
        None,
    )?;
    if signature.is_empty() {
        return err(
            ErrorCode::InvalidBeacon,
            "signature must be non-empty lowercase hex",
        );
    }
    if Sha256::digest(&signature).as_slice() != randomness.as_slice() {
        return err(
            ErrorCode::BeaconMismatch,
            "randomness is not SHA-256(signature)",
        );
    }
    Ok(network)
}

/// Runs fortuna-v1 and returns the winning ticket.
pub fn draw(input: &DrawInput<'_>) -> Result<DrawResult, Error> {
    if !is_printable_ascii(input.subject_id, true) {
        return err(
            ErrorCode::InvalidSubjectId,
            format!("subject_id must be 1-{MAX_ID_LENGTH} printable ASCII characters without '|'"),
        );
    }
    let commitment = commitment(input.seed)?;
    let network = check_beacon(input.beacon)?;
    let required = expected_round(network, parse_closed_at(input.closed_at)?)?;
    if input.beacon.round != required {
        return err(
            ErrorCode::RoundMismatch,
            format!(
                "beacon round {}, but closed_at requires round {required}",
                input.beacon.round
            ),
        );
    }
    let tickets = canonical_tickets(input.tickets)?;

    let tickets_hash = tickets_hash(&tickets);
    let message = draw_message(
        input.subject_id,
        &tickets_hash,
        input.beacon.round,
        &input.beacon.randomness,
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(input.seed).expect("HMAC accepts any key length");
    mac.update(message.as_bytes());
    let digest = mac.finalize().into_bytes().to_vec();
    let (index, final_digest, attempts) = pick_index(&digest, tickets.len() as u64)?;
    let winning_ticket = tickets[index as usize].clone();

    Ok(DrawResult {
        commitment,
        tickets,
        tickets_hash,
        message,
        digest: to_hex(&digest),
        final_digest: to_hex(&final_digest),
        attempts,
        index,
        winning_ticket,
    })
}

/// Recomputes a draw from its receipt and checks every published field (SPEC §6).
pub fn verify_receipt(receipt: &Receipt) -> Result<DrawResult, Error> {
    if receipt.version != VERSION {
        return err(
            ErrorCode::UnsupportedVersion,
            format!("unsupported version {:?}", receipt.version),
        );
    }
    let seed = from_lower_hex(
        &receipt.seed,
        ErrorCode::InvalidSeed,
        "seed",
        Some(SEED_SIZE),
    )?;
    if commitment(&seed)? != receipt.commitment {
        return err(
            ErrorCode::CommitmentMismatch,
            "SHA-256(seed) does not match the commitment",
        );
    }
    parse_closed_at(&receipt.closed_at)?;
    let canonical = canonical_tickets(&receipt.tickets)?;
    if canonical != receipt.tickets {
        return err(
            ErrorCode::TicketsNotCanonical,
            "tickets must be listed in canonical (sorted) order",
        );
    }
    if tickets_hash(&canonical) != receipt.tickets_hash {
        return err(
            ErrorCode::TicketsHashMismatch,
            "tickets_hash does not match the tickets",
        );
    }

    let result = draw(&DrawInput {
        subject_id: &receipt.subject_id,
        seed: &seed,
        tickets: &receipt.tickets,
        closed_at: &receipt.closed_at,
        beacon: &receipt.beacon,
    })?;
    if result.final_digest != receipt.digest
        || result.attempts != receipt.attempts
        || result.index != receipt.index
        || result.winning_ticket != receipt.winning_ticket
    {
        return err(
            ErrorCode::ResultMismatch,
            format!(
                "recomputed winner {:?} (index {}) does not match the receipt's {:?} (index {})",
                result.winning_ticket, result.index, receipt.winning_ticket, receipt.index
            ),
        );
    }
    Ok(result)
}

/// Encodes bytes as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decodes lowercase hex.
pub fn from_hex(value: &str) -> Result<Vec<u8>, Error> {
    from_lower_hex(value, ErrorCode::InvalidInput, "value", None)
}

fn from_lower_hex(
    value: &str,
    code: ErrorCode,
    field: &str,
    size: Option<usize>,
) -> Result<Vec<u8>, Error> {
    if value.len() % 2 != 0
        || !value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return err(code, format!("{field} must be lowercase hex"));
    }
    let bytes: Vec<u8> = (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("validated hex"))
        .collect();
    if let Some(size) = size {
        if bytes.len() != size {
            return err(
                code,
                format!("{field} must be {size} bytes, got {}", bytes.len()),
            );
        }
    }
    Ok(bytes)
}

fn is_printable_ascii(value: &str, forbid_pipe: bool) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LENGTH
        && value
            .bytes()
            .all(|c| (0x21..=0x7e).contains(&c) && !(forbid_pipe && c == b'|'))
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

// Howard Hinnant's civil date algorithms.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}
