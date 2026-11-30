// Package fortuna implements fortuna-v1: a provably fair way to pick one winning ticket
// that anyone can recompute.
//
// The operator commits to a secret seed (publishing only its SHA-256) before any ticket is
// sold. When sales close, the seed is mixed with a public drand beacon round that did not
// exist yet, and the result picks one ticket without modulo bias. The receipt holds every
// input, so anyone can check the draw. See SPEC.md for the exact rules.
package fortuna

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Version is the algorithm identifier. It is part of every draw message.
const Version = "fortuna-v1"

const (
	seedSize       = 32
	randomnessSize = 32
	maxIDLength    = 128
	maxAttempts    = 1024
)

// Network describes a drand network whose rounds can be used as the public beacon.
type Network struct {
	Name        string
	ChainHash   string
	PublicKey   string
	GenesisTime int64 // unix seconds of round 1
	Period      int64 // seconds between rounds
	Scheme      string
}

// Quicknet is drand's quicknet network, run by the League of Entropy.
var Quicknet = Network{
	Name:        "drand-quicknet",
	ChainHash:   "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971",
	PublicKey:   "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
	GenesisTime: 1692803367,
	Period:      3,
	Scheme:      "bls-unchained-g1-rfc9380",
}

// Networks lists the beacon networks fortuna-v1 accepts, by name.
var Networks = map[string]Network{Quicknet.Name: Quicknet}

// Beacon is one published drand round.
type Beacon struct {
	Network    string `json:"network"`
	ChainHash  string `json:"chain_hash"`
	Round      uint64 `json:"round"`
	Randomness string `json:"randomness"`
	Signature  string `json:"signature"`
}

// Input is everything needed to run a draw.
type Input struct {
	SubjectID string    // what is being drawn, e.g. a campaign instance ID
	Seed      []byte    // the secret 32-byte seed committed to before sales
	Tickets   []string  // codes of every sold ticket, in any order
	ClosedAt  time.Time // when sales closed; fixes which beacon round must be used
	Beacon    Beacon
}

// Result is the outcome of a draw.
type Result struct {
	Commitment    string
	Tickets       []string // canonical (sorted) order
	TicketsHash   string
	Message       string
	Digest        string // HMAC output before any rejection
	FinalDigest   string // digest the index was taken from
	Attempts      int    // 1 when the first digest was accepted
	Index         int
	WinningTicket string
}

// Receipt is the public record of a draw. Publishing it lets anyone verify the result.
type Receipt struct {
	Version       string   `json:"version"`
	SubjectID     string   `json:"subject_id"`
	Commitment    string   `json:"commitment"`
	Seed          string   `json:"seed"`
	ClosedAt      string   `json:"closed_at"`
	Tickets       []string `json:"tickets"`
	TicketsHash   string   `json:"tickets_hash"`
	Beacon        Beacon   `json:"beacon"`
	Digest        string   `json:"digest"`
	Attempts      int      `json:"attempts"`
	Index         int      `json:"index"`
	WinningTicket string   `json:"winning_ticket"`
}

// Commitment returns the lowercase hex SHA-256 of the seed. Publish it before any ticket is sold.
func Commitment(seed []byte) (string, error) {
	if len(seed) != seedSize {
		return "", newError(ErrInvalidSeed, "seed must be %d bytes, got %d", seedSize, len(seed))
	}
	sum := sha256.Sum256(seed)
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalTickets validates ticket codes and returns them sorted by byte value.
// Codes must be 1–128 printable ASCII characters (0x21–0x7E) and unique.
func CanonicalTickets(tickets []string) ([]string, error) {
	if len(tickets) == 0 {
		return nil, newError(ErrNoTickets, "at least one ticket is required")
	}
	sorted := make([]string, len(tickets))
	copy(sorted, tickets)
	for _, code := range sorted {
		if !isPrintableASCII(code, false) {
			return nil, newError(ErrInvalidTicket, "ticket %q must be 1-%d printable ASCII characters", code, maxIDLength)
		}
	}
	sort.Strings(sorted) // byte-wise for ASCII
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			return nil, newError(ErrDuplicateTicket, "ticket %q appears more than once", sorted[i])
		}
	}
	return sorted, nil
}

// TicketsHash returns the lowercase hex SHA-256 of the canonical tickets joined by "\n".
func TicketsHash(canonical []string) string {
	sum := sha256.Sum256([]byte(strings.Join(canonical, "\n")))
	return hex.EncodeToString(sum[:])
}

// Message builds the HMAC message for a draw.
func Message(subjectID, ticketsHash string, round uint64, randomness string) string {
	return Version + "|" + subjectID + "|" + ticketsHash + "|" + strconv.FormatUint(round, 10) + "|" + randomness
}

// PickIndex turns a digest into an index in [0, n) without modulo bias. It reads the first
// 8 bytes as a big-endian uint64 x and accepts it when x < 2^64 - (2^64 mod n); otherwise it
// replaces the digest with SHA-256(digest) and tries again.
func PickIndex(digest []byte, n uint64) (index uint64, final []byte, attempts int, err error) {
	if n == 0 {
		return 0, nil, 0, newError(ErrNoTickets, "n must be at least 1")
	}
	if len(digest) < 8 {
		return 0, nil, 0, newError(ErrInvalidInput, "digest must be at least 8 bytes")
	}
	remainder := (math.MaxUint64%n + 1) % n // 2^64 mod n
	maxAccepted := uint64(math.MaxUint64) - remainder
	current := digest
	for attempts = 1; attempts <= maxAttempts; attempts++ {
		x := binary.BigEndian.Uint64(current[:8])
		if x <= maxAccepted {
			return x % n, current, attempts, nil
		}
		next := sha256.Sum256(current)
		current = next[:]
	}
	return 0, nil, 0, newError(ErrInvalidInput, "no unbiased value after %d attempts", maxAttempts)
}

// ExpectedRound returns the first round of the network published strictly after closedAt.
// Round r is published at GenesisTime + (r-1)*Period.
func ExpectedRound(network Network, closedAt time.Time) (uint64, error) {
	seconds := closedAt.Unix()
	if seconds < network.GenesisTime {
		return 0, newError(ErrInvalidInput, "closed_at is before the network genesis")
	}
	return uint64((seconds-network.GenesisTime)/network.Period) + 2, nil
}

// RoundTime returns when a round of the network is published.
func RoundTime(network Network, round uint64) time.Time {
	return time.Unix(network.GenesisTime+int64(round-1)*network.Period, 0).UTC()
}

// CheckBeacon validates a beacon's format and that randomness = SHA-256(signature).
// It does not check the BLS signature; see VerifyBeaconSignature in the CLI module.
func CheckBeacon(beacon Beacon) (Network, error) {
	network, ok := Networks[beacon.Network]
	if !ok {
		return Network{}, newError(ErrUnknownNetwork, "unknown beacon network %q", beacon.Network)
	}
	if beacon.ChainHash != network.ChainHash {
		return Network{}, newError(ErrUnknownNetwork, "chain hash does not match %s", network.Name)
	}
	if beacon.Round == 0 {
		return Network{}, newError(ErrInvalidBeacon, "round must be at least 1")
	}
	randomness, err := decodeLowerHex(beacon.Randomness, randomnessSize)
	if err != nil {
		return Network{}, newError(ErrInvalidBeacon, "randomness: %v", err)
	}
	signature, err := decodeLowerHex(beacon.Signature, 0)
	if err != nil || len(signature) == 0 {
		return Network{}, newError(ErrInvalidBeacon, "signature must be non-empty lowercase hex")
	}
	sum := sha256.Sum256(signature)
	if !hmac.Equal(sum[:], randomness) {
		return Network{}, newError(ErrBeaconMismatch, "randomness is not SHA-256(signature)")
	}
	return network, nil
}

// Draw runs fortuna-v1 and returns the winning ticket.
func Draw(input Input) (*Result, error) {
	if !isPrintableASCII(input.SubjectID, true) {
		return nil, newError(ErrInvalidSubjectID, "subject_id must be 1-%d printable ASCII characters without '|'", maxIDLength)
	}
	commitment, err := Commitment(input.Seed)
	if err != nil {
		return nil, err
	}
	network, err := CheckBeacon(input.Beacon)
	if err != nil {
		return nil, err
	}
	expected, err := ExpectedRound(network, input.ClosedAt)
	if err != nil {
		return nil, err
	}
	if input.Beacon.Round != expected {
		return nil, newError(ErrRoundMismatch, "beacon round %d, but closed_at requires round %d", input.Beacon.Round, expected)
	}
	tickets, err := CanonicalTickets(input.Tickets)
	if err != nil {
		return nil, err
	}

	ticketsHash := TicketsHash(tickets)
	message := Message(input.SubjectID, ticketsHash, input.Beacon.Round, input.Beacon.Randomness)
	mac := hmac.New(sha256.New, input.Seed)
	mac.Write([]byte(message))
	digest := mac.Sum(nil)

	index, final, attempts, err := PickIndex(digest, uint64(len(tickets)))
	if err != nil {
		return nil, err
	}

	return &Result{
		Commitment:    commitment,
		Tickets:       tickets,
		TicketsHash:   ticketsHash,
		Message:       message,
		Digest:        hex.EncodeToString(digest),
		FinalDigest:   hex.EncodeToString(final),
		Attempts:      attempts,
		Index:         int(index),
		WinningTicket: tickets[index],
	}, nil
}

// NewReceipt builds the public receipt for a draw.
func NewReceipt(input Input, result *Result) Receipt {
	return Receipt{
		Version:       Version,
		SubjectID:     input.SubjectID,
		Commitment:    result.Commitment,
		Seed:          hex.EncodeToString(input.Seed),
		ClosedAt:      FormatClosedAt(input.ClosedAt),
		Tickets:       result.Tickets,
		TicketsHash:   result.TicketsHash,
		Beacon:        input.Beacon,
		Digest:        result.FinalDigest,
		Attempts:      result.Attempts,
		Index:         result.Index,
		WinningTicket: result.WinningTicket,
	}
}

// VerifyReceipt recomputes a draw from its receipt and checks every published field.
// It checks the commitment, the beacon round rule and that randomness = SHA-256(signature),
// but not the beacon's BLS signature (see the CLI for that).
func VerifyReceipt(receipt Receipt) (*Result, error) {
	if receipt.Version != Version {
		return nil, newError(ErrUnsupportedVersion, "unsupported version %q", receipt.Version)
	}
	seed, err := decodeLowerHex(receipt.Seed, seedSize)
	if err != nil {
		return nil, newError(ErrInvalidSeed, "seed: %v", err)
	}
	commitment, err := Commitment(seed)
	if err != nil {
		return nil, err
	}
	if commitment != receipt.Commitment {
		return nil, newError(ErrCommitmentMismatch, "SHA-256(seed) does not match the commitment")
	}
	closedAt, err := ParseClosedAt(receipt.ClosedAt)
	if err != nil {
		return nil, err
	}
	canonical, err := CanonicalTickets(receipt.Tickets)
	if err != nil {
		return nil, err
	}
	if !equalStrings(canonical, receipt.Tickets) {
		return nil, newError(ErrTicketsNotCanonical, "tickets must be listed in canonical (sorted) order")
	}
	if TicketsHash(canonical) != receipt.TicketsHash {
		return nil, newError(ErrTicketsHashMismatch, "tickets_hash does not match the tickets")
	}

	result, err := Draw(Input{
		SubjectID: receipt.SubjectID,
		Seed:      seed,
		Tickets:   receipt.Tickets,
		ClosedAt:  closedAt,
		Beacon:    receipt.Beacon,
	})
	if err != nil {
		return nil, err
	}
	if result.FinalDigest != receipt.Digest || result.Attempts != receipt.Attempts ||
		result.Index != receipt.Index || result.WinningTicket != receipt.WinningTicket {
		return nil, newError(ErrResultMismatch, "recomputed winner %q (index %d) does not match the receipt's %q (index %d)",
			result.WinningTicket, result.Index, receipt.WinningTicket, receipt.Index)
	}
	return result, nil
}

// ClosedAtLayout is the only accepted closed_at format: UTC, whole seconds.
const ClosedAtLayout = "2006-01-02T15:04:05Z"

// ParseClosedAt parses a receipt's closed_at, which must be exactly YYYY-MM-DDTHH:MM:SSZ.
func ParseClosedAt(value string) (time.Time, error) {
	parsed, err := time.Parse(ClosedAtLayout, value)
	if err != nil || parsed.Format(ClosedAtLayout) != value {
		return time.Time{}, newError(ErrInvalidInput, "closed_at must be YYYY-MM-DDTHH:MM:SSZ in UTC, got %q", value)
	}
	return parsed, nil
}

// FormatClosedAt formats a close time the way receipts store it (UTC, whole seconds).
func FormatClosedAt(closedAt time.Time) string {
	return closedAt.UTC().Truncate(time.Second).Format(ClosedAtLayout)
}

func isPrintableASCII(value string, forbidPipe bool) bool {
	if len(value) == 0 || len(value) > maxIDLength {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c < 0x21 || c > 0x7e || (forbidPipe && c == '|') {
			return false
		}
	}
	return true
}

func decodeLowerHex(value string, size int) ([]byte, error) {
	if strings.ToLower(value) != value {
		return nil, fmt.Errorf("must be lowercase hex")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("must be lowercase hex")
	}
	if size > 0 && len(decoded) != size {
		return nil, fmt.Errorf("must be %d bytes, got %d", size, len(decoded))
	}
	return decoded, nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
