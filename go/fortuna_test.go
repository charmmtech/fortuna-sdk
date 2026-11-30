package fortuna_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	fortuna "github.com/charmmtech/fortuna-sdk/go"
)

type vectors struct {
	Draws []struct {
		Name  string `json:"name"`
		Input struct {
			SubjectID string         `json:"subject_id"`
			Seed      string         `json:"seed"`
			Tickets   []string       `json:"tickets"`
			ClosedAt  string         `json:"closed_at"`
			Beacon    fortuna.Beacon `json:"beacon"`
		} `json:"input"`
		Expected struct {
			Commitment    string   `json:"commitment"`
			Tickets       []string `json:"tickets"`
			TicketsHash   string   `json:"tickets_hash"`
			Message       string   `json:"message"`
			Digest        string   `json:"digest"`
			FinalDigest   string   `json:"final_digest"`
			Attempts      int      `json:"attempts"`
			Index         int      `json:"index"`
			WinningTicket string   `json:"winning_ticket"`
		} `json:"expected"`
		Receipt fortuna.Receipt `json:"receipt"`
	} `json:"draws"`
	InvalidDraws []struct {
		Name  string `json:"name"`
		Input struct {
			SubjectID string         `json:"subject_id"`
			Seed      string         `json:"seed"`
			Tickets   []string       `json:"tickets"`
			ClosedAt  string         `json:"closed_at"`
			Beacon    fortuna.Beacon `json:"beacon"`
		} `json:"input"`
		Error string `json:"error"`
	} `json:"invalid_draws"`
	PickIndex []struct {
		Name        string `json:"name"`
		Digest      string `json:"digest"`
		N           string `json:"n"`
		Index       string `json:"index"`
		FinalDigest string `json:"final_digest"`
		Attempts    int    `json:"attempts"`
	} `json:"pick_index"`
	Rounds []struct {
		ClosedAt string `json:"closed_at"`
		Round    uint64 `json:"round"`
		Error    string `json:"error"`
	} `json:"expected_rounds"`
	Receipts []struct {
		Name          string          `json:"name"`
		Receipt       fortuna.Receipt `json:"receipt"`
		Error         string          `json:"error"`
		WinningTicket string          `json:"winning_ticket"`
	} `json:"receipts"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile("../vectors/fortuna-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestDraws(t *testing.T) {
	for _, vector := range loadVectors(t).Draws {
		t.Run(vector.Name, func(t *testing.T) {
			seed, _ := hex.DecodeString(vector.Input.Seed)
			closedAt, err := fortuna.ParseClosedAt(vector.Input.ClosedAt)
			if err != nil {
				t.Fatal(err)
			}
			input := fortuna.Input{SubjectID: vector.Input.SubjectID, Seed: seed, Tickets: vector.Input.Tickets, ClosedAt: closedAt, Beacon: vector.Input.Beacon}
			result, err := fortuna.Draw(input)
			if err != nil {
				t.Fatal(err)
			}
			want := vector.Expected
			check(t, "commitment", result.Commitment, want.Commitment)
			check(t, "tickets_hash", result.TicketsHash, want.TicketsHash)
			check(t, "message", result.Message, want.Message)
			check(t, "digest", result.Digest, want.Digest)
			check(t, "final_digest", result.FinalDigest, want.FinalDigest)
			check(t, "attempts", result.Attempts, want.Attempts)
			check(t, "index", result.Index, want.Index)
			check(t, "winning_ticket", result.WinningTicket, want.WinningTicket)
			check(t, "tickets", len(result.Tickets), len(want.Tickets))
			for i := range want.Tickets {
				check(t, "ticket", result.Tickets[i], want.Tickets[i])
			}
			if _, err := fortuna.VerifyReceipt(vector.Receipt); err != nil {
				t.Fatalf("receipt does not verify: %v", err)
			}
		})
	}
}

func TestInvalidDraws(t *testing.T) {
	for _, vector := range loadVectors(t).InvalidDraws {
		t.Run(vector.Name, func(t *testing.T) {
			seed, _ := hex.DecodeString(vector.Input.Seed)
			closedAt, err := fortuna.ParseClosedAt(vector.Input.ClosedAt)
			if err != nil {
				t.Fatal(err)
			}
			_, err = fortuna.Draw(fortuna.Input{SubjectID: vector.Input.SubjectID, Seed: seed, Tickets: vector.Input.Tickets, ClosedAt: closedAt, Beacon: vector.Input.Beacon})
			check(t, "error", string(fortuna.CodeOf(err)), vector.Error)
		})
	}
}

func TestPickIndex(t *testing.T) {
	for _, vector := range loadVectors(t).PickIndex {
		t.Run(vector.Name, func(t *testing.T) {
			digest, _ := hex.DecodeString(vector.Digest)
			n, _ := strconv.ParseUint(vector.N, 10, 64)
			index, final, attempts, err := fortuna.PickIndex(digest, n)
			if err != nil {
				t.Fatal(err)
			}
			check(t, "index", strconv.FormatUint(index, 10), vector.Index)
			check(t, "final_digest", hex.EncodeToString(final), vector.FinalDigest)
			check(t, "attempts", attempts, vector.Attempts)
		})
	}
}

func TestExpectedRounds(t *testing.T) {
	for _, vector := range loadVectors(t).Rounds {
		t.Run(vector.ClosedAt, func(t *testing.T) {
			closedAt, err := fortuna.ParseClosedAt(vector.ClosedAt)
			if err != nil {
				t.Fatal(err)
			}
			round, err := fortuna.ExpectedRound(fortuna.Quicknet, closedAt)
			if vector.Error != "" {
				check(t, "error", string(fortuna.CodeOf(err)), vector.Error)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			check(t, "round", round, vector.Round)
			if !fortuna.RoundTime(fortuna.Quicknet, round).After(closedAt) {
				t.Fatalf("round %d is not published after %s", round, vector.ClosedAt)
			}
		})
	}
}

func TestReceipts(t *testing.T) {
	for _, vector := range loadVectors(t).Receipts {
		t.Run(vector.Name, func(t *testing.T) {
			result, err := fortuna.VerifyReceipt(vector.Receipt)
			if vector.Error != "" {
				check(t, "error", string(fortuna.CodeOf(err)), vector.Error)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			check(t, "winning_ticket", result.WinningTicket, vector.WinningTicket)
		})
	}
}

// The draw is uniform: over many seeds, every ticket should win about equally often.
func TestDistributionIsUniform(t *testing.T) {
	const tickets, draws = 7, 70000
	counts := make([]int, tickets)
	for i := 0; i < draws; i++ {
		digest := sha256.Sum256([]byte(strconv.Itoa(i)))
		index, _, _, err := fortuna.PickIndex(digest[:], tickets)
		if err != nil {
			t.Fatal(err)
		}
		counts[index]++
	}
	for i, count := range counts {
		if count < draws/tickets*90/100 || count > draws/tickets*110/100 {
			t.Fatalf("ticket %d won %d times out of %d, expected about %d: %v", i, count, draws, draws/tickets, counts)
		}
	}
}

func check[T comparable](t *testing.T, field string, got, want T) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %v, want %v", field, got, want)
	}
}
