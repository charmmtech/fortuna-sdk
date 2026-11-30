// Command fortuna verifies fortuna-v1 draw receipts.
//
//	fortuna verify receipt.json            check the draw offline
//	fortuna verify --online receipt.json   also fetch the beacon round from drand
//	fortuna round 2026-11-30T10:00:00Z     which beacon round a close time requires
//	fortuna commitment <seed-hex>          SHA-256 commitment of a seed
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/charmmtech/fortuna-sdk/cli/beacon"
	fortuna "github.com/charmmtech/fortuna-sdk/go"
)

const usage = `fortuna verifies fortuna-v1 draw receipts.

Usage:
  fortuna verify [--online] [--endpoint URL] [--json] <receipt.json | ->
  fortuna round <closed_at>          e.g. fortuna round 2026-11-30T10:00:00Z
  fortuna commitment <seed-hex>
  fortuna version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "verify":
		err = runVerify(os.Args[2:], os.Stdout)
	case "round":
		err = runRound(os.Args[2:], os.Stdout)
	case "commitment":
		err = runCommitment(os.Args[2:], os.Stdout)
	case "version":
		fmt.Println(fortuna.Version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fortuna:", err)
		os.Exit(1)
	}
}

type check struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

type report struct {
	Valid         bool    `json:"valid"`
	SubjectID     string  `json:"subject_id"`
	WinningTicket string  `json:"winning_ticket,omitempty"`
	Index         int     `json:"index"`
	Tickets       int     `json:"tickets"`
	Checks        []check `json:"checks"`
}

func runVerify(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	online := flags.Bool("online", false, "fetch the beacon round from drand and compare it")
	endpoint := flags.String("endpoint", beacon.Endpoints[0], "drand HTTP relay used with --online")
	asJSON := flags.Bool("json", false, "print the result as JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 {
		return errors.New("verify needs one receipt file (or - for stdin)")
	}

	receipt, err := readReceipt(flags.Arg(0))
	if err != nil {
		return err
	}

	r := report{SubjectID: receipt.SubjectID, Tickets: len(receipt.Tickets), Valid: true}
	add := func(name string, err error, detail string) {
		c := check{Name: name, Passed: err == nil, Detail: detail}
		if err != nil {
			c.Detail = err.Error()
			r.Valid = false
		}
		r.Checks = append(r.Checks, c)
	}

	result, err := fortuna.VerifyReceipt(receipt)
	add("draw recomputes to the published winner", err, "commitment, ticket list, round rule and winner all match")
	if err == nil {
		r.WinningTicket, r.Index = result.WinningTicket, result.Index
	}

	add("beacon signature is valid for the round", beacon.VerifySignature(receipt.Beacon),
		fmt.Sprintf("BLS signature checked against the %s public key", receipt.Beacon.Network))

	if *online {
		network := fortuna.Networks[receipt.Beacon.Network]
		fetched, fetchErr := beacon.Fetch(context.Background(), *endpoint, network, receipt.Beacon.Round)
		if fetchErr == nil && (fetched.Randomness != receipt.Beacon.Randomness || fetched.Signature != receipt.Beacon.Signature) {
			fetchErr = fmt.Errorf("drand published different values for round %d", receipt.Beacon.Round)
		}
		add("beacon matches drand", fetchErr, "round fetched from "+*endpoint)
	}

	if *asJSON {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(r); err != nil {
			return err
		}
	} else {
		printReport(out, r)
	}
	if !r.Valid {
		return errors.New("receipt is NOT valid")
	}
	return nil
}

func printReport(out io.Writer, r report) {
	fmt.Fprintf(out, "fortuna-v1 receipt for %s (%d tickets)\n\n", r.SubjectID, r.Tickets)
	for _, c := range r.Checks {
		mark := "✓"
		if !c.Passed {
			mark = "✗"
		}
		fmt.Fprintf(out, "  %s %s\n      %s\n", mark, c.Name, c.Detail)
	}
	if r.Valid {
		fmt.Fprintf(out, "\nValid. Winning ticket: %s (index %d)\n", r.WinningTicket, r.Index)
	}
}

func runRound(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("round needs a closed_at such as 2026-11-30T10:00:00Z")
	}
	closedAt, err := fortuna.ParseClosedAt(args[0])
	if err != nil {
		return err
	}
	round, err := fortuna.ExpectedRound(fortuna.Quicknet, closedAt)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "round %d of %s, published at %s\n", round, fortuna.Quicknet.Name,
		fortuna.RoundTime(fortuna.Quicknet, round).Format(fortuna.ClosedAtLayout))
	return nil
}

func runCommitment(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("commitment needs a 64-character hex seed")
	}
	seed, err := hex.DecodeString(args[0])
	if err != nil {
		return fmt.Errorf("seed must be hex: %w", err)
	}
	commitment, err := fortuna.Commitment(seed)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, commitment)
	return nil
}

func readReceipt(path string) (fortuna.Receipt, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return fortuna.Receipt{}, err
	}
	var receipt fortuna.Receipt
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		return fortuna.Receipt{}, fmt.Errorf("not a fortuna receipt: %w", err)
	}
	return receipt, nil
}
