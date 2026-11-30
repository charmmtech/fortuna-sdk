package beacon_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/charmmtech/fortuna-sdk/cli/beacon"
	fortuna "github.com/charmmtech/fortuna-sdk/go"
)

func storedBeacons(t *testing.T) []fortuna.Beacon {
	t.Helper()
	data, err := os.ReadFile("../../vectors/beacons.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Beacons []fortuna.Beacon `json:"beacons"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	for i := range file.Beacons {
		file.Beacons[i].Network = fortuna.Quicknet.Name
		file.Beacons[i].ChainHash = fortuna.Quicknet.ChainHash
	}
	return file.Beacons
}

func TestVerifySignatureAcceptsRealRounds(t *testing.T) {
	for _, b := range storedBeacons(t) {
		if err := beacon.VerifySignature(b); err != nil {
			t.Fatalf("round %d: %v", b.Round, err)
		}
	}
}

func TestVerifySignatureRejectsWrongRound(t *testing.T) {
	b := storedBeacons(t)[0]
	b.Round++ // the signature is for a different round
	if err := beacon.VerifySignature(b); err == nil || !strings.Contains(err.Error(), "not valid") {
		t.Fatalf("expected an invalid signature, got %v", err)
	}
}
