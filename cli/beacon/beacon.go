// Package beacon verifies drand beacon rounds: the BLS signature (offline, against the
// network's public key) and, optionally, by fetching the round from the drand HTTP API.
//
// It is separate from the core fortuna package so that recomputing a draw needs nothing but
// the Go standard library.
package beacon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	fortuna "github.com/charmmtech/fortuna-sdk/go"
	bls12381 "github.com/drand/kyber-bls12381"
	signbls "github.com/drand/kyber/sign/bls"
)

// quicknetDST is the hash-to-curve domain separation tag of drand's bls-unchained-g1-rfc9380 scheme.
var quicknetDST = []byte("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_")

// VerifySignature checks the beacon's BLS signature against the network's public key.
// For unchained schemes the signed message is SHA-256 of the round as an 8-byte big-endian integer.
func VerifySignature(b fortuna.Beacon) error {
	network, err := fortuna.CheckBeacon(b)
	if err != nil {
		return err
	}
	if network.Scheme != "bls-unchained-g1-rfc9380" {
		return fmt.Errorf("unsupported scheme %q", network.Scheme)
	}
	publicKey, err := hex.DecodeString(network.PublicKey)
	if err != nil {
		return err
	}
	signature, err := hex.DecodeString(b.Signature)
	if err != nil {
		return err
	}

	suite := bls12381.NewBLS12381SuiteWithDST(quicknetDST, nil)
	point := suite.G2().Point()
	if err := point.UnmarshalBinary(publicKey); err != nil {
		return fmt.Errorf("invalid network public key: %w", err)
	}

	var round [8]byte
	binary.BigEndian.PutUint64(round[:], b.Round)
	message := sha256.Sum256(round[:])

	if err := signbls.NewSchemeOnG1(suite).Verify(point, message[:], signature); err != nil {
		return fmt.Errorf("beacon signature is not valid for round %d: %w", b.Round, err)
	}
	return nil
}

// Endpoints are public drand HTTP relays. Any of them can be used to cross-check a round.
var Endpoints = []string{"https://api.drand.sh", "https://api2.drand.sh", "https://drand.cloudflare.com"}

// Fetch downloads a round from a drand HTTP relay.
func Fetch(ctx context.Context, endpoint string, network fortuna.Network, round uint64) (fortuna.Beacon, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	url := fmt.Sprintf("%s/%s/public/%d", endpoint, network.ChainHash, round)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fortuna.Beacon{}, err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return fortuna.Beacon{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fortuna.Beacon{}, fmt.Errorf("%s returned %s", url, response.Status)
	}

	var body struct {
		Round      uint64 `json:"round"`
		Randomness string `json:"randomness"`
		Signature  string `json:"signature"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return fortuna.Beacon{}, err
	}
	if body.Round != round {
		return fortuna.Beacon{}, fmt.Errorf("%s returned round %d, asked for %d", url, body.Round, round)
	}
	return fortuna.Beacon{
		Network: network.Name, ChainHash: network.ChainHash,
		Round: body.Round, Randomness: body.Randomness, Signature: body.Signature,
	}, nil
}
