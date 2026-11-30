# fortuna CLI

Verify a fortuna-v1 draw receipt, including the drand beacon's BLS signature.

```sh
go install github.com/charmmtech/fortuna-sdk/cli/fortuna@latest

fortuna verify receipt.json            # offline: recompute + BLS signature
fortuna verify --online receipt.json   # also compare the round with drand's servers
fortuna verify --json receipt.json     # machine-readable result
fortuna round 2026-11-30T10:00:00Z     # which beacon round a close time requires
fortuna commitment <seed-hex>          # SHA-256 commitment of a seed
```

The `beacon` package can also be imported to check signatures from Go code.
