# charmmtech-fortuna

Verify [fortuna-v1](https://github.com/charmmtech/fortuna-sdk/blob/main/SPEC.md) draws.

```toml
[dependencies]
charmmtech-fortuna = "0.1"
serde_json = "1"
```

```rust
let receipt: charmmtech_fortuna::Receipt = serde_json::from_str(&json)?;
match charmmtech_fortuna::verify_receipt(&receipt) {
    Ok(result) => println!("winning ticket: {}", result.winning_ticket),
    Err(error) => println!("invalid: {}", error.code.as_str()),
}
```

This checks everything except the beacon's BLS signature; use the `fortuna` CLI with `--online` for that.
