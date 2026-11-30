# fortuna (Go)

Go reference implementation of [fortuna-v1](../SPEC.md). Standard library only.

```sh
go get github.com/charmmtech/fortuna-sdk/go
```

```go
import fortuna "github.com/charmmtech/fortuna-sdk/go"

result, err := fortuna.VerifyReceipt(receipt)
if err != nil {
	fmt.Println("invalid:", fortuna.CodeOf(err))
}
fmt.Println("winning ticket:", result.WinningTicket)
```

Operators run draws with `fortuna.Draw` and publish `fortuna.NewReceipt(input, result)`.
