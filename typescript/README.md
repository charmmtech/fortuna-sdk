# @charmmtech/fortuna

Verify [fortuna-v1](https://github.com/charmmtech/fortuna-sdk/blob/main/SPEC.md) draws in the browser, Node or React Native.

```sh
npm install @charmmtech/fortuna
```

```ts
import { verifyReceipt, FortunaError } from "@charmmtech/fortuna";

try {
  const result = verifyReceipt(receipt);
  console.log("winning ticket:", result.winningTicket);
} catch (error) {
  if (error instanceof FortunaError) console.log("invalid:", error.code);
}
```

This checks everything except the beacon's BLS signature; use the `fortuna` CLI with `--online` for that.
