# charmmtech-fortuna

Verify [fortuna-v1](https://github.com/charmmtech/fortuna-sdk/blob/main/SPEC.md) draws. Standard library only.

```sh
pip install charmmtech-fortuna
```

```python
import json
import charmmtech_fortuna as fortuna

receipt = json.load(open("receipt.json"))
try:
    print("winning ticket:", fortuna.verify_receipt(receipt).winning_ticket)
except fortuna.FortunaError as error:
    print("invalid:", error.code)
```

This checks everything except the beacon's BLS signature; use the `fortuna` CLI with `--online` for that.
