# charmmtech_fortuna

Verify [fortuna-v1](https://github.com/charmmtech/fortuna-sdk/blob/main/SPEC.md) draws on device, in Flutter or Dart.

```yaml
dependencies:
  charmmtech_fortuna: ^0.1.0
```

```dart
import 'package:charmmtech_fortuna/charmmtech_fortuna.dart';

try {
  final result = verifyReceipt(Receipt.fromJson(receiptJson));
  print('winning ticket: ${result.winningTicket}');
} on FortunaException catch (error) {
  print('invalid: ${error.code}');
}
```

This checks everything except the beacon's BLS signature; use the `fortuna` CLI with `--online` for that.
