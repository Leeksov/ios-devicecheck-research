# Python tools

`pip install cryptography pyjwt`

| Script | Input | Output |
|---|---|---|
| `parse_token.py <capture.jsonl>` | output of `capture_token.py` | decrypts the token with the captured HKDF ikm, prints layout, timestamp, appID, certificates |
| `der_dump.py <trace.jsonl> [selector]` | output of `trace_iokit.py` | decoded AppleKeyStore DER requests and replies |
| `dump_ucrt.py <baa.jsonl>` | output of `trigger.py … baa` | decoded `1.2.840.113635.100.10.1` identifiers |
| `verify_baa.py <baa.jsonl>` | output of `trigger.py … baa` | verifies the returned signature against the leaf key |
| `dc_server.py` | DeviceCheck `.p8`, key ID, team ID, token | `validate`, `query`, `update` against Apple's API |
