# 07. Apple DeviceCheck server

Black-box observations of `api[.development].devicecheck.apple.com` using only tokens produced by our own app under our own team ([tools/python/dc_server.py](../tools/python/dc_server.py)). Requests carry an ES256 JWT (`kid` = DeviceCheck key ID, `iss` = Team ID, `iat`) and the body `{device_token, transaction_id, timestamp(ms)[, bit0, bit1]}`.

## Results

```mermaid
flowchart LR
    T1["token: device X, BAA key 1"] --> DEV["Apple: device identity<br/>from leaf identifiers"]
    T2["token: device X, BAA key 2"] --> DEV
    DEV --> S1[("bits[X, team]<br/>development")]
    DEV --> S2[("bits[X, team]<br/>production")]
```


| Experiment | Result |
|---|---|
| `validate_device_token`, fresh token, production and development | 200 / 200 |
| same token sent twice more | 200, 200: tokens are not single-use |
| token ~16 minutes old | 200 |
| valid tokens from apps of other teams | 400 `Missing or badly formatted authorization token` |
| `query_two_bits` before any update | 200 `Failed to find bit state` |
| `update_two_bits` bit0=1 bit1=0 (development), then query (development) | `{"bit0":true,"bit1":false,"last_update_time":"2026-12"}` |
| query in production after the development update | `Failed to find bit state` |
| query (development) with a token carrying a different BAA key and leaf from the same device | same bits as above |

Conclusions:

- Bit state is keyed by device and team, not by the BAA certificate or key. A reissued certificate does not reset it, which fits the identifiers in the leaf extension being the device key on Apple's side.
- Development and production keep separate bit stores.
- `last_update_time` has month granularity.
- A token's age was not limited within the tested window.

## Error responses

| Response | Cause observed |
|---|---|
| `401 Unable to verify authorization token` | the JWT `kid` does not belong to the team in `iss` |
| `400 Missing or incorrectly formatted device token payload` | JWT accepted, `device_token` malformed |
| `400 Missing or badly formatted authorization token` | JWT accepted, token decrypts, but its team does not match the key's team; also seen for ~10 minutes after creating a new DeviceCheck key and before an explicit App ID existed for the bundle |

The third message is easy to misread as a JWT problem.
