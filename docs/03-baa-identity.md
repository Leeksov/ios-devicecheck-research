# 03. BAA identity

The certificate chain inside the token is the device's Basic Attestation Authority (BAA) identity, obtained through `DeviceIdentity.framework`.

## Request options

`-[DCCertificateGenerator _generateCertificateChainWithCompletion:]` calls `DeviceIdentityIssueClientCertificateWithCompletion(NULL, +[DCCryptoUtilities identityCertificateOptions], cb)`.

| Option | Value |
|---|---|
| `kMAOptionsBAAValidity` | `arc4random_uniform(263521) + 262080` s, i.e. 3.0–6.1 days. Not honoured by the server (below) |
| `kMAOptionsBAAKeychainLabel` | `2bit-identity` |
| `kMAOptionsBAAKeychainAccessGroup` | `2bit-identity` |
| `kMAOptionsBAAIgnoreExistingKeychainItems` | `false` (true only on internal builds with defaults `com.apple.DeviceCheck` / `DCIgnoreExistingKeychainItems`) |
| `kMAOptionsBAAOIDSToInclude` | `[1.2.840.113635.100.10.1]` (device identifiers) |
| `kMAOptionsBAASCRTAttestation` | `!DeviceIdentityUCRTAttestationSupported()`; that function returns 1 on iOS, so always `false` |
| `kMAOptionsBAAReturnReferenceDate` | `true`: the callback receives a third element, the server date |

The callback receives `[SecCertificate leaf, SecCertificate SubCA1, NSDate?]`. Each certificate is PEM-encoded and joined with `"\n"`.

## Keychain cache

Items are stored in access group `2bit-identity` under names derived from the label: `<label>-rk`, `-leaf`, `-intermediate`, `-combined`, `-monotonic-clock`, `-server-timestamp`, `-rtc-reset-count`, each with a `-ucrt` or `-scrt` suffix.

A cached certificate is returned when all of these hold:

```mermaid
flowchart TD
    Q["DeviceIdentityIssueClientCertificate(opts)"] --> C{"keychain items for label<br/>2bit-identity present?"}
    C -->|no| ISS["issue via mobileactivationd → humbug/baa"]
    C -->|yes| R1{"ref key valid in SEP?"}
    R1 -->|no| ISS
    R1 -->|yes| R2{"leaf key == BIK key?"}
    R2 -->|no| ISS
    R2 -->|yes| R3{"RTC reset count unchanged?"}
    R3 -->|no| ISS
    R3 -->|yes| R4{"elapsed < 90% of validity?"}
    R4 -->|no| ISS
    R4 -->|yes| OUT["return cached leaf + Sub CA1 + synced date"]
    ISS --> ST["store RK, certs, server Date, monotonic clock, RTC count"] --> OUT
```


- the reference key is still valid in the SEP;
- the leaf public key matches the BIK public key;
- the RTC reset count has not changed;
- `now − notBefore < 0.9 × (notAfter − notBefore)`.

Otherwise a new certificate is issued ([04](04-baa-issuance.md)).

## Time

The timestamp in the token is not the device clock. DeviceIdentity stores the HTTP `Date` of the issuance response together with the monotonic clock at that moment, and returns

```
syncedDate = storedServerTimestamp + (monotonicNow − storedMonotonic)
```

It falls back to `[NSDate date]` in recovery or when the stored values are missing. `devicecheckd` logs which one it used (`Using synced timestamp` / `Using device timestamp`).

## Observed validity

| Device | notBefore → notAfter | Span |
|---|---|---|
| A17 Pro, 17.2.1 (cached) | 2026-05-28 → 2027-01-15 | ~232 days |
| A13, 26.0.1 (cached) | 2026-08-22 → 2027-08-06 | ~349 days |
| A17 Pro, 17.2.1 (forced fresh issuance) | server `Date` − 24 h → +214.6 days | ~215 days |

`notBefore` is exactly 24 hours before the server's `Date` header. The requested 3–6 day validity is ignored.

## Chain

```
Basic Attestation User Root CA
└── Basic Attestation User Sub CA1          (2017-04-20 → 2032-03-22)
    └── OU=BAA Certification, CN=<64 hex>   (P-256, ECDSA-SHA256,
                                             KU digitalSignature|contentCommitment|keyEncipherment|dataEncipherment)
```

## Identifier extension `1.2.840.113635.100.10.1`

```
OCTET STRING {
  SET {
    [PRIVATE <fourcc>] SEQUENCE { IA5String fourcc, INTEGER | OCTET STRING value }
    ...
  }
}
```

| fourcc | Type | Meaning | A17 Pro | A13 |
|---|---|---|:-:|:-:|
| `CHIP` | INTEGER | chip ID (`0x8130`, `0x8030`) | ✓ | ✓ |
| `ECID` | INTEGER | unique chip ID | ✓ | ✓ |
| `BORD` | INTEGER | board ID | ✓ | |
| `bmac` | OCTET | Bluetooth MAC | ✓ | ✓ |
| `wmac` | OCTET | Wi-Fi MAC | ✓ | ✓ |
| `imei` | OCTET | IMEI | ✓ | ✓ |
| `meid` | OCTET | MEID | | ✓ |
| `srnm` | OCTET | serial number | ✓ | ✓ |
| `udid` | OCTET | UDID | ✓ | ✓ |
| `seid` | OCTET | Secure Element ID | ✓ | ✓ |

Decoder: [tools/python/dump_ucrt.py](../tools/python/dump_ucrt.py).

## UCRT and SCRT

`create_baa_info` (in DeviceIdentity and mobileactivationd) supports two attestation modes:

| | UCRT (used by DeviceCheck) | SCRT (VMs only) |
|---|---|---|
| Requires | `Library/ucrt/ucrt.pem` from activation | — |
| System keys | SIK (`security_copy_system_key(0)`, P-384) and UIK (`(2)`, P-256) | SIK |
| Reference key attested by | UIK (attestation type 2) | SIK (type 0) |
| Extra request field | `UIKPub` | — |
| Verification root | `BAAUCRTRootCA.pem` | `BAASCRTRootCA.pem` |

Roots live in `/System/Library/PrivateFrameworks/MobileActivation.framework/Support/Certificates/` (plus QA, VM and MFi variants). mobileactivationd requires `ActivationState == "Activated"`; a missing or mismatched UCRT schedules an out-of-band repair (`com.apple.mobileactivationd.UCRT.OOB`), which is unavailable without an HSA2 iCloud account.
