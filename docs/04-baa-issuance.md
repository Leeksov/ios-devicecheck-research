# 04. Certificate issuance: humbug/baa

When the cache cannot be used, DeviceIdentity builds a request and `mobileactivationd` sends it. Both were observed live on 17.2.1 by forcing a fresh issuance under a separate keychain label, so the real `2bit-identity` cache was left untouched ([tools/frida/agent_issue.js](../tools/frida/agent_issue.js), [agent_mad.js](../tools/frida/agent_mad.js)).

```mermaid
sequenceDiagram
    participant DI as DeviceIdentity (in devicecheckd)
    participant CTK as ctkd
    participant SEP
    participant MA as mobileactivationd
    participant H as humb.apple.com

    DI->>CTK: create reference key (RK)
    CTK->>SEP: oc
    DI->>CTK: SIK / UIK public keys
    CTK->>SEP: oskgp ×2
    DI->>CTK: attest RK with UIK
    CTK->>SEP: oska → RKCertification
    DI->>CTK: sign SHA-256(RKProperties) with RK
    CTK->>SEP: osgn → RKPropertiesSignature
    DI->>MA: issueClientCertificateWithReferenceKey:options:
    MA->>H: POST /humbug/baa (XML plist)
    H-->>MA: 200, Date, 2 × PEM
    MA->>MA: evaluateBAATrustWithCerts(root by cert type)
    MA-->>DI: {RKCertification: [leaf, SubCA1], ServerResponseCode, ServerResponseDate}
    DI->>DI: store RK, certs, server date, monotonic clock, RTC count
```

## Request

```
POST https://humb.apple.com/humbug/baa
User-Agent: iOS Device Activator (MobileActivation-898.60.6) - <process name>
Content-Type: application/xml
x-jmet-deviceid: <UDID>
Body: XML property list
```

`x-jmet-deviceid` is added by mobileactivationd. The URL can be overridden with defaults `com.apple.mobileactivationd` / `BAAOverrideURL`. Other certificate types append ` (DCRT)` or ` (SDCRT)` to the user agent.

| Body key | Content |
|---|---|
| `RKProperties` | XML plist as bytes: `AppID` (requesting process, e.g. `com.apple.devicecheckd`), `UniqueChipID`, `ChipID`, `BoardId`, `SecurityDomain`, `SerialNumber`, `OsBuildVersion`, `Validity`, `CertType` (0 BAA, 1 DCRT, 2 SDCRT), `CACert`, `OIDSToInclude`, `scrtAttestation`, `RKCertificationPub` (P-256), `SIKPub` (P-384, 97 B), `UIKPub` (P-256, UCRT only) |
| `RKPropertiesSignature` | ECDSA-SHA256 over the `RKProperties` bytes with the new RK (verified with `RKCertificationPub`) |
| `RKCertification` | SEP attestation of the RK, encrypted to Apple ([06](06-sep.md#rkcertification)) |

The request assembled by `DeviceIdentityCreateClientCertificateRequest` inside devicecheckd is ~3.8 KB; the one actually sent is ~9.8 KB because mobileactivationd adds its own fields. Optional fields seen in code: `LocalPolicy`, `Image4Manifest`, `FWImage4Manifest`, `Cryptex1Image4Manifest`, `DirectAttestationCertificate`, `VMHostIdentityCertificate`, MFi fields; proxy options `UseCellularBootstrapProxy`, `UseCellularOTAProxy`, `SOCKSProxyHost/Port`, `UseReverseProxy`.

## Response

Observed:

```
HTTP/1.1 200
Server: Apple
Content-Type: text/html
Content-Encoding: gzip
HUMBUG_XHEADER_STATUS: 0
Date: Fri, 11 Dec 2026 07:27:47 GMT
X-Responding-Instance: <uuid>
Strict-Transport-Security: max-age=31536000; includeSubdomains

-----BEGIN CERTIFICATE-----   (leaf)
-----BEGIN CERTIFICATE-----   (Basic Attestation User Sub CA1)
```

- The body must decode to exactly two PEM certificates (`lockcrypto_decode_pems`).
- `Date` is parsed with `dateFromServerString:` and becomes `ServerResponseDate`, the base of the token timestamp.
- Errors are reported as `Server error: %ld (%@) // %@ (%@)` from the HTTP status and `HUMBUG_XHEADER_STATUS`; a special case is the body `29:ECC signature verification failed: signature incorrect.`
- The chain is checked against a root chosen by certificate type and attestation mode, with QA roots when `UseQACertificates` is set.
