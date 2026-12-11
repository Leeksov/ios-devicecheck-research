# iOS DeviceCheck internals

A reverse-engineering study of Apple's DeviceCheck (`DCDevice`, internally "TwoBit"): how the opaque device token is built, what is inside it, where the device identity comes from, how the Secure Enclave is involved, and what Apple's server does with it.

The work covers iOS 17.2.1 (21C66), iOS 26.0.1 (23A355) and iOS 27.3 beta 2 (24C5049f). Static analysis was done in IDA on binaries pulled from devices and IPSWs; every structural claim marked as dynamic was checked on a live device with Frida or with a normally signed test app.

App Attest (`DCAppAttestService`) shares the daemon but is a separate mechanism and is out of scope.

## Key results

- **Token format.** A DeviceCheck token is an ECIES envelope: ephemeral P-256 key generated in AppleKeyStore, ECDH with a hard-coded Apple public key, HKDF-SHA256, AES-256-GCM. The plaintext carries the device's Basic Attestation (BAA) certificate chain, a server-synchronised timestamp and the caller's `TeamID.BundleID`. There is no signature by the device key. Format is identical on iOS 17.2.1 and 26.0.1; 27.3 beta 2 keeps the same hard-coded key. [Details](docs/02-token-format.md)
- **Device identity.** The BAA leaf certificate carries UDID, ECID, IMEI/MEID, serial number, Wi-Fi and Bluetooth MAC and Secure Element ID in Apple extension `1.2.840.113635.100.10.1`. It is issued by `humb.apple.com/humbug/baa`, cached in the keychain and reused for months. [Details](docs/03-baa-identity.md), [issuance](docs/04-baa-issuance.md)
- **Secure Enclave path.** All key operations go through one AppleKeyStore user-client selector carrying a DER dictionary, which the kernel forwards to the SEP `sks` endpoint as SKS command 34. The device BAA key never leaves the SEP unwrapped. [Details](docs/06-sep.md)
- **Server behaviour.** Tokens are reusable, the two bits are stored per device (not per certificate) and per environment. [Details](docs/07-apple-server.md)
- **CVE-2026-84612.** Until iOS 26.7 / 27, `devicecheckd` exported a private XPC method that let any sandboxed app obtain the device's persistent hardware identifiers and an ECDSA signing oracle backed by the Apple-certified device key. We found it independently; Apple had already fixed it. This repository includes a proof of concept. [Details](docs/09-cve-2026-84612.md)

## Architecture

```mermaid
flowchart LR
    subgraph App["Third-party app"]
        DC["DCDevice.generateToken"]
    end
    subgraph D["devicecheckd (user mobile)"]
        CH["DCClientHandler"]
        CG["DCCertificateGenerator"]
    end
    subgraph ID["DeviceIdentity / CryptoTokenKit"]
        DI["DeviceIdentityIssueClientCertificate"]
        CTK["ctkd (SEP keys)"]
    end
    MA["mobileactivationd"]
    AKS["AppleSEPKeyStore (kernel)"]
    SEP["Secure Enclave"]
    HB["humb.apple.com/humbug/baa"]
    DCAPI["api.devicecheck.apple.com"]
    BE["Developer backend"]

    DC -- "XPC com.apple.devicecheckd" --> CH --> CG
    CG -- "cert chain + server date" --> DI
    DI -- "keychain cache 2bit-identity" --> DI
    DI -- "issue if expired" --> MA --> HB
    DI --> CTK --> AKS
    CG -- "ephemeral ECDH" --> AKS --> SEP
    CG -- "opaque token" --> DC
    DC -. "token" .-> BE -- "JWT + token" --> DCAPI
```

## Documents

| # | Topic |
|---|---|
| 01 | [Client and daemon](docs/01-architecture.md) |
| 02 | [Token format and cryptography](docs/02-token-format.md) |
| 03 | [BAA identity: options, caching, time, identifier extension](docs/03-baa-identity.md) |
| 04 | [Certificate issuance: humbug/baa request and response](docs/04-baa-issuance.md) |
| 05 | [Apple server key: MobileAsset, fallback, key rotation in 27.x](docs/05-server-key.md) |
| 06 | [Secure Enclave: AppleKeyStore protocol and SKS command path](docs/06-sep.md) |
| 07 | [Apple DeviceCheck server observations](docs/07-apple-server.md) |
| 08 | [Version differences 17.2.1 → 26.0.1 → 27.3 beta 2](docs/08-version-diff.md) |
| 09 | [CVE-2026-84612 and proof of concept](docs/09-cve-2026-84612.md) |

## Repository layout

```
docs/           write-up
poc/DCProbe/    test app: token breakdown + CVE-2026-84612 PoC with on-device decoding
tools/frida/    Frida agents (token capture, IOKit/SEP tracing, BAA issuance capture)
tools/python/   offline token decryption, DER/identifier decoders, DeviceCheck API client
```

## Method and limits

- Devices: iPhone 15 Pro Max (A17 Pro) on 17.2.1 and iPhone 11 Pro Max (A13) on 26.0.1, both jailbroken. iOS 27.3 beta 2 was analysed from the IPSW (iPhone17,1).
- The PoC app was run without injection, as a normally signed app in the standard sandbox.
- sepOS is encrypted with the device GID key on A13/A17, so SEP-internal behaviour is described only from the request/response boundary.
- Apple's server-side processing is observed as a black box using tokens from our own app and our own developer team only.

## Credits

- [andrd3v/dcdev](https://github.com/andrd3v/dcdev): earlier write-up of the DeviceCheck call chain and the hard-coded server key, used as the starting point. Some of its offsets are corrected in [02](docs/02-token-format.md).
- CVE-2026-84612 is credited by Apple to N.M.Praveen Nawarathne and James Gill.

## Disclaimer

For research and education. The vulnerability described here is fixed in iOS/iPadOS 26.7 and 27. Do not use the PoC against devices you do not own.

## License

MIT
