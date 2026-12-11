# 02. Token format and cryptography

Source: `-[DCCertificateGenerator _encryptData:serverSyncedDate:error:]` (17.2.1; `encryptData:serverSyncedDate:error:` on 26.x). Verified byte for byte: tokens captured on 17.2.1 and 26.0.1 were decrypted offline with the HKDF output observed in `devicecheckd` ([tools/python/parse_token.py](../tools/python/parse_token.py)).

## Construction

```mermaid
flowchart TB
    A["aks_ref_key_create(keybag, class 11, type 4)<br/>ephemeral P-256 in AppleKeyStore"] --> B["aks_ref_key_compute_key(ref, ServerPub)<br/>ECDH in SEP → DER OCTET STRING(32)"]
    B --> C["shared = out[2:]  (skip DER 04 20)"]
    C --> D["cchkdf(SHA-256, ikm=shared, salt=∅, info=∅, L=44)"]
    D --> E["key = okm[0:32]<br/>iv = okm[32:44]"]
    E --> F["ccgcm_one_shot(AES-256, key, iv, aad=∅, plaintext)<br/>→ ciphertext ‖ tag(16)"]
```

ServerPub is the 65-byte uncompressed P-256 key embedded in `DeviceCheckInternal` (see [05](05-server-key.md)):

```
0450d934fa67bcf6f2dfbf96629e0a7238e9205d75f28cfcd84f35a6592bbe058a
9c0f8edbca2acb67efb774971ca45f7d856a694fb1b9c40b94fb2e7a5a9498b0
```

## Outer blob (the token)

Total length: `235 + len(certs) + len(appID)`.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `u32le` format version = 2 |
| 4 | 16 | AES-GCM tag |
| 20 | 65 | Apple server public key |
| 85 | 65 | ephemeral public key |
| 150 | 4 | `u32le` plaintext length |
| 154 | N | AES-256-GCM ciphertext |

## Plaintext

Length: `81 + len(certs) + len(appID)`.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 65 | ephemeral public key (copy) |
| 65 | 8 | `double` Unix time, server-synchronised ([03](03-baa-identity.md#time)) |
| 73 | 4 | `u32le` length of certs |
| 77 | 4 | `u32le` length of appID |
| 81 | … | `PEM(leaf) "\n" PEM(Basic Attestation User Sub CA1)`, base64 with CRLF every 64 chars |
| … | … | appID, UTF-8, e.g. `ABCDE12345.com.example.app` |

Example sizes: 2287–2302 bytes total, ~2017 bytes of PEM.

## Properties

- There is no signature by the device's BAA private key. The token proves possession of nothing; it carries a certificate chain that only Apple can read because only Apple holds the private key for ServerPub.
- Integrity comes from GCM; confidentiality from ECIES to Apple.
- The ephemeral key is generated inside AppleKeyStore, but nothing on the server side depends on that: any P-256 key would produce a well-formed envelope.

## Corrections to earlier public notes

The reconstruction in `andrd3v/dcdev` places the server key at offset 5 and leaves plaintext bytes 0..64 unexplained. Hex-Rays prints `v14 + 5` on a `_DWORD *`, which is byte offset 20, and the first 65 bytes of the plaintext are the ephemeral public key. The "skip 2 bytes of the shared secret" step is the DER header of the `OCTET STRING` returned by the SEP ([06](06-sep.md)).
