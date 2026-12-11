# 06. Secure Enclave path

Dynamic data: every `IOConnectCallMethod` in `devicecheckd`, `ctkd`, `securityd`, `seserviced` and `mobileactivationd` was traced during token generation and a forced BAA issuance on 17.2.1 ([tools/frida/agent_iokit.js](../tools/frida/agent_iokit.js), decoder [tools/python/der_dump.py](../tools/python/der_dump.py)). Static data: `com.apple.driver.AppleSEPKeyStore` from the 21C66 kernelcache.

sepOS (`sep-firmware.*.RELEASE.im4p`, type `sepi`) is encrypted and its KBAG is wrapped with the GID key. There is no public bootrom exploit for A13/A17, so what the SEP does internally is described only by what crosses the boundary.

## Path

```mermaid
flowchart TB
    U["devicecheckd / ctkd<br/>libaks _aks_operation()"] -->|"IOConnectCallMethod(selector 43,<br/>scalar[0] = keybag handle,<br/>structIn = DER dict, structOut ≤ 0x8000)"| UC
    subgraph K["kernel: AppleSEPKeyStore"]
        UC["AppleKeyStoreUserClient::externalMethod<br/>switch(selector − 1) → case 42"] --> CHK{"client flags & 6"}
        CHK -->|"0x4 access-keychain-keys<br/>0x2 sik.access"| H["resolve keybag handle<br/>(per-selector permission check)"]
        CHK -->|none| E["kIOReturnNotPermitted"]
        H --> M["ipc.c marshaller: SKS command 34<br/>136-byte message: handle, client flags,<br/>sik-access bit, DER ptr/len, reply ptr/len"]
        M --> EP["OOL buffer → endpoint sep-endpoint,sks<br/>(timeout with strikes)"]
    end
    EP --> SEP["sepOS AppleKeyStore<br/>executes op, replies with DER"]
```

Client flags are set at user-client creation from entitlements:

| Flag | Entitlement |
|---|---|
| `0x2` | `com.apple.keystore.sik.access` (also passed to the SEP; required for system-key operations) |
| `0x4` | `com.apple.keystore.access-keychain-keys` |
| `0x8` | `com.apple.keystore.device` |
| `0x20` | `com.apple.keystore.lockassertion` |
| `0x100` | `com.apple.keystore.lockunlock` |
| `0x1000` | `com.apple.keystore.stash.access` |

The kernel's command table has 87 entries of `{u32 id, u32 message size, flags, encoder}`; selector 43 only uses command 34.

## Request format

```
SET {
  SEQUENCE { UTF8String key, value }
  ...
}
```

The operation is the value of key `o`. Common keys:

| Key | Meaning |
|---|---|
| `o` | operation |
| `bc` | key class |
| `kt` | key type (4 = P-256) |
| `acmh` | 16-byte ACM handle (LocalAuthentication context) |
| `ag` | access groups |
| `ed` | extra data, contains `acl` |
| `rk` | reference-key blob |
| `pub` | peer public key |
| `d` | digest to sign |
| `skg`, `skt` | system key group and type (1/1 = SIK, 2/2 = UIK) |

## Operations observed

| Op | Caller | Input | Output |
|---|---|---|---|
| `oc` create | devicecheckd (token) | `bc=11, kt=4` | `rk` blob |
| `oc` create | ctkd (BAA RK) | `bc=10, kt=4, acmh, ag, ed.acl{ock, odel, osgn, oa}` | `rk` blob + `ed` |
| `ock` ECDH | devicecheckd | `pub` = Apple server key, `rk` | `OCTET STRING(32)` shared secret |
| `oskgp` system public key | ctkd, scalar = −1 | `skg/skt` = 1/1 (SIK), 2/2 (UIK) | raw point: SIK P-384 (97 B), UIK P-256 (65 B) |
| `oska` attest | ctkd | `rk`, `skg=2, skt=2`, `acmh` | 1229 B: `RKCertification` |
| `osgn` sign | ctkd | `rk`, `d` = SHA-256 of data, `acmh` | DER ECDSA signature |

`osgn` serves both `RKPropertiesSignature` during issuance and the `baaSignatureForData:` method described in [09](09-cve-2026-84612.md).

## Reference-key blob

The only form in which an SEP key exists outside the SEP. It is stored in the keychain and sent back with every operation.

| Key | Size | Meaning |
|---|---|---|
| `bid` | 4 | boot/bag identifier |
| `pub` | 65 | public key |
| `rko` | int | options (0) |
| `kt` | int | key type (4) |
| `wk` | 40 | wrapped private key (32 + 8, consistent with AES key wrap) |
| `bc` | int | class (10 for the BAA key, 11 for the token's ephemeral key) |
| `kv` | int | version (2) |
| `kid` | 16 | key identifier |
| `rkm` | 32 | integrity MAC over the blob |

## Who talks to the SEP

- `devicecheckd`: only `oc` and `ock`, for the token's ephemeral ECDH.
- `ctkd` (`TKSEPKeyServer`, `TKLocalSEPRefKey`, `TKLocalSEPSystemKey`): everything BAA-related. DeviceIdentity and mobileactivationd reach the SEP only through SecKey → CryptoTokenKit.
- `securityd`: selectors 10 and 11 (wrap 32 → 40 B, unwrap 40 → 32 B) with class `0xa`, i.e. keychain item keys.

## RKCertification

```
SEQUENCE {
  INTEGER 2
  SEQUENCE {
    OCTET STRING (32)   recipient id fe02deca90b4fd52da1c016730a81dcb281f6c4dbb973e6b8438e6827530a177
    OCTET STRING (65)   ephemeral P-256 key
    OCTET STRING (16)
    OCTET STRING (16)
    OCTET STRING (~1.1 KB)
  }
}
```

Produced inside the SEP by `oska`. The shape is an ECIES envelope (ephemeral key, nonce, tag, ciphertext) addressed to an Apple key identified by a constant 32-byte id. The content cannot be read on the device.
