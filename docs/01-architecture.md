# 01. Client and daemon

## Components

| Component | Location | Role |
|---|---|---|
| `DeviceCheck.framework` | dyld shared cache | Public API (`DCDevice`), XPC client, `DCDeviceMetadataInterface` |
| `devicecheckd` | `/System/Library/PrivateFrameworks/DeviceCheckInternal.framework/devicecheckd` (iOS 17+; `/usr/libexec` on older) | XPC service `com.apple.devicecheckd`, runs as `mobile` |
| `DeviceCheckInternal.framework` | dyld shared cache | Token generation, server key handling, BAA signing helpers |
| `DeviceIdentity.framework` | dyld shared cache | BAA certificate issuance and keychain caching |
| `mobileactivationd` | `/usr/libexec/mobileactivationd` | Talks to `humb.apple.com` |
| `ctkd` | CryptoTokenKit daemon | Executes SEP key operations for SecKey users |

## Call flow for `generateToken`

```mermaid
sequenceDiagram
    autonumber
    participant App
    participant DC as DeviceCheck.framework
    participant D as devicecheckd
    participant G as DCCertificateGenerator
    participant DI as DeviceIdentity
    participant K as AppleKeyStore / SEP

    App->>DC: [DCDevice.currentDevice generateTokenWithCompletionHandler:]
    DC->>D: NSXPC fetchOpaqueBlobWithCompletion:
    D->>D: isSupported → DeviceIdentityIsSupported()
    D->>D: appID = TeamID.BundleID of caller
    D->>G: DCDDeviceMetadata → DCCryptoProxyImpl → generator
    G->>G: server public key (asset or hard-coded fallback)
    G->>DI: DeviceIdentityIssueClientCertificateWithCompletion(opts)
    DI-->>G: [leaf, Sub CA1, server date]
    G->>K: create ephemeral P-256 ref key, ECDH with server key
    K-->>G: shared secret
    G->>G: HKDF-SHA256 → AES-256-GCM
    G-->>D: opaque blob
    D-->>DC: blob
    DC-->>App: token (= blob, unchanged)
```

## Client (`DeviceCheck.framework`)

- `+[DCDevice currentDevice]` is a singleton.
- `generateTokenWithCompletionHandler:` opens `NSXPCConnection` to mach service `com.apple.devicecheckd` (options 0) through `DCDeviceMetadataDaemonConnection`, calls `fetchOpaqueBlobWithCompletion:`, passes the returned `NSData` to the caller as is and invalidates the connection. An XPC error becomes `DCErrorUnknownSystemFailure`.
- `isSupported` calls `isSupportedDeviceWithCompletion:` synchronously.
- The XPC protocol is `DCDeviceMetadataProtocol`, exported by the daemon through `+[DCDeviceMetadataInterface XPCInterface]`. Its contents per version are listed in [08](08-version-diff.md).

## Daemon (`devicecheckd`)

LaunchDaemon `com.apple.devicecheckd`, `UserName=mobile`, MachServices `com.apple.devicecheckd`. Periodic jobs: XPC activity `com.apple.devicecheck.notify` (86400 s) on 17.x; BackgroundSystemTasks `com.apple.devicecheck.notify`, `.notify.attest`, `.notify.deviceattest.keychain`, `.notify.webauthattest.keychain` on 26.x.

Relevant entitlements (17.2.1):

| Entitlement | Purpose |
|---|---|
| `keychain-access-groups`: `2bit-identity`, `lockdown-identities`, `com.apple.appattest.identities` | BAA key and certificate cache |
| `com.apple.mobileactivationd.spi`, `.device-identifiers`, `.bridge` | certificate issuance via mobileactivationd |
| `com.apple.private.MobileGestalt.AllowedProtectedKeys`: `UniqueChipID`, `SerialNumber` | identifiers |
| `com.apple.keystore.sik.access` | system key operations in AppleKeyStore |
| `com.apple.security.attestation.access` | key attestation |
| `com.apple.private.assets.accessible-asset-types`: `com.apple.MobileAsset.DeviceCheck` | server key asset |

### Connection handling

`-[DCXPCListener listener:shouldAcceptNewConnection:]` accepts every connection. On 17.2.1 it logs `"Client has entitlement"` without checking one. A `DCClientHandler` is created per connection.

### Caller identity

`-[DCClientHandler _generateAppIDFromCurrentConnection]`:

1. `valueForEntitlement:@"application-identifier"`, which already has the form `TEAMID.bundle.id`;
2. otherwise `SecTaskCreateWithAuditToken` → `SecTaskCopyTeamIdentifier` + `SecTaskCopySigningIdentifier`; if the team is empty or `0000000000`, the signing identifier alone is used, else `"%@.%@"`.

The result is stored in `DCContext.clientAppID` and ends up inside the token. Apple's server compares its team prefix with the team of the JWT key ([07](07-apple-server.md)).

### Token request

`fetchOpaqueBlobWithCompletion:` → `DCContext{clientAppID}` → `-[DCDDeviceMetadata initWithContext:cryptoProxy:]` with `DCCryptoProxyImpl` → `generateEncryptedBlobWithCompletion:` → `-[DCCryptoProxyImpl fetchOpaqueBlobWithContext:completion:]` → server key → `DCCertificateGenerator generateEncryptedCertificateChainWithCompletion:`.
