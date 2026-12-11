# 08. Version differences

Binaries: `devicecheckd` pulled from devices (17.2.1, 26.0.1); frameworks from the dyld caches of 21C66, 23A355 and 24C5049f; class dumps with `ipsw class-dump`.

## Token

Unchanged between 17.2.1 and 26.0.1: format version 2, same offsets, AKS class 11, HKDF length 44, AES-256-GCM, same hard-coded server key. 27.3 beta 2 still embeds the same key as the fallback; the encryption routine was not re-verified for 27.3.

## 17.2.1 → 26.0.1

- `_encryptData:serverSyncedDate:error:` and `_generateCertificateChainWithCompletion:` lose the underscore; `createPEMCertificateChainFrom:`, `parseDERCertificatesFromChain:`, `isVirtualMachine` added. TTL formula unchanged.
- XPC activity replaced with BackgroundSystemTasks (`DCBGSTaskController`).
- App Attest additions in the daemon: team/app-UUID variants, device and web attestation, key proxy, PlatformSSO.
- New daemon entitlements: `com.apple.mobileactivationd.eda`, `com.apple.duet.activityscheduler.allow`, `com.apple.private.xpc.launchd.per-user-lookup`, keychain groups `appattest-webauthn`, `appattest-device`.
- `-[DCClientHandler entitlementsValidatedForPID:]` appears (`proc_pidinfo`, flag `0x4000`) but is not called on the token or BAA signing paths.
- `shouldAcceptNewConnection` still accepts every client; `baaSignatureForData:` still has no client check.

## 26.0.1 → 27.3 beta 2

`DCDeviceMetadataProtocol`, the interface the daemon exports to apps:

```diff
 - (void)appAttestationAssert:keyId:clientDataHash:completion:
+ - (void)appAttestationAssert:keyId:clientDataHash:clientSDKVersionToken:completion:
   … (same change for the other assert/attest methods)
 - (void)fetchOpaqueBlobWithCompletion:
 - (void)getKeyProxyEndpoint:keyId:teamIdentifier:completion:
 - (void)isSupportedDeviceWithCompletion:
-- (void)baaSignatureForData:completion:
-- (void)baaSignaturesForData:completion:
```

The two BAA signing methods are gone from the app-facing protocol. `DCBAASigningController` and the `DCCryptoProxy` methods still exist in `DeviceCheckInternal`, so the capability remains available internally but is no longer reachable through `com.apple.devicecheckd` from an app. This is the fix for CVE-2026-84612 ([09](09-cve-2026-84612.md)).

Other changes:

- Server key rotation via UAF assets and Swift `DCServerKey*` classes ([05](05-server-key.md)); the MobileAsset classes `DCAsset`, `DCAssetFetcher`, `DCAssetFetcherContext` are removed.
- `FeatureFlagsManager` with flags for DeviceCheck key rotation, App Attest modernisation and App Attest extension support.
- App Attest gains `clientSDKVersionToken` and entitlement checks (`Client is missing Device API entitlement`, `Client is missing WebAuth API entitlement`).
- XPC requests are processed on a dedicated queue `com.apple.devicecheck.xpc.processing` (`DCXPCUtil.m`).
