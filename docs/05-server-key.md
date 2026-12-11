# 05. Apple server key

## iOS 17.x and 26.x

`-[DCCryptoProxyImpl _fetchPublicKey:]` asks `DCAssetFetcher` for a MobileAsset and falls back to a constant.

```mermaid
flowchart TD
    Q["MAAssetQuery(type: com.apple.MobileAsset.DeviceCheck)<br/>queryMetaDataSync"] -->|result 2: no catalog| R{allowCatalogRefresh?}
    R -->|yes, once| DL["startCatalogDownload → query again"] --> Q
    R -->|no| F
    Q -->|error| F["error com.apple.twobit.fetcherror"]
    Q -->|results| V["DCAsset assetWithMobileAsset:<br/>AssetVersion == 1<br/>com.apple.devicecheck.pubvalue<br/>com.apple.devicecheck.refreshtimer"]
    V -->|ok| K["use asset key<br/>reschedule com.apple.devicecheck.notify<br/>(min 300 s)"]
    V -->|invalid| F
    F --> H["fallback_server_pubkey (65 B, hard-coded)"]
```

Error codes in domain `com.apple.twobit.fetcherror`: −3100 no results, −3101 catalog missing, −3200 asset not parseable, −1208 query failure.

The public catalog `https://mesu.apple.com/assets/com_apple_MobileAsset_DeviceCheck/com_apple_MobileAsset_DeviceCheck.xml` was signed but contained no assets on 2026-12-11, so every device in practice uses the hard-coded key. The same key is present in the 17.2.1, 26.0.1 and 27.3 beta 4 binaries and in every captured token.

## iOS 27.3 beta 4

`DeviceCheckInternal` replaces the MobileAsset path with a key-rotation subsystem behind a feature flag (`DeviceCheck Key Rotation feature flag enabled`):

| New class | Role (from names and log strings) |
|---|---|
| `DCServerKeyStore`, `DCServerPublicKey` (Swift) | persisted server key |
| `DCKeyFetchService`, `DCServerKeyRefresh` (Swift) | refresh logic |
| `DCUAFAssetManager`, `DCUAFAssetConfiguration`, `DCUAFDeviceCheckAsset`, `DCUAFAssetInfo` | key delivered as a UAF asset (`Failed to fetch TwoBit UAF asset`) |
| `DCEncryptionKeyAsset`, `DCServerKeyURLsAsset` | encryption key and `{ qaURL, productionURL }` |
| `FeatureFlagsManager` | flags for key rotation, App Attest modernisation and extension support |

On failure it logs `Failed to fetch encryption key from asset, configuring fallback.` The hard-coded key remains as the fallback.
