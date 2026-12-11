# DCProbe

Test app for DeviceCheck research and a proof of concept for [CVE-2026-84612](../../docs/09-cve-2026-84612.md).

On launch it shows:

- **Device**: model, iOS version, bundle ID.
- **DCDevice.generateToken**: token size, format version, prefixes of the Apple server key and the ephemeral key, ciphertext size ([token format](../../docs/02-token-format.md)).
- **devicecheckd `baaSignatureForData:`**: signs a fresh random message through the private XPC method, verifies the signature on the device with the returned leaf key, lists the returned certificates.
- **App Attest**: `generateKey` → `attestKey` → two `generateAssertion` calls (started 8 s after launch), with on-device CBOR decoding, nonce and keyId checks and assertion signature verification. See [ios-appattest-research](https://github.com/Leeksov/ios-appattest-research).
- **Identifiers in the BAA leaf**: decoded `1.2.840.113635.100.10.1` fields (UDID, ECID, IMEI/MEID, serial, Wi-Fi/BT MAC, SEID, chip/board IDs).

Rows are also written to the unified log with prefix `DCPROBE` (public). "Copy report" puts everything as JSON on the clipboard; tapping a row copies its value.

Expected results:

| iOS | generateToken | baaSignatureForData: |
|---|---|---|
| < 26.7 (tested 17.2.1, 26.0.1) | token | valid signature + identifiers |
| ≥ 26.7 / 27 | token | XPC error expected: selector removed from the exported interface (derived from the 27.3 beta 2 diff) |

## Build

Requires Xcode 26+ and [xcodegen](https://github.com/yonaskolb/XcodeGen).

```sh
DC_TEAM=<YourTeamID> ./build.sh <device-udid>
```

The App Attest environment entitlement is `development` for Debug and `production` for Release. The bundle ID is `research.devicecheck.dcprobe.<TeamID>`. For TestFlight, create the app record in App Store Connect with that bundle ID, fill in `ExportOptions.plist.template`, archive with `DC_BUILD=<n>` and export with `xcodebuild -exportArchive`.

The app uses UIScene lifecycle; apps built with the iOS 27 SDK that don't adopt it are terminated at launch.
