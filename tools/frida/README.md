# Frida agents

Tested with Frida 17.31.1 on jailbroken iOS 17.2.1 and 26.0.1. Run `./build.sh` first.
Scripts read the device from `DEV` (default `127.0.0.1`, i.e. frida-server reached through `ssh -L 27042:127.0.0.1:27042`).

| Agent | Target | Captures |
|---|---|---|
| `agent_daemon.js` (`capture_token.py`) | devicecheckd | appID, server key, synced date, PEM chain, HKDF ikm/okm, GCM key/iv/plaintext, final token |
| `agent_app.js` (`trigger.py <bundle-id> token\|baa`) | any app | calls `generateToken` or the private `baaSignatureForData:` from inside the app |
| `agent_iokit.js` (`trace_iokit.py <process> <out> <sec>`) | any process | every `IOConnectCallMethod` with struct in/out, plus raw `io_connect_method` |
| `agent_mad.js` | mobileactivationd | humbug/baa HTTP request headers, response status/headers/body, `Date` |
| `agent_issue.js` (`issue_live.py`) | devicecheckd | rewrites the keychain label in `identityCertificateOptions` to force a fresh BAA issuance without touching `2bit-identity` |

`agent_issue.js` leaves extra keys and certificates in the system keychain under the chosen label.
On some jailbreaks `spawn` is not permitted; `trigger.py` then attaches to the running app (launch it first, e.g. `uiopen --bundleid <id>`).
