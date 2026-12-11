#!/usr/bin/env python3
"""Black-box observation of Apple's DeviceCheck server using NATIVE tokens only.
usage: dc_server.py --p8 AuthKey.p8 --kid KEYID --team TEAMID [--dev] {validate,query,update} TOKEN_B64 [--bit0 0|1 --bit1 0|1]
Token must come from an app signed with the same TEAMID (e.g. DCProbe)."""
import argparse, base64, json, time, uuid, urllib.request, urllib.error
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def jwt(p8, kid, team):
    key = serialization.load_pem_private_key(open(p8, 'rb').read(), None)
    h = b64u(json.dumps({'alg': 'ES256', 'kid': kid}).encode()); p = b64u(json.dumps({'iss': team, 'iat': int(time.time())}).encode())
    r, s = utils.decode_dss_signature(key.sign(f'{h}.{p}'.encode(), ec.ECDSA(hashes.SHA256())))
    return f'{h}.{p}.{b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}'

ap = argparse.ArgumentParser(); ap.add_argument('--p8', required=True); ap.add_argument('--kid', required=True); ap.add_argument('--team', required=True)
ap.add_argument('--dev', action='store_true'); ap.add_argument('op', choices=['validate', 'query', 'update']); ap.add_argument('token')
ap.add_argument('--bit0', type=int); ap.add_argument('--bit1', type=int); a = ap.parse_args()
host = 'api.development.devicecheck.apple.com' if a.dev else 'api.devicecheck.apple.com'
path = {'validate': 'validate_device_token', 'query': 'query_two_bits', 'update': 'update_two_bits'}[a.op]
body = {'device_token': a.token, 'transaction_id': str(uuid.uuid4()), 'timestamp': int(time.time() * 1000)}
if a.op == 'update': body.update({k: bool(v) for k, v in (('bit0', a.bit0), ('bit1', a.bit1)) if v is not None})
req = urllib.request.Request(f'https://{host}/v1/{path}', json.dumps(body).encode(),
                             {'Authorization': 'Bearer ' + jwt(a.p8, a.kid, a.team), 'Content-Type': 'application/json'})
try:
    with urllib.request.urlopen(req, timeout=20) as r: print(r.status, r.read().decode() or '<empty>')
except urllib.error.HTTPError as e: print(e.code, e.read().decode())
