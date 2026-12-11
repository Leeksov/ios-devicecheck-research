import sys, json
def tlv(b, i):
    t0 = b[i]; i += 1; cls = t0 >> 6; cons = (t0 >> 5) & 1; tag = t0 & 0x1f
    if tag == 0x1f:
        tag = 0
        while True:
            c = b[i]; i += 1; tag = (tag << 7) | (c & 0x7f)
            if not c & 0x80: break
    l = b[i]; i += 1
    if l & 0x80: n = l & 0x7f; l = int.from_bytes(b[i:i+n], 'big'); i += n
    return cls, cons, tag, b[i:i+l], i + l
CLS = ['U', 'A', 'C', 'P']
UNAMES = {1:'BOOL',2:'INT',4:'OCTET',5:'NULL',6:'OID',12:'UTF8',16:'SEQ',17:'SET',19:'PRINT',22:'IA5'}
def dump(b, ind=0, out=None):
    i = 0
    while i < len(b):
        try: cls, cons, tag, v, i = tlv(b, i)
        except Exception: out.append(' '*ind + 'RAW ' + b[i:].hex()); return
        name = UNAMES.get(tag, str(tag)) if cls == 0 else f'[{CLS[cls]}{tag}]'
        if cons: out.append(' '*ind + f'{name} ({len(v)})'); dump(v, ind+2, out)
        else:
            if cls == 0 and tag == 2: s = f'{int.from_bytes(v, "big", signed=True)}'
            elif cls == 0 and tag in (12, 19, 22): s = repr(v.decode(errors="replace"))
            elif cls == 0 and tag == 1: s = str(v != b'\x00')
            else:
                s = v.hex() if len(v) <= 40 else v[:24].hex() + f'...({len(v)}B)'
                if all(32 <= c < 127 for c in v) and len(v) > 1: s += f'  "{v.decode()}"'
            out.append(' '*ind + f'{name} = {s}')
    return out
if __name__ == '__main__':
    for r in map(json.loads, open(sys.argv[1])):
        if r['ev'] != 'IOConnectCallMethod' or r['sel'] != int(sys.argv[2] if len(sys.argv) > 2 else 43): continue
        print('#### caller', r['bt'][1], 'scalar', r['scalarIn'], 'kr', r['kr'])
        print(' IN:'); print('\n'.join(dump(bytes.fromhex(r['structIn']), 3, [])))
        print(' OUT:'); print('\n'.join(dump(bytes.fromhex(r['structOut']), 3, [])))
