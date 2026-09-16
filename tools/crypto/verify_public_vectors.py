#!/usr/bin/env python3
"""Independent Python CEC byte/hash check of genuinely generated public vectors."""
import hashlib,json,pathlib,struct
root=pathlib.Path(__file__).resolve().parents[2];d=root/'artifacts/native-vectors';m=json.loads((d/'roundtrip.json').read_text())
def h(tag,*xs):
 t=tag.encode();b=b'CEC\0'+struct.pack('<H',len(t))+t+struct.pack('<H',len(xs))
 for x in xs:b+=struct.pack('<Q',len(x))+x
 return hashlib.sha256(b).hexdigest()
t=(d/'payment.bin').read_bytes();g=(d/'genesis.bin').read_bytes()
header=struct.pack('<H',0)+bytes.fromhex(m['network_id'])+bytes.fromhex(m['config_hash'])+bytes.fromhex(m['profile_id'])+struct.pack('<QQB',0,m['fee'],1)
assert len(header)==115 and t[:115]==header
assert len(t)==9257 and len(g)==9142
assert t[115]==3 and g[0]==2 and t[156]==2 and g[41]==2
assert struct.unpack_from('<q',t,116)[0]==m['fee']
assert struct.unpack_from('<q',g,1)[0]==-m['issued']
assert struct.unpack_from('<I',t,1797)[0]==7264
assert struct.unpack_from('<I',g,1682)[0]==7264
assert h('WALLET-AUTH',t[:-192])==m['wallet_digest']
assert h('TX-ID',t)==m['payment_tx_id']
assert h('TX-ID',(d/'respend.bin').read_bytes())==m['respend_tx_id']
print(json.dumps({'status':'PASS','header_bytes':115,'body_bytes':8950,'proof_bytes':7264,'payment_bytes':9257,'genesis_bytes':9142,'checked':'independent Python doc05 header, fields, proof framing, wallet digest, transaction IDs'}))
