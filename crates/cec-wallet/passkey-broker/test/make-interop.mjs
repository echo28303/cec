// Regeneration is explicit: this fixture contains only public RFC/synthetic test material.
import {readFile,writeFile} from 'node:fs/promises';
import {INFO,b64url,canonicalAad,assertionHash,sealPrf} from '../src/protocol.js';
const vector = JSON.parse(await readFile(new URL('./rfc9180-p256-base.json',import.meta.url)));
const request = {phase:'assertion',attempt:'attempt_1',vault:'vault_2',slot:'slot_3',operation:'parent_mutation_4',generation:7,configuration:'a'.repeat(64),challenge:b64url(new Uint8Array(32).fill(11)),expires_unix_ms:2000000000000,origin:'http://localhost:43210',rp_id:'localhost',purpose:'readback',credential_id:b64url(new Uint8Array([1,2,3,4])),prf_input:b64url(new TextEncoder().encode('CEC/S04/passkey/local-unlock/v1-fixture')),user_handle:b64url(new Uint8Array(32).fill(22))};
const assertion = {kind:'assertion',credential_id:request.credential_id,client_data_json:b64url(new TextEncoder().encode('{"type":"webauthn.get"}')),authenticator_data:b64url(new Uint8Array(37).fill(33)),signature:b64url(new Uint8Array(70).fill(44)),user_handle:request.user_handle};
const prf = new Uint8Array(32).fill(55);
const receiver = b64url(Buffer.from(vector.pkRm,'hex'));
const f = {schema:'CEC-S04-HPKE-interop-v1',suite:[16,1,1],info:INFO,request,assertion,assertion_hash:await assertionHash(assertion),aad_hex:Buffer.from(await canonicalAad(request,assertion)).toString('hex'),receiver_private_key_hex:vector.skRm,receiver_public_key_hex:vector.pkRm,synthetic_prf_hex:Buffer.from(prf).toString('hex'),envelope:await sealPrf(receiver,request,assertion,prf)};
await writeFile(new URL('./interop.json',import.meta.url),JSON.stringify(f,null,2)+'\n');
