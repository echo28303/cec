import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {suite,INFO,b64url,unb64,validateBootstrap,validateRequest,parseCanonicalJson,creationOptions,assertionOptions,assertionHash,canonicalAad,sealPrf} from '../src/protocol.js';
const vector = JSON.parse(await readFile(new URL('./rfc9180-p256-base.json',import.meta.url)));
const hex = x => Uint8Array.from(Buffer.from(x,'hex'));
const toHex = x => Buffer.from(x).toString('hex');
const b64 = x => b64url(hex(x));
const request = {phase:'assertion',attempt:'attempt_1',vault:'vault_2',slot:'slot_3',operation:'parent_mutation_4',generation:7,configuration:'a'.repeat(64),challenge:b64url(new Uint8Array(32).fill(11)),expires_unix_ms:2000000000000,origin:'http://localhost:43210',rp_id:'localhost',purpose:'readback',credential_id:b64url(new Uint8Array([1,2,3,4])),prf_input:b64url(new TextEncoder().encode('CEC/S04/passkey/local-unlock/v1-fixture')),user_handle:b64url(new Uint8Array(32).fill(22))};
const assertion = {kind:'assertion',credential_id:request.credential_id,client_data_json:b64url(new TextEncoder().encode('{"type":"webauthn.get"}')),authenticator_data:b64url(new Uint8Array(37).fill(33)),signature:b64url(new Uint8Array(70).fill(44)),user_handle:request.user_handle};

test('RFC 9180 P-256/HKDF-SHA256/AES128GCM base known-answer vector',async () => {
  assert.deepEqual([vector.mode,vector.kem_id,vector.kdf_id,vector.aead_id],[0,16,1,1]);
  const hpke = suite();
  const recipientPublicKey = await hpke.kem.deserializePublicKey(hex(vector.pkRm));
  const sender = await hpke.createSenderContext({recipientPublicKey,info:hex(vector.info),ekm:hex(vector.ikmE)});
  assert.equal(toHex(sender.enc),vector.enc);
  const recipientKey = await hpke.kem.deserializePrivateKey(hex(vector.skRm));
  const recipient = await hpke.createRecipientContext({recipientKey,enc:hex(vector.enc),info:hex(vector.info)});
  for (const entry of vector.encryptions.slice(0,3)) {
    assert.equal(toHex(await sender.seal(hex(entry.pt),hex(entry.aad))),entry.ct);
    assert.equal(toHex(await recipient.open(hex(entry.ct),hex(entry.aad))),entry.pt);
  }
});
test('strict bootstrap/context bounds and phase separation', () => {
  const boot = {version:1,capability:b64url(new Uint8Array(32)),receiver_public_key:b64(vector.pkRm),origin:request.origin};
  assert.equal(validateBootstrap(boot,request.origin),boot);
  assert.throws(() => validateBootstrap({...boot,extra:1},request.origin));
  assert.throws(() => validateBootstrap(boot,'http://localhost:43211'));
  assert.throws(() => unb64('AA=='));
  assert.throws(() => parseCanonicalJson('{"version":1,"version":1}'));
  assert.throws(() => parseCanonicalJson('{} trailing'));
  assert.throws(() => parseCanonicalJson('{ }'));
  assert.equal(validateRequest(request,request.origin),request);
  assert.throws(() => validateRequest({...request,generation:2**53},request.origin));
  assert.throws(() => validateRequest({...request,purpose:'recovery'},request.origin));
  assert.throws(() => validateRequest({...request,phase:'registration'},request.origin));
  const registration = {...request,phase:'registration',purpose:'register',credential_id:'',prf_input:''};
  validateRequest(registration,request.origin);
  const create = creationOptions(registration);
  assert.deepEqual(create.extensions,{prf:{}});
  assert.equal(create.authenticatorSelection.residentKey,'required');
  assert.equal(create.authenticatorSelection.userVerification,'required');
  assert.equal(create.attestation,'none');
  assert.deepEqual(assertionOptions(request).extensions.prf.eval.first,unb64(request.prf_input));
});
test('synthetic JS envelope decrypts and wrong AAD or PRF size refuses',async () => {
  const prf = new Uint8Array(32).fill(55);
  const result = await sealPrf(b64(vector.pkRm),request,assertion,prf);
  const hpke = suite();
  const recipientKey = await hpke.kem.deserializePrivateKey(hex(vector.skRm));
  const recipient = await hpke.createRecipientContext({recipientKey,enc:unb64(result.enc),info:new TextEncoder().encode(INFO)});
  assert.deepEqual(new Uint8Array(await recipient.open(unb64(result.ciphertext),await canonicalAad(request,assertion))),prf);
  await assert.rejects(() => sealPrf(b64(vector.pkRm),request,assertion,new Uint8Array(31)));
  const other = await hpke.createRecipientContext({recipientKey,enc:unb64(result.enc),info:new TextEncoder().encode(INFO)});
  await assert.rejects(async () => other.open(unb64(result.ciphertext),await canonicalAad({...request,operation:'foreign_parent'},assertion)));
});
test('shared cross-language fixture exact AAD and framed hash',async () => {
  const f = JSON.parse(await readFile(new URL('./interop.json',import.meta.url)));
  assert.equal(toHex(await canonicalAad(f.request,f.assertion)),f.aad_hex);
  assert.equal(await assertionHash(f.assertion),f.assertion_hash);
  assert.notEqual(await assertionHash({...f.assertion,signature:f.assertion.user_handle,user_handle:f.assertion.signature}),f.assertion_hash);
  const hpke = suite();
  const recipientKey = await hpke.kem.deserializePrivateKey(hex(f.receiver_private_key_hex));
  const recipient = await hpke.createRecipientContext({recipientKey,enc:unb64(f.envelope.enc),info:new TextEncoder().encode(INFO)});
  assert.equal(toHex(await recipient.open(unb64(f.envelope.ciphertext),hex(f.aad_hex))),f.synthetic_prf_hex);
});

test('package purposes preserve raw PRF bytes and bind encrypted return to exact context',async () => {
  const input = new TextEncoder().encode('CEC/S05/passkey/portable-package/input/v1'+'P'.repeat(32)+'S'.repeat(16)+'N'.repeat(32));
  const prf = new Uint8Array(32).fill(55);
  for (const purpose of ['package-derive','package-open']) {
    const packageRequest = {...request,purpose,prf_input:b64url(input)};
    assert.equal(validateRequest(packageRequest,request.origin),packageRequest);
    assert.deepEqual(assertionOptions(packageRequest).extensions.prf.eval.first,input);
    assert.throws(() => validateRequest({...packageRequest,phase:'registration',credential_id:'',prf_input:''},request.origin));
    const envelope = await sealPrf(b64(vector.pkRm),packageRequest,assertion,prf);
    const hpke = suite();
    const recipientKey = await hpke.kem.deserializePrivateKey(hex(vector.skRm));
    const open = async changed => {
      const recipient = await hpke.createRecipientContext({recipientKey,enc:unb64(envelope.enc),info:new TextEncoder().encode(INFO)});
      return new Uint8Array(await recipient.open(unb64(envelope.ciphertext),await canonicalAad(changed,assertion)));
    };
    assert.deepEqual(await open(packageRequest),prf);
    await assert.rejects(() => open({...packageRequest,purpose:'open'}));
    await assert.rejects(() => open({...packageRequest,configuration:'b'.repeat(64)}));
    await assert.rejects(() => open({...packageRequest,prf_input:request.prf_input}));
  }
});
