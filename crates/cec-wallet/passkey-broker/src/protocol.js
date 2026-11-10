import { CipherSuite, DhkemP256HkdfSha256, HkdfSha256, Aes128Gcm } from '@hpke/core';

export const INFO = 'CEC/S04/passkey/return/v1';
const text = new TextEncoder();
export const FAILURE_CODES = Object.freeze(['unavailable', 'unsupported', 'denied_or_cancelled', 'deadline', 'malformed', 'unknown']);
export class BrokerFailure extends Error {
  constructor(code) { super(code); this.code = code; }
}
export function fail(code = 'malformed') { throw new BrokerFailure(code); }
export function b64url(bytes) {
  let s = '';
  for (const n of new Uint8Array(bytes)) s += String.fromCharCode(n);
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
export function unb64(value, min = 0, max = 65536) {
  if (typeof value !== 'string' || value.length > Math.ceil(max * 4 / 3) || !/^[A-Za-z0-9_-]*$/.test(value)) fail();
  const s = atob(value.replaceAll('-', '+').replaceAll('_', '/'));
  if (s.length < min || s.length > max) fail();
  const out = Uint8Array.from(s, c => c.charCodeAt(0));
  if (b64url(out) !== value) fail();
  return out;
}
function exact(object, keys) {
  if (!object || Object.getPrototypeOf(object) !== Object.prototype || Object.keys(object).sort().join(',') !== [...keys].sort().join(',')) fail();
}
export function parseCanonicalJson(raw) {
  const parsed = JSON.parse(raw);
  if (JSON.stringify(parsed) !== raw) fail();
  return parsed;
}
export function validateBootstrap(b, origin) {
  exact(b, ['version', 'capability', 'receiver_public_key', 'origin']);
  if (b.version !== 1 || b.origin !== origin || !/^http:\/\/localhost:[1-9][0-9]{0,4}$/.test(origin)) fail();
  const port = Number(new URL(origin).port);
  if (port < 1 || port > 65535) fail();
  unb64(b.capability, 32, 32);
  const key = unb64(b.receiver_public_key, 65, 65);
  if (key[0] !== 4) fail();
  return b;
}
export function validateRequest(r, origin) {
  exact(r, ['phase','attempt','vault','slot','operation','generation','configuration','challenge','expires_unix_ms','origin','rp_id','purpose','credential_id','prf_input','user_handle']);
  if (!['registration','assertion'].includes(r.phase) || r.origin !== origin || r.rp_id !== 'localhost' || !['register','derive','readback','open','action','package-derive','package-open'].includes(r.purpose)) fail();
  for (const k of ['attempt','vault','slot','operation','configuration']) {
    if (typeof r[k] !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(r[k])) fail();
  }
  if (!Number.isSafeInteger(r.generation) || r.generation < 0 || !Number.isSafeInteger(r.expires_unix_ms) || r.expires_unix_ms <= Date.now()) fail('deadline');
  unb64(r.challenge,32,32);
  unb64(r.user_handle,32,32);
  if (r.phase === 'registration') {
    if (r.purpose !== 'register' || r.credential_id !== '' || r.prf_input !== '') fail();
  } else {
    if (r.purpose === 'register') fail();
    unb64(r.credential_id,1,1024);
    // Native passes the raw versioned input; WebAuthn performs the specified transformation once.
    unb64(r.prf_input,1,1024);
  }
  return r;
}
export async function assertionHash(assertion) {
  const fields = ['client_data_json','authenticator_data','signature','user_handle'].map(k => unb64(assertion[k],0,16384));
  const out = new Uint8Array(fields.reduce((n,b) => n + 4 + b.length, 0));
  const view = new DataView(out.buffer);
  let pos = 0;
  for (const b of fields) { view.setUint32(pos,b.length,false); pos += 4; out.set(b,pos); pos += b.length; }
  return b64url(await crypto.subtle.digest('SHA-256',out));
}
export async function canonicalAad(r, assertion) {
  return text.encode(JSON.stringify([INFO,'assertion',r.attempt,r.vault,r.slot,r.operation,r.generation,r.configuration,r.challenge,r.expires_unix_ms,r.origin,'localhost',r.purpose,r.credential_id,r.prf_input,await assertionHash(assertion)]));
}
export function suite() {
  return new CipherSuite({kem:new DhkemP256HkdfSha256(),kdf:new HkdfSha256(),aead:new Aes128Gcm()});
}
export async function sealPrf(receiverPublicKey, request, assertion, prf) {
  if (!(prf instanceof Uint8Array) || prf.byteLength !== 32) fail('unsupported');
  const hpke = suite();
  const recipientPublicKey = await hpke.kem.deserializePublicKey(unb64(receiverPublicKey,65,65));
  const sender = await hpke.createSenderContext({recipientPublicKey,info:text.encode(INFO)});
  const ciphertext = await sender.seal(prf,await canonicalAad(request,assertion));
  return {...assertion,enc:b64url(sender.enc),ciphertext:b64url(ciphertext)};
}
export function creationOptions(r) {
  return {challenge:unb64(r.challenge,32,32),rp:{id:'localhost',name:'CEC development local vault'},user:{id:unb64(r.user_handle,32,32),name:'CEC development',displayName:'CEC development local vault'},pubKeyCredParams:[{type:'public-key',alg:-7}],authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},attestation:'none',extensions:{prf:{}},timeout:Math.max(1,r.expires_unix_ms-Date.now())};
}
export function assertionOptions(r) {
  return {challenge:unb64(r.challenge,32,32),rpId:'localhost',allowCredentials:[{type:'public-key',id:unb64(r.credential_id,1,1024)}],userVerification:'required',extensions:{prf:{eval:{first:unb64(r.prf_input,1,1024)}}},timeout:Math.max(1,r.expires_unix_ms-Date.now())};
}
