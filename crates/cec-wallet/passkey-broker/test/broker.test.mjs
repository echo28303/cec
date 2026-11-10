import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import * as protocol from '../src/protocol.js';
const fixture = JSON.parse(await readFile(new URL('./interop.json',import.meta.url)));
const source = (await readFile(new URL('../src/broker.js',import.meta.url),'utf8')).replace(/^import[^\n]+\n/,'');
const AsyncFunction = Object.getPrototypeOf(async function(){}).constructor;
const buffer = value => protocol.unb64(value).buffer;
async function harness(phase, cancelFails = false) {
  const request = {...fixture.request,phase,purpose:phase === 'registration' ? 'register' : 'readback',credential_id:phase === 'registration' ? '' : fixture.request.credential_id,prf_input:phase === 'registration' ? '' : fixture.request.prf_input};
  const bootstrap = {version:1,capability:protocol.b64url(new Uint8Array(32).fill(91)),receiver_public_key:protocol.b64url(Buffer.from(fixture.receiver_public_key_hex,'hex')),origin:request.origin};
  const calls = []; const elements = {};
  for (const id of ['status','begin','cancel']) elements[id] = {disabled:true,textContent:'',addEventListener(type,callback) { this[type] = callback; }};
  let resolveCredential, options;
  const credential = new Promise(resolve => { resolveCredential = resolve; });
  const navigator = {credentials:{async create(o) { options = o; return await credential; },async get(o) { options = o; return await credential; }}};
  const window = {close(){ calls.push({path:'close'}); }}; window.top = window.self = window;
  const location = {hash:'#'+protocol.b64url(new TextEncoder().encode(JSON.stringify(bootstrap))),pathname:'/',origin:request.origin,search:''};
  const history = {replaceState() { calls.push({path:'replaceState'}); location.hash = ''; }};
  const fetch = async (path,init) => { calls.push({path,payload:JSON.parse(init.body),capability:init.headers['X-CEC-Capability']}); if (path === '/cancel' && cancelFails) throw new Error('ack lost'); return new Response(path === '/bootstrap' ? JSON.stringify(request) : '{}',{status:200}); };
  let timeout;
  const setTimeout = cb => { timeout = cb; return 1; };
  const clearTimeout = () => {};
  const names = ['BrokerFailure','fail','b64url','unb64','validateBootstrap','validateRequest','parseCanonicalJson','creationOptions','assertionOptions','sealPrf'];
  await new AsyncFunction(...names,'location','history','document','navigator','PublicKeyCredential','window','fetch','setTimeout','clearTimeout',source)(...names.map(k=>protocol[k]),location,history,{getElementById:id=>elements[id]},navigator,class {},window,fetch,setTimeout,clearTimeout);
  return {calls,elements,request,resolveCredential,get options(){return options;},timeout};
}
function registrationCredential(request) {
  return {type:'public-key',authenticatorAttachment:'platform',rawId:buffer(fixture.assertion.credential_id),response:{clientDataJSON:buffer(fixture.assertion.client_data_json),attestationObject:new Uint8Array([1,2,3]).buffer,getTransports:()=>['internal']},getClientExtensionResults:()=>({prf:{enabled:true}})};
}
test('registration uses no eval and posts public receipt after bootstrap fragment removal',async () => {
  const h = await harness('registration');
  assert.deepEqual(h.calls.map(x=>x.path),['replaceState','/bootstrap']);
  const task = h.elements.begin.click();
  assert.deepEqual(h.options.publicKey.extensions,{prf:{}});
  h.resolveCredential(registrationCredential(h.request)); await task;
  const receipt = h.calls.find(x=>x.path === '/complete').payload;
  assert.equal(receipt.kind,'registration');
  assert.equal(receipt.prf_enabled,true); assert.equal(receipt.revoked,false);
  assert.equal(receipt.attachment,'platform'); assert.deepEqual(receipt.transports,['internal']);
  assert.equal('enc' in receipt,false);
  assert.equal('ciphertext' in receipt,false);
});
test('Cancel revokes native authority before a raced public registration receipt',async () => {
  const h = await harness('registration');
  const task = h.elements.begin.click();
  h.elements.cancel.click();
  h.resolveCredential(registrationCredential(h.request)); await task;
  assert.deepEqual(h.calls.map(x=>x.path),['replaceState','/bootstrap','/cancel','/complete','close']);
  assert.equal(h.calls.find(x=>x.path === '/complete').payload.kind,'registration');
  assert.equal(h.calls.find(x=>x.path === '/complete').payload.revoked,true);
});
test('assertion posts only sealed 32-byte result and clears mutable PRF',async () => {
  const h = await harness('assertion');
  const prf = new Uint8Array(32).fill(71);
  const task = h.elements.begin.click();
  assert.deepEqual(h.options.publicKey.extensions.prf.eval.first,protocol.unb64(h.request.prf_input));
  h.resolveCredential({type:'public-key',rawId:buffer(fixture.assertion.credential_id),response:{clientDataJSON:buffer(fixture.assertion.client_data_json),authenticatorData:buffer(fixture.assertion.authenticator_data),signature:buffer(fixture.assertion.signature),userHandle:buffer(fixture.assertion.user_handle)},getClientExtensionResults:()=>({prf:{results:{first:prf.buffer}}})});
  await task;
  const result = h.calls.find(x=>x.path === '/complete').payload;
  assert.equal(result.kind,'assertion'); assert.equal(protocol.unb64(result.ciphertext).length,48);
  assert.deepEqual(prf,new Uint8Array(32));
  assert.equal(JSON.stringify(result).includes(protocol.b64url(new Uint8Array(32).fill(71))),false);
});
test('Cancel refuses a raced encrypted assertion completion',async () => {
  const h = await harness('assertion'); const task = h.elements.begin.click();
  h.elements.cancel.click();
  h.resolveCredential(null); await task;
  assert.equal(h.calls.find(x=>x.path === '/complete').payload.kind,'failure');
  assert.equal(h.calls.filter(x=>x.path === '/cancel').length,1);
});

test('lost cancel acknowledgement preserves revoked registration receipt',async () => {
  const h = await harness('registration',true); const task = h.elements.begin.click();
  h.elements.cancel.click(); h.resolveCredential(registrationCredential(h.request)); await task;
  const result = h.calls.find(x=>x.path === '/complete').payload;
  assert.equal(result.kind,'registration'); assert.equal(result.revoked,true);
});
test('unrequested creation PRF is cleared and public receipt retained as unusable',async () => {
  const h = await harness('registration'); const task = h.elements.begin.click();
  const credential = registrationCredential(h.request); const unexpected = new Uint8Array(32).fill(99);
  credential.getClientExtensionResults = () => ({prf:{enabled:true,results:{first:unexpected.buffer}}});
  h.resolveCredential(credential); await task;
  const result = h.calls.find(x=>x.path === '/complete').payload;
  assert.equal(result.kind,'registration'); assert.equal(result.prf_enabled,false);
  assert.deepEqual(unexpected,new Uint8Array(32));
});

test('attachment unavailable or unknown preserves receipt with bounded null observation',async () => {
  for (const observation of [undefined,'unrecognized-provider-value']) {
    const h = await harness('registration'); const task = h.elements.begin.click();
    const credential = registrationCredential(h.request); credential.authenticatorAttachment = observation;
    h.resolveCredential(credential); await task;
    const result = h.calls.find(x=>x.path === '/complete').payload;
    assert.equal(result.kind,'registration'); assert.equal(result.attachment,null);
  }
});

test('unknown malformed or oversized transports retain bounded public receipt',async () => {
  for (const observation of [['unknown-transport'],null,Array(6).fill('internal'),['internal','internal']]) {
    const h = await harness('registration'); const task = h.elements.begin.click();
    const credential = registrationCredential(h.request); credential.response.getTransports = () => observation;
    h.resolveCredential(credential); await task;
    const result = h.calls.find(x=>x.path === '/complete').payload;
    assert.equal(result.kind,'registration');
    assert.deepEqual(result.transports,Array.isArray(observation) && observation.length === 2 ? ['internal'] : []);
    assert.equal(result.prf_enabled,true);
  }
});
