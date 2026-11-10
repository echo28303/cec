import {BrokerFailure,fail,b64url,unb64,validateBootstrap,validateRequest,parseCanonicalJson,creationOptions,assertionOptions,sealPrf} from './protocol.js';

// Consume before any asynchronous work or subrequest. The capability never enters DOM or messages.
let fragment = location.hash.slice(1);
history.replaceState(null,'',location.pathname);
const status = document.getElementById('status');
const begin = document.getElementById('begin');
const cancel = document.getElementById('cancel');
let bootstrap, request, controller, settled = false;
let timer, pending = false, revoked = false, revocation;
function show(message) { status.textContent = message; }
async function post(path, payload) {
  const body = JSON.stringify(payload);
  if (body.length > 65536) fail();
  const response = await fetch(path,{method:'POST',headers:{'Content-Type':'application/json','X-CEC-Capability':bootstrap.capability},body,cache:'no-store',credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',signal:controller.signal});
  if (!response.ok) fail();
  const reader = response.body.getReader();
  const chunks = []; let length = 0;
  for (;;) {
    const {value,done} = await reader.read();
    if (done) break;
    length += value.length;
    if (length > 16384) { await reader.cancel(); fail(); }
    chunks.push(value);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk,offset); offset += chunk.length; }
  return bytes.length ? parseCanonicalJson(new TextDecoder('utf-8',{fatal:true}).decode(bytes)) : {};
}
async function finish(payload) {
  // Receipt carries revocation itself, so an absent/lost cancel acknowledgement
  // cannot discard known public evidence or let native derive from it.
  if (payload.kind === 'registration') payload = {...payload,revoked};
  if (revoked && payload.kind === 'assertion') payload = {kind:'failure',code:'denied_or_cancelled'};
  if (settled) return;
  settled = true;
  clearTimeout(timer);
  begin.disabled = true;
  cancel.disabled = true;
  try { await post('/complete',payload); show('Ceremony finished. You may close this window.'); }
  catch { show('Native completion unavailable. Return to CEC.'); }
  finally { bootstrap = undefined; request = undefined; controller.abort(); window.close(); }
}
function classify(error) {
  if (error instanceof BrokerFailure) return error.code;
  if (error?.name === 'NotAllowedError' || error?.name === 'AbortError') return 'denied_or_cancelled';
  if (error?.name === 'NotSupportedError') return 'unsupported';
  if (error?.name === 'SecurityError' || error?.name === 'InvalidStateError' || error?.name === 'TypeError') return 'malformed';
  return 'unknown';
}
function boundedBuffer(value, min, max) {
  if (!(value instanceof ArrayBuffer) || value.byteLength < min || value.byteLength > max) fail();
  return b64url(value);
}
begin.addEventListener('click',async () => {
  begin.disabled = true;
  pending = true;
  show('Complete the passkey prompt in Chrome.');
  let prf;
  try {
    if (Date.now() >= request.expires_unix_ms) fail('deadline');
    if (!navigator.credentials || typeof PublicKeyCredential === 'undefined') fail('unavailable');
    if (request.phase === 'registration') {
      const credential = await navigator.credentials.create({publicKey:creationOptions(request),signal:controller.signal});
      if (!credential || credential.type !== 'public-key') fail();
      const response = credential.response;
      const extension = credential.getClientExtensionResults();
      // This phase deliberately never requests/evaluates PRF or transports any secret.
      const unrequested = extension.prf?.results;
      if (unrequested) {
        for (const value of [unrequested.first,unrequested.second]) if (value instanceof ArrayBuffer) new Uint8Array(value).fill(0);
      }
      // Attachment is an observation only; unavailable/unrecognized observations
      // are null and never change immutable credential or derivation identity.
      const attachment = ['platform','cross-platform'].includes(credential.authenticatorAttachment) ? credential.authenticatorAttachment : null;
      let observedTransports;
      try { observedTransports = typeof response.getTransports === 'function' ? response.getTransports() : []; } catch { observedTransports = []; }
      // Observations cannot discard a known public credential receipt. Unknown,
      // malformed or oversized lists stay unavailable; never return raw values.
      const transports = Array.isArray(observedTransports) && observedTransports.length <= 5 && observedTransports.every(t => ['usb','nfc','ble','internal','hybrid'].includes(t)) ? [...new Set(observedTransports)] : [];
      await finish({kind:'registration',credential_id:boundedBuffer(credential.rawId,1,1024),client_data_json:boundedBuffer(response.clientDataJSON,1,4096),attestation_object:boundedBuffer(response.attestationObject,1,16384),user_handle:request.user_handle,transports,attachment,prf_enabled:extension.prf?.enabled === true && unrequested === undefined});
    } else {
      const credential = await navigator.credentials.get({publicKey:assertionOptions(request),signal:controller.signal});
      if (!credential || credential.type !== 'public-key' || boundedBuffer(credential.rawId,1,1024) !== request.credential_id) fail();
      const response = credential.response;
      const extension = credential.getClientExtensionResults();
      const first = extension.prf?.results?.first;
      if (!(first instanceof ArrayBuffer) || first.byteLength !== 32 || extension.prf?.results?.second !== undefined) {
        for (const value of [first,extension.prf?.results?.second]) if (value instanceof ArrayBuffer) new Uint8Array(value).fill(0);
        fail('unsupported');
      }
      prf = new Uint8Array(first);
      const assertion = {kind:'assertion',credential_id:request.credential_id,client_data_json:boundedBuffer(response.clientDataJSON,1,4096),authenticator_data:boundedBuffer(response.authenticatorData,37,4096),signature:boundedBuffer(response.signature,8,128),user_handle:response.userHandle === null ? '' : boundedBuffer(response.userHandle,1,64)};
      if (Date.now() >= request.expires_unix_ms) fail('deadline');
      const result = await sealPrf(bootstrap.receiver_public_key,request,assertion,prf);
      prf.fill(0); prf = undefined;
      await finish(result);
    }
  } catch(error) { await finish({kind:'failure',code:classify(error)}); }
  finally { pending = false; if (prf) prf.fill(0); }
});
function stop(code) {
  if (revoked || settled) return;
  revoked = true;
  begin.disabled = true; cancel.disabled = true;
  controller.abort();
  controller = new AbortController();
  // Request immediate native revocation; a raced receipt also carries revoked:true.
  revocation = post('/cancel',{});
  // The registration revoked bit independently closes this race if this ack is lost.
  void revocation.catch(() => {});
  // Preserve an already completed registration receipt if abort races the provider.
  // A public receipt never grants secret or selection authority.
  if (!(pending && request?.phase === 'registration')) void finish({kind:'failure',code});
}
cancel.addEventListener('click',() => stop('denied_or_cancelled'));
try {
  if (window.top !== window.self || location.search || !fragment || fragment.length > 2048) fail();
  bootstrap = validateBootstrap(parseCanonicalJson(new TextDecoder('utf-8',{fatal:true}).decode(unb64(fragment,1,1536))),location.origin);
  fragment = '';
  controller = new AbortController();
  request = validateRequest(await post('/bootstrap',{}),location.origin);
  timer = setTimeout(() => stop('deadline'),Math.min(2147483647,request.expires_unix_ms-Date.now()));
  begin.disabled = false;
  cancel.disabled = false;
  show(request.phase === 'registration' ? 'Create a disposable CEC development passkey in Google Password Manager.' : request.purpose.startsWith('package-') ? 'Use the selected CEC development passkey for this portable recovery package.' : 'Use the enrolled CEC development passkey in Google Password Manager.');
} catch { fragment = ''; begin.disabled = true; cancel.disabled = true; show('Ceremony bootstrap unavailable. Return to CEC.'); }
