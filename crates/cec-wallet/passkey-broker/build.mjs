import {build} from 'esbuild';
import {readFile,writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
const result = await build({entryPoints:['src/broker.js'],bundle:true,write:false,format:'esm',platform:'browser',target:'chrome120',minify:false,legalComments:'inline',external:['node:crypto'],logLevel:'silent'});
const files = {'index.html':await readFile('src/index.html'),'broker.js':result.outputFiles[0].contents};
// hpke-js carries a Node fallback. It is unreachable in the Chrome secure context;
// remove it from the packaged browser target so no dynamic module fetch is possible.
const js = new TextDecoder().decode(files['broker.js']).replace(/await import\("node:crypto"\)/g, '(() => { throw new Error("WebCrypto unavailable"); })()');
if (/\bimport\s*\(/.test(js)) throw new Error('Unexpected dynamic import in browser bundle');
files['broker.js'] = Buffer.from(js);
const manifest = {};
for (const [name,bytes] of Object.entries(files)) {
  manifest[name] = {bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')};
  if (process.argv.includes('--check')) {
    if (!Buffer.from(await readFile(`dist/${name}`)).equals(Buffer.from(bytes))) throw new Error(`Stale packaged ${name}`);
  } else await writeFile(`dist/${name}`,bytes);
}
const manifestBytes = JSON.stringify({schema:'CEC-S04-broker-assets-v1',hpke_core:'1.10.1',hpke_common:'1.13.0',esbuild:'0.28.2',files:manifest},null,2)+'\n';
if (process.argv.includes('--check')) {
  if (await readFile('dist/manifest.json','utf8') !== manifestBytes) throw new Error('Stale manifest');
} else await writeFile('dist/manifest.json',manifestBytes);
