/** Paper-proof recovery key + work archive, against the real
 *  compiled frontend modules. Run: node frontend/harness/recovery_key_harness.mjs
 *  (needs frontend/node_modules). Exhaustive for the errors paper
 *  makes: every single-character substitution and every
 *  transposition of the payload must be refused. */
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'; import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
const FRONT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const tmp = fs.mkdtempSync(path.join(FRONT, '.harness-'))
try {
  execFileSync(path.join(FRONT,'node_modules/.bin/tsc'),
    ['--ignoreConfig','src/lib/crypto.ts','src/lib/archive.ts','--outDir',tmp,
     '--module','esnext','--target','es2022','--moduleResolution','bundler',
     '--lib','es2022,dom','--skipLibCheck'], { cwd: FRONT, stdio: 'inherit' })
  const c = await import(pathToFileURL(path.join(tmp,'crypto.js')).href)
  const a = await import(pathToFileURL(path.join(tmp,'archive.js')).href)
  let n=0, fail=[]
  const check=(name,ok)=>{n++; if(!ok) fail.push(name)}
  const throws=f=>{try{f();return false}catch{return true}}
  const keys=[c.identityFromSecretHex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
              c.generateIdentity(), c.generateIdentity()]
  let substitutions=0, transpositions=0
  for (const id of keys) {
    const shown=c.formatRecoveryKey(id)
    check('shape CS1 + 18 blocks of 4', /^CS1(-[0-9a-f]{4}){18}$/.test(shown))
    check('round trip, checked', (()=>{const p=c.parseRecoveryKey(shown);return p.checked&&p.identity.publicKeyHex===id.publicKeyHex})())
    check('case/space/hyphen tolerant', c.parseRecoveryKey(shown.toLowerCase().replaceAll('-',' ')).identity.publicKeyHex===id.publicKeyHex)
    check('raw 64 unchecked', (()=>{const p=c.parseRecoveryKey(c.backupHex(id));return !p.checked&&p.identity.publicKeyHex===id.publicKeyHex})())
    check('legacy 128 unchecked', !c.parseRecoveryKey(id.secretKeyHex).checked)
    const payload=shown.slice(4).replaceAll('-','')
    for (let i=0;i<payload.length;i++) for (const ch of '0123456789abcdef') {
      if (ch===payload[i]) continue; substitutions++
      if (!throws(()=>c.parseRecoveryKey('CS1-'+payload.slice(0,i)+ch+payload.slice(i+1))))
        fail.push(`substitution accepted at ${i}`)
    }
    for (let i=0;i<payload.length;i++) for (let j=i+1;j<payload.length;j++) {
      if (payload[i]===payload[j]) continue; transpositions++
      const s=[...payload]; [s[i],s[j]]=[s[j],s[i]]
      if (!throws(()=>c.parseRecoveryKey('CS1-'+s.join('')))) fail.push(`transposition ${i},${j} accepted`)
    }
    check('truncated refused', throws(()=>c.parseRecoveryKey(shown.slice(0,-1))))
    check('extra char refused', throws(()=>c.parseRecoveryKey(shown+'a')))
    check('checksum reason named', (()=>{try{c.parseRecoveryKey('CS1-'+(payload[0]==='0'?'1':'0')+payload.slice(1));return false}catch(e){return e.reason==='checksum'}})())
  }
  check('garbage refused', throws(()=>c.parseRecoveryKey('hello')))
  // Archive: own signed texts only; tampered entry refused and counted.
  const me=keys[0], other=keys[1]
  const p1=await c.createPost(me,'Meu texto','Corpo assinado.',[])
  const p2=await c.createPost(other,'De outro','Nao e minha obra.',[])
  const arc=a.buildArchive(me,[p1,p2],[])
  check('archive holds only own, no private key', arc.posts.length===1 && !JSON.stringify(arc).includes(c.backupHex(me)))
  const tampered=JSON.parse(JSON.stringify(arc)); tampered.posts.push({...p1,cid:'cs1-'+'0'.repeat(64),body:'adulterado'})
  const back=await a.parseArchive(JSON.stringify(tampered))
  check('import verifies, refuses tampered', back.posts.length===1 && back.posts[0].cid===p1.cid && back.refused===1)
  check('non-archive refused', await a.parseArchive('{"x":1}').then(()=>false,()=>true))
  console.log(JSON.stringify({assertions:n,substitutions,transpositions,failures:fail.slice(0,10),ok:fail.length===0}))
  process.exitCode = fail.length ? 1 : 0
} finally { fs.rmSync(tmp,{recursive:true,force:true}) }
