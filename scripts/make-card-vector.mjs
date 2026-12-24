// Makes tests/vectors/citizen-cards.json: test identity cards issued and
// derived with Utopia World's own kit (Digital Bazaar's ecdsa-sd-2023), so
// that src/identity.rs is checked against another implementation.
//
//   node scripts/make-card-vector.mjs ../utopia-didcomm-kit
//
// Everything in it is made up: the issuer key is thrown away, and the
// holders' keys are Ed25519 keys whose seed is one repeated byte.
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

const kit = path.resolve(process.argv[2] ?? '../utopia-didcomm-kit')
const load = (file) => import(pathToFileURL(path.join(kit, 'dist', file)))
const { signCredential, deriveCredential, verifyCredential } = await load('credentials.js')
const { createDocumentLoader, VC_V2 } = await load('documents.js')
const { loadIdentity } = await load('identity.js')

const CONTEXT_URL = 'https://citizens.utopia-world.dev/contexts/CitizenCard/v1.jsonld'
const context = JSON.parse(readFileSync(new URL('../contexts/CitizenCard-v1.jsonld', import.meta.url), 'utf8'))

const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
function base58(bytes) {
  let n = BigInt(`0x${Buffer.from(bytes).toString('hex')}`)
  let out = ''
  for (; n > 0n; n /= 58n) out = BASE58[Number(n % 58n)] + out
  return out
}
/** did:key of the Ed25519 key whose seed is `seed` 32 times. */
function didKey(seed) {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, seed)])
  const { x } = createPublicKey(createPrivateKey({ key: der, format: 'der', type: 'pkcs8' })).export({ format: 'jwk' })
  return `did:key:z${base58(Buffer.concat([Buffer.from([0xed, 0x01]), Buffer.from(x, 'base64url')]))}`
}

async function issuer(did) {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
  return loadIdentity('https://unused.example', { did, privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) })
}
const office = await issuer('did:web:citizens.utopia-world.dev')
const stranger = await issuer('did:web:cards.example')
const documentLoader = createDocumentLoader({
  contexts: { [CONTEXT_URL]: context },
  didDocuments: { [office.did]: office.didDocument, [stranger.did]: stranger.didDocument },
  resolveDidWeb: false,
})

const NAME = ['/credentialSubject/given_name', '/credentialSubject/family_name']
async function card({ by = office, seed, given, family, from = '2026-01-01', until = '2030-12-31', reveal = NAME }) {
  const signed = await signCredential(
    {
      '@context': [VC_V2, CONTEXT_URL],
      type: ['VerifiableCredential', 'CitizenCardCredential'],
      issuer: by.did,
      validFrom: `${from}T00:00:00Z`,
      validUntil: `${until}T23:59:59Z`,
      credentialStatus: {
        id: 'https://citizens.utopia-world.dev/status/1#7',
        type: 'BitstringStatusListEntry',
        statusPurpose: 'revocation',
        statusListIndex: '7',
        statusListCredential: 'https://citizens.utopia-world.dev/status/1',
      },
      credentialSubject: {
        id: didKey(seed),
        citizen_number: `UT-TEST-${seed}`,
        given_name: given,
        family_name: family,
        birth_date: '1990-05-17',
        issue_date: from,
        expiry_date: until,
        issuing_authority: 'Utopia Citizenship Office',
        issuing_country: 'UT',
        self_declared: true,
      },
    },
    { signer: by.signer, documentLoader },
  )
  const derived = await deriveCredential(signed, reveal, documentLoader)
  const checked = await verifyCredential(derived, documentLoader)
  if (!checked.verified) throw new Error(checked.error)
  return { holderSeed: seed, credential: derived }
}

const vector = {
  _note: 'Made by scripts/make-card-vector.mjs. Test data only.',
  issuers: [office.didDocument],
  strangerDidDocument: stranger.didDocument,
  cards: {
    robin: await card({ seed: 7, given: 'Robin', family: 'Receiver' }),
    casey: await card({ seed: 8, given: 'Casey', family: 'Other' }),
    expired: await card({ seed: 7, given: 'Robin', family: 'Receiver', from: '2020-01-01', until: '2024-12-31' }),
    nameless: await card({ seed: 7, given: 'Robin', family: 'Receiver', reveal: ['/credentialSubject/issuing_country'] }),
    birthDate: await card({ seed: 7, given: 'Robin', family: 'Receiver', reveal: [...NAME, '/credentialSubject/birth_date'] }),
    untrustedIssuer: await card({ by: stranger, seed: 7, given: 'Robin', family: 'Receiver' }),
  },
}
const out = new URL('../tests/vectors/citizen-cards.json', import.meta.url)
writeFileSync(out, `${JSON.stringify(vector, null, 2)}\n`)
console.log(`wrote ${out.pathname}`)
