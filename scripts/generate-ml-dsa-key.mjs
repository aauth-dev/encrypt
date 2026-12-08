// Generate an ML-DSA-65 signing key (RFC 9964, kty AKP) for
// SIGNING_KEY_ML_DSA_65. Prints the private JWK (one line) for
// `wrangler secret put SIGNING_KEY_ML_DSA_65`; pipe it, don't save it.
// `priv` is the 32-byte seed; `kid` is the RFC 9964 thumbprint over alg, kty
// and pub. Node 24.7 or later (WebCrypto ML-DSA).
import { createHash } from 'node:crypto'
const { privateKey } = await crypto.subtle.generateKey({ name: 'ML-DSA-65' }, true, ['sign', 'verify'])
const { kty, alg, pub, priv } = await crypto.subtle.exportKey('jwk', privateKey)
const kid = createHash('sha256').update(JSON.stringify({ alg, kty, pub })).digest('base64url')
process.stdout.write(JSON.stringify({ kty, alg, kid, pub, priv }) + '\n')
