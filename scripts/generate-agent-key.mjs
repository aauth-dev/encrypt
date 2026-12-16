// Generate an RS256 key with a 2048-bit modulus for AGENT_KEY, the agent's
// cnf key. Prints the private JWK (one line) for
// `node scripts/generate-agent-key.mjs | npx wrangler secret put AGENT_KEY`;
// pipe it, don't save it. `kid` is the RFC 7638 thumbprint over e, kty, n.
import { createHash } from 'node:crypto'
const { privateKey } = await crypto.subtle.generateKey(
  { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
  true,
  ['sign', 'verify'],
)
const { kty, n, e, d, p, q, dp, dq, qi } = await crypto.subtle.exportKey('jwk', privateKey)
const kid = createHash('sha256').update(JSON.stringify({ e, kty, n })).digest('base64url')
process.stdout.write(JSON.stringify({ kty, alg: 'RS256', kid, n, e, d, p, q, dp, dq, qi }) + '\n')
