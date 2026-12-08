// AAuth requires every party to verify RS256 and ML-DSA-65 (RFC 9964, kty
// AKP). Here the person server signs with ML-DSA-65 and the agent's cnf key
// is RS256 with a 2048-bit key: sendMessage end to end (the presented person
// token, the chain, the chained person token) and again with an ML-DSA-65
// (AKP) cnf key (@aauth/resource 3.2.0), the 2048-bit floor on RSA
// request signatures (@hellocoop/httpsig, RFC 7518 §3.3), and a revocation
// the PS signs with its ML-DSA-65 key (jwks_uri scheme). ML-DSA needs the
// webcrypto_modern_algorithms compatibility flag (wrangler.jsonc).
import { beforeAll, describe, expect, it } from 'vitest'
import { clearMetadataCache } from '@aauth/resource'
import { decodeJwt, decodeProtectedHeader } from 'jose'
import { Agent, FakePS, FakeSecret, PS, RESOURCE, SECRET } from './fake-ps'

const ALICE = { handle: 'alice', email: 'alice@example.com' }
const FROM = 'mailto:alice@example.com'
const BOB = 'mailto:bob@example.com'

let ps: FakePS
let secret: FakeSecret
let alice: Agent

/** Past auth, an empty body is refused with 400. */
const emptySend = (agent: Agent, jwt: string) => agent.signed(jwt, 'POST', `${RESOURCE}/send`, { body: {} })

beforeAll(async () => {
  // PS is in REVOCATION_ISSUERS (vitest.config.ts).
  ps = await new FakePS(PS, 'ML-DSA-65').init()
  secret = new FakeSecret(ps)
  alice = await new Agent(ps, ALICE, RESOURCE, 'RS256').init()
  clearMetadataCache()
})

describe('an ML-DSA-65 person server and an RS256 agent key', () => {
  it('sendMessage: the person token, the chain and the chained person token are ML-DSA-65; the requests are RS256', async () => {
    const pt = await ps.personToken(ALICE, alice.key)
    expect(decodeProtectedHeader(pt).alg).toBe('ML-DSA-65')
    expect((decodeJwt(pt).cnf as { jwk: JsonWebKey }).jwk).toMatchObject({ kty: 'RSA', alg: 'RS256' })

    const bob = await secret.addRecipient(BOB)
    const { status, body } = await alice.json('POST', '/send', { body: { resource: SECRET, from: FROM, to: BOB, text: 'post-quantum' } })
    expect(status).toBe(200)
    expect(body).toMatchObject({ kid: bob.kid, resource: SECRET })
    expect(ps.personTokenRequests).toBe(1)
    expect(secret.received).toHaveLength(1)
    expect(secret.received[0]).toMatchObject({ from: FROM, to: BOB, agent_id: 'aauth:send@encrypt.aauth.dev' })
  })

  it('sendMessage with an ML-DSA-65 (AKP) cnf.jwk: the requests are ML-DSA-65 too', async () => {
    const pq = await new Agent(ps, ALICE, RESOURCE, 'ML-DSA-65').init()
    const cnf = (decodeJwt(await ps.personToken(ALICE, pq.key)).cnf as { jwk: JsonWebKey & { pub?: string } }).jwk
    expect(cnf).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65', pub: expect.any(String) })

    const { status, body } = await pq.json('POST', '/send', { body: { resource: SECRET, from: FROM, to: BOB, text: 'post-quantum cnf' } })
    expect(status).toBe(200)
    expect(body).toMatchObject({ resource: SECRET })
    expect(secret.received.at(-1)).toMatchObject({ from: FROM, to: BOB })
  })

  it('refuses an RS256 request signature made with a 1024-bit key', async () => {
    const weak = await new Agent(ps, ALICE, RESOURCE, 'RS256', 1024).init()
    const res = await emptySend(weak, await ps.personToken(ALICE, weak.key))
    expect(res.status).toBe(401)
    const body = (await res.json()) as { error: string; detail: string }
    expect(body.error).toBe('signature_verification_failed')
    expect(body.detail).toContain('RSA modulus is 1024 bits')
  })

  it('a revocation the PS signs with its ML-DSA-65 key takes effect', async () => {
    const pt = await ps.personToken(ALICE, alice.key)
    expect((await emptySend(alice, pt)).status).toBe(400)
    const { jti, exp } = decodeJwt(pt)
    expect((await ps.revoke(`${RESOURCE}/aauth/revoke`, { jti, exp })).status).toBe(200)
    const after = await emptySend(alice, pt)
    expect(after.status).toBe(401)
    expect(after.headers.get('signature-error')).toBe('error=revoked_jwt')
  })
})
