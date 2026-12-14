// Every AAuth verifier accepts RS256, ML-DSA-44, ML-DSA-65 and ML-DSA-87
// (RFC 9964, kty AKP). For each ML-DSA set, the person server signs with it
// and the agent's cnf key is RS256 with a 2048-bit key: sendMessage end to
// end (the presented person token, the chain, the chained person token) and
// again with an AKP cnf key of the same set (@aauth/resource 3.2.0), the
// 2048-bit floor on RSA request signatures (@hellocoop/httpsig, RFC 7518
// §3.3), and a revocation the PS signs with its ML-DSA key (jwks_uri
// scheme). ML-DSA needs the webcrypto_modern_algorithms compatibility flag
// (wrangler.jsonc).
import { beforeAll, describe, expect, it } from 'vitest'
import { clearMetadataCache } from '@aauth/resource'
import { decodeJwt, decodeProtectedHeader } from 'jose'
import { Agent, FakePS, FakeSecret, PS, RESOURCE, SECRET } from './fake-ps'

const ALICE = { handle: 'alice', email: 'alice@example.com' }
const FROM = 'mailto:alice@example.com'
const BOB = 'mailto:bob@example.com'

// One PS per set. The revocation endpoint caches a PS's JWKS (httpsig, 60 s
// refetch floor), so a new key at the same issuer would be an unknown kid
// there. All three are in REVOCATION_ISSUERS (vitest.config.ts).
const ISSUERS = { 'ML-DSA-44': 'https://ps-ml-dsa-44.fake.test', 'ML-DSA-65': PS, 'ML-DSA-87': 'https://ps-ml-dsa-87.fake.test' } as const

/** Past auth, an empty body is refused with 400. */
const emptySend = (agent: Agent, jwt: string) => agent.signed(jwt, 'POST', `${RESOURCE}/send`, { body: {} })

for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const) {
  describe(`an ${alg} person server and an RS256 agent key`, () => {
    let ps: FakePS
    let secret: FakeSecret
    let alice: Agent

    beforeAll(async () => {
      ps = await new FakePS(ISSUERS[alg], alg).init()
      secret = new FakeSecret(ps)
      alice = await new Agent(ps, ALICE, RESOURCE, 'RS256').init()
      clearMetadataCache()
    })

    it(`sendMessage: the person token, the chain and the chained person token are ${alg}; the requests are RS256`, async () => {
      const pt = await ps.personToken(ALICE, alice.key)
      expect(decodeProtectedHeader(pt).alg).toBe(alg)
      expect((decodeJwt(pt).cnf as { jwk: JsonWebKey }).jwk).toMatchObject({ kty: 'RSA', alg: 'RS256' })

      const bob = await secret.addRecipient(BOB)
      const { status, body } = await alice.json('POST', '/send', { body: { resource: SECRET, from: FROM, to: BOB, text: 'post-quantum' } })
      expect(status).toBe(200)
      expect(body).toMatchObject({ kid: bob.kid, resource: SECRET })
      expect(ps.personTokenRequests).toBe(1)
      expect(secret.received).toHaveLength(1)
      expect(secret.received[0]).toMatchObject({ from: FROM, to: BOB, agent_id: 'aauth:send@encrypt.aauth.dev' })
    })

    it(`sendMessage with an ${alg} (AKP) cnf.jwk: the requests are ${alg} too`, async () => {
      const pq = await new Agent(ps, ALICE, RESOURCE, alg).init()
      const cnf = (decodeJwt(await ps.personToken(ALICE, pq.key)).cnf as { jwk: JsonWebKey & { pub?: string } }).jwk
      expect(cnf).toMatchObject({ kty: 'AKP', alg, pub: expect.any(String) })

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

    it(`a revocation the PS signs with its ${alg} key takes effect`, async () => {
      const pt = await ps.personToken(ALICE, alice.key)
      expect((await emptySend(alice, pt)).status).toBe(400)
      const { jti, exp } = decodeJwt(pt)
      expect((await ps.revoke(`${RESOURCE}/aauth/revoke`, { jti, exp })).status).toBe(200)
      const after = await emptySend(alice, pt)
      expect(after.status).toBe(401)
      expect(after.headers.get('signature-error')).toBe('error=revoked_jwt')
    })
  })
}
