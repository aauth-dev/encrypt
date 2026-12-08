// This service's own ML-DSA-65 key (SIGNING_KEY_ML_DSA_65; RFC 9964, kty
// AKP). When it is set (vitest.config.ts) it signs the agent token and is
// published at /.well-known/jwks.json next to the Ed25519 SIGNING_KEY. When
// it is not, the Worker behaves as before: one Ed25519 key, Ed25519 agent
// tokens. Either way the requests are signed with AGENT_KEY (Ed25519), the
// cnf key.
import { beforeAll, describe, expect, it } from 'vitest'
import { SELF, createExecutionContext, env, waitOnExecutionContext } from 'cloudflare:test'
import { clearMetadataCache } from '@aauth/resource'
import { calculateThumbprint } from '@hellocoop/httpsig'
import { decodeJwt, decodeProtectedHeader, importJWK, jwtVerify } from 'jose'
import worker from '../src/index'
import { agentToken, resetAgentTokenCache } from '../src/agent-identity'
import type { Env } from '../src/types'
import { Agent, FakePS, FakeSecret, PS, RESOURCE, SECRET } from './fake-ps'

type Jwk = JsonWebKey & { kid: string; alg: string; pub?: string; priv?: string }

const ALICE = { handle: 'alice', email: 'alice@example.com' }
const FROM = 'mailto:alice@example.com'
const BOB = 'mailto:bob@example.com'

/** The env of a deploy without the secret. */
const withoutMlDsa = (): Env => ({ ...env, SIGNING_KEY_ML_DSA_65: undefined })

/** The Worker under test, called with `e` instead of the configured env. */
async function fetchWith(e: Env, url: string, init?: RequestInit): Promise<Response> {
  const ctx = createExecutionContext()
  const res = await worker.fetch(new Request(url, init), e, ctx)
  await waitOnExecutionContext(ctx)
  return res
}

const jwksOf = async (res: Response) => ((await res.json()) as { keys: Jwk[] }).keys

let ps: FakePS
let secret: FakeSecret

beforeAll(async () => {
  ps = await new FakePS(PS).init()
  secret = new FakeSecret(ps)
  clearMetadataCache()
})

describe('jwks.json', () => {
  it('with SIGNING_KEY_ML_DSA_65: the Ed25519 key, then the ML-DSA-65 key as kty, alg, kid, pub', async () => {
    const keys = await jwksOf(await SELF.fetch(`${RESOURCE}/.well-known/jwks.json`))
    expect(keys).toHaveLength(2)
    expect(keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519' })
    expect(keys[0].d).toBeUndefined()
    const secretJwk = JSON.parse(env.SIGNING_KEY_ML_DSA_65!) as Jwk
    expect(keys[1]).toEqual({ kty: 'AKP', alg: 'ML-DSA-65', kid: secretJwk.kid, pub: secretJwk.pub })
    // The kid is the RFC 9964 thumbprint over alg, kty, pub.
    expect(await calculateThumbprint({ kty: 'AKP', alg: 'ML-DSA-65', pub: secretJwk.pub } as JsonWebKey)).toBe(keys[1].kid)
  })

  it('without it: the Ed25519 key only, as before', async () => {
    const keys = await jwksOf(await fetchWith(withoutMlDsa(), `${RESOURCE}/.well-known/jwks.json`))
    expect(keys).toHaveLength(1)
    expect(keys[0]).toMatchObject({ kty: 'OKP', crv: 'Ed25519', alg: 'Ed25519', key_ops: ['verify'] })
  })
})

describe('the agent token', () => {
  it('with SIGNING_KEY_ML_DSA_65: ML-DSA-65, and it verifies with the published key', async () => {
    resetAgentTokenCache()
    const jwt = await agentToken(env)
    const header = decodeProtectedHeader(jwt)
    expect(header.alg).toBe('ML-DSA-65')
    const key = (await jwksOf(await SELF.fetch(`${RESOURCE}/.well-known/jwks.json`))).find((k) => k.kid === header.kid)!
    expect(key.kty).toBe('AKP')
    await jwtVerify(jwt, await importJWK({ kty: key.kty, alg: key.alg, pub: key.pub } as never, 'ML-DSA-65'), { issuer: RESOURCE })
    // The cnf key, and so the request signatures, stay AGENT_KEY (Ed25519).
    expect((decodeJwt(jwt).cnf as { jwk: JsonWebKey }).jwk).toMatchObject({ kty: 'OKP', crv: 'Ed25519', x: (JSON.parse(env.AGENT_KEY) as JsonWebKey).x })
  })

  it('without it: Ed25519, as before', async () => {
    resetAgentTokenCache()
    const e = withoutMlDsa()
    const jwt = await agentToken(e)
    const header = decodeProtectedHeader(jwt)
    expect(header.alg).toBe('Ed25519')
    const [key] = await jwksOf(await fetchWith(e, `${RESOURCE}/.well-known/jwks.json`))
    expect(header.kid).toBe(key.kid)
    const { kty, crv, x } = key
    await jwtVerify(jwt, await importJWK({ kty, crv, x } as never, 'Ed25519'), { issuer: RESOURCE })
  })

  it('the per-isolate cache does not hand out a token signed with the other key', async () => {
    resetAgentTokenCache()
    expect(decodeProtectedHeader(await agentToken(env)).alg).toBe('ML-DSA-65')
    expect(decodeProtectedHeader(await agentToken(withoutMlDsa())).alg).toBe('Ed25519')
    expect(decodeProtectedHeader(await agentToken(env)).alg).toBe('ML-DSA-65')
  })
})

describe('sendMessage over the chain', () => {
  it('with SIGNING_KEY_ML_DSA_65: the PS gets an ML-DSA-65 agent token, verifies it at jwks_uri; the requests are Ed25519 (AGENT_KEY)', async () => {
    resetAgentTokenCache()
    const alice = await new Agent(ps, ALICE, RESOURCE).init()
    await secret.addRecipient(BOB)
    const { status } = await alice.json('POST', '/send', { body: { resource: SECRET, from: FROM, to: BOB, text: 'ML-DSA-65 agent token' } })
    expect(status).toBe(200)
    expect(decodeProtectedHeader(ps.lastAgentToken!).alg).toBe('ML-DSA-65')
    expect(ps.lastAgentCnf).toMatchObject({ kty: 'OKP', crv: 'Ed25519', x: (JSON.parse(env.AGENT_KEY) as JsonWebKey).x })
    expect(secret.received.at(-1)).toMatchObject({ from: FROM, to: BOB, agent_id: 'aauth:send@encrypt.aauth.dev' })
  })

  it('without it: the PS gets an Ed25519 agent token, as before', async () => {
    resetAgentTokenCache()
    const e = withoutMlDsa()
    const alice = await new Agent(ps, ALICE, RESOURCE).init()
    alice.fetcher = (url, init) => fetchWith(e, url, init)
    await secret.addRecipient(BOB)
    const { status } = await alice.json('POST', '/send', { body: { resource: SECRET, from: FROM, to: BOB, text: 'Ed25519 agent token' } })
    expect(status).toBe(200)
    expect(decodeProtectedHeader(ps.lastAgentToken!).alg).toBe('Ed25519')
    expect(ps.lastAgentCnf).toMatchObject({ kty: 'OKP', crv: 'Ed25519' })
  })
})
