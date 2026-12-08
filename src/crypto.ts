// JWT signing for the agent token, with an Ed25519 key (SIGNING_KEY) or an
// ML-DSA-65 key (SIGNING_KEY_ML_DSA_65; RFC 9964, kty AKP). Same shape as the
// other AAuth Workers (registry, notes, test-resource).
import { calculateThumbprint } from '@hellocoop/httpsig'
import { b64urlEncode } from './util'
import type { Env } from './types'

const enc = new TextEncoder()

/** A public JWK as published at /.well-known/jwks.json. `pub` is an AKP key's public key. */
export type PublicJwk = JsonWebKey & { kid: string; alg: string; pub?: string }

export async function importSigningKey(jwkJson: string): Promise<CryptoKey> {
  const jwk = JSON.parse(jwkJson)
  // An AKP key imports only with its alg, so it stays. workerd rejects alg
  // "Ed25519" on OKP import, so it goes. The algorithm is explicit either way.
  if (jwk.kty === 'AKP') return crypto.subtle.importKey('jwk', jwk, { name: 'ML-DSA-65' }, false, ['sign'])
  const { alg: _alg, ...okp } = jwk
  return crypto.subtle.importKey('jwk', okp, { name: 'Ed25519' }, false, ['sign'])
}

export async function getPublicJWK(jwkJson: string): Promise<PublicJwk> {
  const jwk = JSON.parse(jwkJson)
  if (jwk.kty === 'AKP') {
    // RFC 9964: the thumbprint members are alg, kty and pub.
    const kid = await calculateThumbprint({ kty: 'AKP', alg: jwk.alg, pub: jwk.pub } as JsonWebKey)
    return { kty: 'AKP', alg: jwk.alg, kid, pub: jwk.pub }
  }
  const { d: _d, key_ops: _ops, ext: _ext, ...rest } = jwk
  const publicJwk = { ...rest, key_ops: ['verify'], alg: rest.alg ?? 'Ed25519' }
  const kid = await calculateThumbprint(publicJwk)
  return { ...publicJwk, kid }
}

/**
 * The private JWK (JSON) that signs the agent token: SIGNING_KEY_ML_DSA_65
 * when it is set, SIGNING_KEY (Ed25519) when it is not.
 */
export function agentTokenSigningKey(env: Pick<Env, 'SIGNING_KEY' | 'SIGNING_KEY_ML_DSA_65'>): string {
  return env.SIGNING_KEY_ML_DSA_65 || env.SIGNING_KEY
}

/**
 * /.well-known/jwks.json: the Ed25519 key, and the ML-DSA-65 key when
 * SIGNING_KEY_ML_DSA_65 is set. The Ed25519 key stays published while agent
 * tokens it signed can still be live.
 */
export async function publishedKeys(env: Pick<Env, 'SIGNING_KEY' | 'SIGNING_KEY_ML_DSA_65'>): Promise<PublicJwk[]> {
  const keys = [await getPublicJWK(env.SIGNING_KEY)]
  if (env.SIGNING_KEY_ML_DSA_65) keys.push(await getPublicJWK(env.SIGNING_KEY_ML_DSA_65))
  return keys
}

/** Signs with the key's own algorithm (Ed25519 or ML-DSA-65); header.alg must name it. */
export async function signJWT(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const h = b64urlEncode(enc.encode(JSON.stringify(header)))
  const p = b64urlEncode(enc.encode(JSON.stringify(payload)))
  const sig = await crypto.subtle.sign({ name: privateKey.algorithm.name }, privateKey, enc.encode(`${h}.${p}`))
  return `${h}.${p}.${b64urlEncode(new Uint8Array(sig))}`
}
