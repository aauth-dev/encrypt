import { createHash } from 'node:crypto'
import { defineConfig } from 'vitest/config'
import { cloudflareTest } from '@cloudflare/vitest-plugin'

// Deterministic test keys; the deployed keys are secrets.
const TEST_SIGNING_KEY = JSON.stringify({"crv":"Ed25519","d":"PziIgOYP2lo0Oemy_iRbKFEgIe4kocfMQIKGjQIGv-0","x":"bzBPDoo8y1MVySZiwpAJJJ0dFxdBYbb0UMPKj0_jmao","kty":"OKP","alg":"Ed25519"})
const TEST_AGENT_KEY = JSON.stringify({"crv":"Ed25519","d":"rJY5TCP27fRqKKP61WOyCcivxPN1SRWqsVQ6Z5N4mno","x":"KAi9p0ZVmW2qWSrLpw1FSLvGNW9OR7BmuME3_7UukqY","kty":"OKP","alg":"Ed25519"})

/** SIGNING_KEY_ML_DSA_65 (kty AKP, RFC 9964): a fresh key per run, in the secret's shape. */
async function testMlDsaKey(): Promise<string> {
  const { privateKey } = (await crypto.subtle.generateKey({ name: 'ML-DSA-65' } as unknown as Algorithm, true, ['sign', 'verify'])) as CryptoKeyPair
  const { kty, alg, pub, priv } = (await crypto.subtle.exportKey('jwk', privateKey)) as JsonWebKey & { pub: string; priv: string }
  const kid = createHash('sha256').update(JSON.stringify({ alg, kty, pub })).digest('base64url')
  return JSON.stringify({ kty, alg, kid, pub, priv })
}

export default defineConfig(async () => ({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      // DEFAULT_RESOURCE is the fake messaging service, not a production host: the default comes from config.
      miniflare: { bindings: { SIGNING_KEY: TEST_SIGNING_KEY, SIGNING_KEY_ML_DSA_65: await testMlDsaKey(), AGENT_KEY: TEST_AGENT_KEY, DEFAULT_RESOURCE: 'https://secret.fake.test', REVOCATION_ISSUERS: 'https://ps.fake.test,https://ps-ml-dsa-44.fake.test,https://ps-ml-dsa-87.fake.test' } },
    }),
  ],
  test: { include: ['test/**/*.test.ts'] },
}))
