import {
  createBlindPassVerifier,
  WorkersKVSpendStore,
  type DurableObjectNamespaceLike,
} from '../../verifier.ts';
export { BlindPassSpendStoreDO } from './SpendStoreDO.ts';

export interface Env {
  SPEND_STORE: DurableObjectNamespaceLike;
  BLINDPASS_ISSUER_NAME: string;
  BLINDPASS_ISSUER_SPKI: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const verifier = await createBlindPassVerifier({
      issuerName: env.BLINDPASS_ISSUER_NAME,
      tokenKeySpkiB64url: env.BLINDPASS_ISSUER_SPKI,
      spendStore: new WorkersKVSpendStore(env.SPEND_STORE, { shards: 16 }),
      claimTtlSeconds: 15,
    });

    const { denied, result } = await verifier.gateRequest(request);
    if (denied || !result.ok) return denied ?? new Response('Unauthorized', { status: 401 });

    return Response.json({
      access: 'granted',
      verifiedNonce: result.nonceHex,
      identityReceived: null,
    });
  },
};
