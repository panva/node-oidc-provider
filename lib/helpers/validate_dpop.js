import * as crypto from 'node:crypto';

import {
  calculateJwkThumbprint,
  EmbeddedJWK,
  jwtVerify,
} from 'jose';
import assertProviderContext from './assert_provider_context.js';
import { CHALLENGE_OK_WINDOW } from './challenge.js';
import { boolean } from './configuration_result.js';
import epochTime from './epoch_time.js';
import { InvalidDpopProof, InvalidGrant, UseDpopNonce } from './errors.js';
import instance from './weak_cache.js';

/** @import { DPoPValidationResult as PublicDPoPValidationResult } from '../../types/native-grants.js' */
/** @import { TokenEndpointGrantContext } from '../provider.js' */
/** @import { Provider } from '../../types/index.js' */
/** @import { OIDCProviderErrorConstructor } from './sender_constraints.js' */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {{
 *   thumbprint: string;
 *   jti: string;
 *   iat: number;
 * }} DPoPValidationResult
 */

const weakMap = new WeakMap();
const combinedReplayChecks = new WeakMap();

export function getDpopJwt(provider, ctx) {
  assertProviderContext(provider, ctx);

  return weakMap.get(ctx)?.jwt;
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {PublicDPoPValidationResult | undefined} dPoP
 * @param {string} clientId
 * @param {OIDCProviderErrorConstructor} [ErrorClass=InvalidGrant] Defaults to errors.InvalidGrant.
 * @returns {Promise<void>}
 */
export async function checkDpopReplay(provider, ctx, dPoP, clientId, ErrorClass = InvalidGrant) {
  assertProviderContext(provider, ctx);

  if (!dPoP || instance(provider).features.dPoP.allowReplay) {
    return;
  }

  // Combined mode checks replay during authentication and later token binding.
  const combined = ctx.oidc.clientAttestation?.method === 'dpop_combined'
    && ctx.oidc.client.clientId === clientId
    && weakMap.get(ctx)?.result === dPoP;

  if (combined && combinedReplayChecks.get(ctx) === dPoP) {
    return;
  }

  const unique = await provider.ReplayDetection.unique(
    clientId,
    dPoP.jti,
    // Cover future clock skew and the inclusive final second of the iat acceptance window.
    epochTime() + (2 * CHALLENGE_OK_WINDOW) + 1,
  );

  ctx.assert(unique, new ErrorClass('DPoP proof JWT Replay detected'));

  if (combined) {
    combinedReplayChecks.set(ctx, dPoP);
  }
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {string | undefined} [accessToken]
 * @returns {Promise<PublicDPoPValidationResult | undefined>}
 */
export default async function validateDpop(provider, ctx, accessToken) {
  assertProviderContext(provider, ctx);

  if (weakMap.has(ctx)) {
    const { result, jwt } = weakMap.get(ctx);
    if (accessToken && jwt.payload.ath !== crypto.hash('sha256', accessToken, 'base64url')) {
      throw new InvalidDpopProof('DPoP proof ath mismatch');
    }
    return result;
  }

  const {
    features: { dPoP: dPoPConfig },
    dPoPSigningAlgValues,
  } = instance(provider).configuration;

  if (!dPoPConfig.enabled) {
    return undefined;
  }

  const proof = ctx.get('DPoP');

  if (!proof) {
    return undefined;
  }

  const { DPoPNonces } = instance(provider);

  const requireNonce = boolean(dPoPConfig.requireNonce(ctx), 'features.dPoP.requireNonce');
  if (requireNonce && !DPoPNonces) {
    throw new Error('features.dPoP.nonceSecret configuration is missing');
  }

  const nextNonce = DPoPNonces?.nextChallenge();
  let payload;
  let protectedHeader;
  let jwt;
  try {
    jwt = await jwtVerify(proof, EmbeddedJWK, { algorithms: dPoPSigningAlgValues, typ: 'dpop+jwt' });
    ({ protectedHeader, payload } = jwt);

    if (typeof payload.iat !== 'number' || !payload.iat) {
      throw new InvalidDpopProof('DPoP proof must have a iat number property');
    }

    if (typeof payload.jti !== 'string' || !payload.jti) {
      throw new InvalidDpopProof('DPoP proof must have a jti string property');
    }

    if (payload.nonce !== undefined && typeof payload.nonce !== 'string') {
      throw new InvalidDpopProof('DPoP proof nonce must be a string');
    }

    if (!payload.nonce) {
      const now = epochTime();
      const diff = Math.abs(now - payload.iat);
      if (diff > CHALLENGE_OK_WINDOW) {
        if (nextNonce) {
          ctx.set('dpop-nonce', nextNonce);
          throw new UseDpopNonce('DPoP proof iat is not recent enough, use a DPoP nonce instead');
        }
        throw new InvalidDpopProof('DPoP proof iat is not recent enough');
      }
    } else if (!DPoPNonces) {
      throw new InvalidDpopProof('DPoP nonces are not supported');
    }

    if (payload.htm !== ctx.method) {
      throw new InvalidDpopProof('DPoP proof htm mismatch');
    }

    {
      const expected = new URL(ctx.oidc.urlFor(ctx.oidc.route)).href;
      if (typeof payload.htu !== 'string') {
        throw new InvalidDpopProof('DPoP proof htu mismatch');
      }
      const actual = URL.parse(payload.htu);
      if (!actual) {
        throw new InvalidDpopProof('DPoP proof htu mismatch');
      }
      actual.hash = '';
      actual.search = '';

      if (actual?.href !== expected) {
        throw new InvalidDpopProof('DPoP proof htu mismatch');
      }
    }

    if (accessToken) {
      const ath = crypto.hash('sha256', accessToken, 'base64url');
      if (payload.ath !== ath) {
        throw new InvalidDpopProof('DPoP proof ath mismatch');
      }
    }
  } catch (cause) {
    if (cause instanceof InvalidDpopProof || cause instanceof UseDpopNonce) {
      throw cause;
    }
    throw new InvalidDpopProof('invalid DPoP key binding', { cause });
  }

  if (!payload.nonce && requireNonce) {
    ctx.set('dpop-nonce', nextNonce);
    throw new UseDpopNonce('nonce is required in the DPoP proof');
  }

  if (payload.nonce && !DPoPNonces.checkChallenge(payload.nonce)) {
    ctx.set('dpop-nonce', nextNonce);
    throw new UseDpopNonce('invalid nonce in DPoP proof');
  }

  if (payload.nonce !== nextNonce) {
    ctx.set('dpop-nonce', nextNonce);
  }

  const thumbprint = await calculateJwkThumbprint(protectedHeader.jwk);

  const result = { thumbprint, jti: payload.jti, iat: payload.iat };
  weakMap.set(ctx, { result, jwt });

  return result;
}
