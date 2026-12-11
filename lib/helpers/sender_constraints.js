import { InvalidGrant } from './errors.js';
import instance from './weak_cache.js';
import assertProviderContext from './assert_provider_context.js';

/** @import { DPoPValidationResult as PublicDPoPValidationResult } from '../../types/native-grants.js' */
/** @import * as crypto from 'node:crypto' */
/** @import { TokenEndpointGrantContext } from '../provider.js' */
/** @import { Provider } from '../../types/index.js' */
/** @import * as errors from './errors.js' */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {new (...args: any[]) => errors.OIDCProviderError} OIDCProviderErrorConstructor
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {OIDCProviderErrorConstructor} [ErrorClass=InvalidGrant] Defaults to errors.InvalidGrant.
 * @returns {string | crypto.X509Certificate | undefined}
 */
export function checkMtlsCert(provider, ctx, ErrorClass = InvalidGrant) {
  assertProviderContext(provider, ctx);

  if (ctx.oidc.client.tlsClientCertificateBoundAccessTokens) {
    const certificate = instance(provider).configuration.features.mTLS.getCertificate(ctx);
    if (!certificate) {
      throw new ErrorClass('mutual TLS client certificate not provided');
    }
    return certificate;
  }
  return undefined;
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {PublicDPoPValidationResult | undefined} dPoP
 * @param {OIDCProviderErrorConstructor} [ErrorClass=InvalidGrant] Defaults to errors.InvalidGrant.
 * @returns {void}
 */
export function checkDpopRequired(provider, ctx, dPoP, ErrorClass = InvalidGrant) {
  assertProviderContext(provider, ctx);

  if (!dPoP && ctx.oidc.client.dpopBoundAccessTokens) {
    throw new ErrorClass('DPoP proof JWT not provided');
  }
}
