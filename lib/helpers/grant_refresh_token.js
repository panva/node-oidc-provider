import assertProviderContext from './assert_provider_context.js';
import { boolean } from './configuration_result.js';
import { setRefreshTokenBindings } from './set_rt_bindings.js';
import instance from './weak_cache.js';

/** @import { TokenEndpointGrantContext } from '../provider.js' */
/** @import { AccessToken, RefreshToken, Provider } from '../../types/index.js' */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {object} source
 * @returns {Promise<boolean>}
 */
export async function shouldIssueRefreshToken(provider, ctx, source) {
  assertProviderContext(provider, ctx);

  return boolean(
    await instance(provider).configuration.issueRefreshToken(
      ctx,
      ctx.oidc.client,
      source,
    ),
    'issueRefreshToken',
  );
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {AccessToken} accessToken
 * @param {RefreshToken} refreshToken
 * @returns {Promise<void>}
 */
export function applyRefreshTokenBindings(provider, ctx, accessToken, refreshToken) {
  assertProviderContext(provider, ctx);
  return setRefreshTokenBindings(ctx, accessToken, refreshToken);
}
