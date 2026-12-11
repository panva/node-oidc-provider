import assertProviderContext from './assert_provider_context.js';
import { account } from './configuration_result.js';
import { InvalidGrant } from './errors.js';
import revoke from './revoke.js';
import instance from './weak_cache.js';

/** @import { ClientBoundGrantSource as PublicClientBoundGrantSource, ConsumableGrantSource as PublicConsumableGrantSource, GrantSourceModel as PublicGrantSourceModel } from '../../types/native-grants.js' */
/** @import { TokenEndpointGrantContext } from '../provider.js' */
/** @import { Grant, Account, Provider } from '../../types/index.js' */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {{clientId?: string | undefined}} ClientBoundGrantSource
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {{
 *   consumed?: unknown;
 *   grantId?: string | undefined;
 *   consume(): Promise<void>;
 * }} ConsumableGrantSource
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @template {PublicClientBoundGrantSource} Source
 * @typedef {{
 *   find(value: string, options: {ignoreExpiration: true}): Promise<Source | undefined>;
 * }} GrantSourceModel
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @template {PublicClientBoundGrantSource} Source
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {PublicGrantSourceModel<Source>} Model
 * @param {string} value
 * @param {string} label
 * @returns {Promise<Source>}
 */
export async function findGrantSource(provider, ctx, Model, value, label) {
  assertProviderContext(provider, ctx);

  const source = await Model.find(value, { ignoreExpiration: true });

  if (!source) {
    throw new InvalidGrant(`${label} not found`);
  }

  if (source.clientId !== ctx.oidc.client.clientId) {
    throw new InvalidGrant('client mismatch');
  }

  return source;
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @template {PublicConsumableGrantSource} Source
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {Source} source The source may carry additional fields defined by the grant implementation.
 * @param {string} label
 * @returns {Promise<void>}
 */
export async function consumeGrantSource(provider, ctx, source, label) {
  assertProviderContext(provider, ctx);

  if (source.consumed) {
    await revoke(ctx, source.grantId);
    throw new InvalidGrant(`${label} already consumed`);
  }

  await source.consume();
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {string} grantId
 * @returns {Promise<Grant>}
 */
export async function validateGrant(provider, ctx, grantId) {
  assertProviderContext(provider, ctx);

  const grant = await provider.Grant.find(grantId, {
    ignoreExpiration: true,
  });

  if (!grant) {
    throw new InvalidGrant('grant not found');
  }

  if (grant.isExpired) {
    throw new InvalidGrant('grant is expired');
  }

  if (grant.clientId !== ctx.oidc.client.clientId) {
    throw new InvalidGrant('client mismatch');
  }

  return grant;
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {string} accountId
 * @param {object | undefined} [source]
 * @returns {Promise<Account | undefined>}
 */
export async function findAccount(provider, ctx, accountId, source) {
  assertProviderContext(provider, ctx);

  return account(await instance(provider).configuration.findAccount(ctx, accountId, source));
}
