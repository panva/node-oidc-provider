import { resolveRequestedResources as resolveResources } from '../shared/check_resource.js';
import assertProviderContext from './assert_provider_context.js';
import { grantedResourceScope } from './combined_scope.js';
import { resourceServer as validateResourceServer } from './configuration_result.js';
import { InvalidScope, InvalidTarget } from './errors.js';
import normalizeAuthorizationDetails from './normalize_authorization_details.js';
import resolveResource from './resolve_resource.js';
import instance from './weak_cache.js';

/** @import { AuthorizationDetailsSource as PublicAuthorizationDetailsSource, ResourceGrantSource as PublicResourceGrantSource } from '../../types/native-grants.js' */
/** @import { TokenEndpointGrantContext } from '../provider.js' */
/** @import { AccessToken, ClientCredentials, Grant, ClaimsParameter, AuthorizationDetail, ResourceServerInstance, Provider } from '../../types/index.js' */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {{
 *   readonly scopes: Set<string>;
 *   claims?: ClaimsParameter | undefined;
 *   resource?: string | string[] | undefined;
 * }} ResourceGrantSource
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @typedef {{rar?: readonly AuthorizationDetail[] | undefined}} AuthorizationDetailsSource
 */

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {string | Iterable<string>} [scopes]
 * @returns {Set<string>}
 */
export function validateClientScope(provider, ctx, scopes = ctx.oidc.requestParamScopes) {
  assertProviderContext(provider, ctx);

  const scopeSet = typeof scopes === 'string'
    ? new Set(scopes.split(' '))
    : scopes instanceof Set ? scopes : new Set(scopes);

  const { client } = ctx.oidc;
  if (client.scope) {
    const allowList = new Set(client.scope.split(' '));
    const statics = instance(provider).configuration.scopes;

    for (const scope of scopeSet) {
      if (statics.has(scope) && !allowList.has(scope)) {
        throw new InvalidScope('requested scope is not allowed', scope);
      }
    }
  }

  return scopeSet;
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @returns {Promise<ResourceServerInstance[]>}
 */
export function resolveRequestedResources(provider, ctx) {
  return resolveResources(provider, ctx);
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {PublicResourceGrantSource} source
 * @param {AccessToken} token
 * @param {Grant} grant
 * @param {Set<string> | undefined} [scope]
 * @returns {Promise<string | undefined>}
 */
export async function resolveAndApplyResource(provider, ctx, source, token, grant, scope) {
  assertProviderContext(provider, ctx);

  const {
    userinfo,
    resourceIndicators,
  } = instance(provider).configuration.features;

  const scopes = scope || source.scopes;
  const oidcScope = grant.getOIDCScopeFiltered(scopes);
  const resource = await resolveResource(
    ctx, source, { userinfo, resourceIndicators }, new Set(oidcScope.split(' ')),
  );

  if (resource) {
    const resourceServerInfo = validateResourceServer(
      await resourceIndicators.getResourceServerInfo(ctx, resource, ctx.oidc.client),
    );
    token.resourceServer = new provider.ResourceServer(resource, resourceServerInfo);
    token.scope = grantedResourceScope(grant, token.resourceServer, scopes);
  } else {
    if (
      !oidcScope && grant.getRejectedOIDCScope().split(' ').some((scope) => scope && scopes.has(scope))
    ) {
      throw new InvalidScope('no requested scope is granted');
    }
    token.claims = source.claims;
    token.scope = oidcScope;
  }

  return resource;
}

export function assertResourceAuthorization(token, grant, scopes) {
  if (
    token.resourceServer && !token.scope && !token.rar?.length
    && grant.getRejectedResourceScope(token.resourceServer.identifier())
    && !grant.getResourceScopeFiltered(token.resourceServer.identifier(), scopes)
  ) {
    throw new InvalidTarget('no requested scope is granted for the selected resource');
  }
}

/**
 * @experimental Not covered by semantic versioning conventions.
 * @param {Provider} provider
 * @param {TokenEndpointGrantContext} ctx
 * @param {AccessToken | ClientCredentials} token
 * @param {PublicAuthorizationDetailsSource | undefined} [source]
 * @returns {Promise<void>}
 */
export async function applyAuthorizationDetails(provider, ctx, token, source) {
  assertProviderContext(provider, ctx);

  if (
    ctx.oidc.params.authorization_details !== undefined
    || source?.rar !== undefined
  ) {
    const { richAuthorizationRequests } = instance(provider).configuration.features;
    token.rar = normalizeAuthorizationDetails(
      await richAuthorizationRequests.authorizationDetailsForAccessToken(
        ctx,
        token,
        source,
        ctx.oidc.params.grant_type,
      ),
    );
  }
}
