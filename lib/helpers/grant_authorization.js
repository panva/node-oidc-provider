import { resolveRequestedResources as resolveResources } from '../shared/check_resource.js';
import assertProviderContext from './assert_provider_context.js';
import { grantedResourceScope } from './combined_scope.js';
import { resourceServer as validateResourceServer } from './configuration_result.js';
import { InvalidScope, InvalidTarget } from './errors.js';
import normalizeAuthorizationDetails from './normalize_authorization_details.js';
import resolveResource from './resolve_resource.js';
import instance from './weak_cache.js';

export function validateClientScope(provider, ctx, scopes = ctx.oidc.requestParamScopes) {
  assertProviderContext(provider, ctx);

  if (typeof scopes === 'string') {
    scopes = new Set(scopes.split(' '));
  } else if (!(scopes instanceof Set)) {
    scopes = new Set(scopes);
  }

  const { client } = ctx.oidc;
  if (client.scope) {
    const allowList = new Set(client.scope.split(' '));
    const statics = instance(provider).configuration.scopes;

    for (const scope of scopes) {
      if (statics.has(scope) && !allowList.has(scope)) {
        throw new InvalidScope('requested scope is not allowed', scope);
      }
    }
  }

  return scopes;
}

export function resolveRequestedResources(provider, ctx) {
  return resolveResources(provider, ctx);
}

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
