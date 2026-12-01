import { checkAttestBinding } from '../helpers/check_attest_binding.js';
import { boolean } from '../helpers/configuration_result.js';
import { InvalidRequest } from '../helpers/errors.js';
import normalizeAuthorizationDetails from '../helpers/normalize_authorization_details.js';
import { findToken } from '../helpers/token_find.js';
import presence from '../helpers/validate_presence.js';
import instance from '../helpers/weak_cache.js';
import { getAccessTokenScope } from '../shared/access_token.js';
import paramsMiddleware from '../shared/assemble_params.js';
import clientAuth, { getClientAuthParams } from '../shared/client_auth.js';
import noCache from '../shared/no_cache.js';
import rejectDupes from '../shared/reject_dupes.js';
import rejectStructuredTokens from '../shared/reject_structured_tokens.js';
import { urlencoded as parseBody } from '../shared/selective_body.js';

const introspectable = new Set(['AccessToken', 'ClientCredentials', 'RefreshToken']);
const JWT = 'application/token-introspection+jwt';

async function getIntrospectionScope(ctx, token, client, resolveResourceIndicator) {
  const { grant } = ctx.oidc;
  if (token.kind !== 'AccessToken' || !grant || !token.scope) return token.scope;
  if (token.aud === undefined) return getAccessTokenScope(token, grant);
  if (resolveResourceIndicator === undefined) return token.scope;

  const scopes = token.scopes;
  const overlappingRejection = Object.keys(grant.rejected?.resources ?? {}).some((resource) => (
    grant.getRejectedResourceScope(resource).split(' ').some((scope) => scopes.has(scope))
  ));
  if (!overlappingRejection) return token.scope;

  if (typeof resolveResourceIndicator !== 'function') {
    throw new TypeError('features.introspection.resolveResourceIndicator must be a function');
  }
  const resource = await resolveResourceIndicator(ctx, token, client);
  if (resource === undefined) return undefined;
  if (typeof resource !== 'string' || !resource) {
    throw new TypeError('features.introspection.resolveResourceIndicator must return a non-empty string or undefined');
  }

  return getAccessTokenScope(token, grant, resource);
}

export default [
  noCache,
  parseBody,
  function assembleTokenParams(ctx, next) {
    const params = new Set(['token', 'token_type_hint', ...getClientAuthParams(ctx)]);
    return paramsMiddleware(params, ctx, next);
  },
  ...clientAuth,
  rejectDupes.bind(undefined, {}),

  async function validateTokenPresence(ctx, next) {
    presence(ctx, 'token');
    await next();
  },

  rejectStructuredTokens,

  async function jwtIntrospectionResponse(ctx, next) {
    const { provider } = ctx.oidc;
    const { features: { jwtIntrospection } } = instance(provider).configuration;
    if (jwtIntrospection.enabled) {
      const { client } = ctx.oidc;

      const {
        introspectionEncryptedResponseAlg: encrypt,
        introspectionSignedResponseAlg: sign,
      } = client;

      const accepts = ctx.accepts('json', JWT);
      if (encrypt && accepts !== JWT) {
        throw new InvalidRequest(`introspection must be requested with Accept: ${JWT} for this client`);
      }

      await next();

      if ((encrypt || sign) && accepts === JWT) {
        const token = new provider.IdToken({}, { ctx });
        token.extra = {
          token_introspection: ctx.body,
          aud: ctx.body.aud,
        };

        ctx.body = await token.issue({ use: 'introspection' });
        ctx.type = 'application/token-introspection+jwt; charset=utf-8';
      }
    } else {
      await next();
    }
  },

  async function renderTokenResponse(ctx) {
    const { params, provider } = ctx.oidc;
    const {
      pairwiseIdentifier,
      features: { introspection: { allowedPolicy, resolveResourceIndicator }, richAuthorizationRequests },
    } = instance(provider).configuration;

    ctx.body = { active: false };

    const token = await findToken(provider, params.token, params.token_type_hint);

    if (!token?.isValid) {
      return;
    }

    if (token.grantId) {
      const grant = await provider.Grant.find(token.grantId, {
        ignoreExpiration: true,
      });

      if (!grant) return;
      if (grant.isExpired) return;
      if (grant.clientId !== token.clientId) return;
      if (grant.accountId !== token.accountId) return;

      ctx.oidc.entity('Grant', grant);
    }

    if (introspectable.has(token.kind)) {
      ctx.oidc.entity(token.kind, token);
    } else {
      return;
    }

    if (
      token.kind === 'RefreshToken'
      && ctx.oidc.client.clientId === token.clientId
      && ['attest_jwt_client_auth', 'attest_jwt_client_auth_dpop'].includes(ctx.oidc.client.clientAuthMethod)
    ) {
      try {
        await checkAttestBinding(ctx, token);
      } catch {
        return;
      }
    }

    if (!boolean(
      await allowedPolicy(ctx, ctx.oidc.client, token),
      'features.introspection.allowedPolicy',
    )) {
      return;
    }

    const client = token.clientId === ctx.oidc.client.clientId
      ? ctx.oidc.client
      : await provider.Client.find(token.clientId);
    if (!client) return;

    const scope = await getIntrospectionScope(ctx, token, client, resolveResourceIndicator);
    if (token.scope && (scope === undefined || (scope === '' && !token.rar?.length))) return;

    if (token.accountId) {
      ctx.body.sub = client.subjectType === 'pairwise'
        ? await pairwiseIdentifier(ctx, token.accountId, client)
        : token.accountId;
    }

    Object.assign(ctx.body, {
      ...token.extra,
      active: true,
      client_id: token.clientId,
      exp: token.exp,
      iat: token.iat,
      sid: token.sid,
      iss: provider.issuer,
      jti: token.jti !== params.token ? token.jti : undefined,
      aud: token.aud,
      authorization_details: token.rar
        ? normalizeAuthorizationDetails(
          await richAuthorizationRequests.authorizationDetailsForIntrospection(ctx, token),
        ) : undefined,
      scope: scope || undefined,
      cnf: token.isSenderConstrained() ? {} : undefined,
      token_type: token.kind !== 'RefreshToken' ? token.tokenType : undefined,
    });

    if (token['x5t#S256']) {
      ctx.body.cnf['x5t#S256'] = token['x5t#S256'];
    }

    if (token.jkt) {
      ctx.body.cnf.jkt = token.jkt;
    }
  },
];
