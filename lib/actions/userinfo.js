import difference from '../helpers/_/difference.js';
import { urlencoded as parseBody } from '../shared/selective_body.js';
import rejectDupes from '../shared/reject_dupes.js';
import paramsMiddleware from '../shared/assemble_params.js';
import noCache from '../shared/no_cache.js';
import filterClaims, { getEffectiveRejectedClaims } from '../helpers/filter_claims.js';
import isValidScope from '../helpers/is_valid_scope.js';
import { InvalidRequest, InvalidToken, InsufficientScope } from '../helpers/errors.js';
import getCtxAccountClaims from '../helpers/account_claims.js';
import getSetWWWAuthenticateHeader from '../shared/set_www_authenticate_header.js';
import {
  getValidateAccessToken,
  loadAccessTokenAccount,
  loadAccessTokenClient,
  loadAccessTokenGrant,
} from '../shared/access_token.js';

const PARAM_LIST = new Set([
  'scope',
  'access_token',
]);

const validateAccessToken = getValidateAccessToken({
  afterFind(_ctx, accessToken) {
    if (!accessToken.scopes.size || !accessToken.scopes.has('openid')) {
      throw new InsufficientScope('access token missing openid scope', 'openid');
    }
  },
});

export default [
  noCache,

  getSetWWWAuthenticateHeader(),

  parseBody,
  paramsMiddleware.bind(undefined, PARAM_LIST),
  rejectDupes.bind(undefined, { only: new Set(['scope']) }),

  validateAccessToken,

  function validateAudience(ctx, next) {
    const { oidc: { entities: { AccessToken: accessToken } } } = ctx;

    if (accessToken.aud !== undefined) {
      throw new InvalidToken('token audience prevents accessing the userinfo endpoint');
    }

    return next();
  },

  async function validateScope(ctx, next) {
    if (ctx.oidc.params.scope) {
      if (!isValidScope(ctx.oidc.params.scope)) {
        throw new InvalidRequest('scope contains invalid characters');
      }

      const missing = difference(ctx.oidc.params.scope.split(' '), [...ctx.oidc.accessToken.scopes]);

      if (missing.length !== 0) {
        throw new InsufficientScope('access token missing requested scope', missing.join(' '));
      }
    }
    await next();
  },

  loadAccessTokenClient,
  loadAccessTokenAccount,
  loadAccessTokenGrant,

  async function respond(ctx) {
    const { accessToken, client, grant, params } = ctx.oidc;
    const requestedScopes = (params.scope || accessToken.scope).split(' ');
    if (!grant.getOIDCScopeFiltered(['openid'])) {
      throw new InsufficientScope('access token missing openid scope', 'openid');
    }
    const scope = grant.getOIDCScopeFiltered(requestedScopes);
    if (params.scope) {
      const missing = difference(requestedScopes, scope.split(' '));
      if (missing.length) {
        throw new InsufficientScope('access token missing requested scope', missing.join(' '));
      }
    }
    const claims = filterClaims(accessToken.claims, 'userinfo', grant);
    const claimMask = { ...claims, sub: null };
    const rejected = getEffectiveRejectedClaims(grant);

    if (client.userinfoSignedResponseAlg || client.userinfoEncryptedResponseAlg) {
      const token = new ctx.oidc.provider.IdToken(
        await getCtxAccountClaims(ctx, 'userinfo', scope, claims, rejected),
        { ctx },
      );

      token.scope = scope;
      token.mask = claimMask;
      token.rejected = rejected;

      ctx.body = await token.issue({
        expiresAt: ctx.oidc.accessToken.exp,
        use: 'userinfo',
      });
      ctx.type = 'application/jwt; charset=utf-8';
    } else {
      const mask = new ctx.oidc.provider.Claims(
        await getCtxAccountClaims(ctx, 'userinfo', scope, claims, rejected),
        { ctx },
      );

      mask.scope(scope);
      mask.mask(claimMask);
      mask.rejected(rejected);

      ctx.body = await mask.result();
    }
  },
];
