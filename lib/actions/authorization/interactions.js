import camelCase from '../../helpers/_/camel_case.js';
import upperFirst from '../../helpers/_/upper_first.js';
import { grantedResourceScope } from '../../helpers/combined_scope.js';
import { boolean, positiveInteger } from '../../helpers/configuration_result.js';
import * as errors from '../../helpers/errors.js';
import nanoid from '../../helpers/nanoid.js';
import instance from '../../helpers/weak_cache.js';

const errorMap = { ...errors };

export default async function interactions(ctx, next) {
  const { oidc } = ctx;
  let failedCheck;
  let prompt;

  const { policy, url: interactionUrl } = instance(oidc.provider).configuration.interactions;

  for (const { name, checks, details: promptDetails } of policy) {
    let results = (await Promise.all([...checks].map(async ({
      reason, description, error, details, check,
    }) => {
      if (boolean(
        await check(ctx),
        `interactions.policy.${name}.checks.${reason}.check`,
      )) {
        return {
          [reason]: { error, description, details: await details(ctx) },
        };
      }

      return undefined;
    }))).filter(Boolean);

    if (results.length) {
      results = Object.assign({}, ...results);
      prompt = {
        name,
        reasons: Object.keys(results),
        details: Object.assign(
          {},
          await promptDetails(ctx),
          ...Object.values(results).map((r) => r.details),
        ),
      };

      const [[, { error, description }]] = Object.entries(results);
      failedCheck = {
        error: error || 'interaction_required',
        error_description: description || 'interaction is required from the end-user',
      };
      break;
    }
  }

  // no interaction requested
  if (!prompt) {
    // check there's an accountId to continue
    if (!oidc.session.accountId) {
      throw new errors.AccessDenied(undefined, 'authorization request resolved without requesting interactions but no account id was resolved');
    }

    // check there's something granted to continue
    // if only claims parameter is used then it must be combined with openid scope anyway
    // when no scope parameter was provided and none is injected by the AS policy access is
    // denied rather then issuing a code/token without scopes
    const oidcScope = oidc.grant.getOIDCScopeFiltered(oidc.requestParamOIDCScopes);
    if (
      !oidcScope
      && Object.values(oidc.resourceServers)
        .every(
          (resourceServer) => !grantedResourceScope(
            oidc.grant, resourceServer, oidc.requestParamScopes,
          ),
        )
      && !oidc.params.authorization_details
    ) {
      throw new errors.AccessDenied(undefined, 'authorization request resolved without requesting interactions but no scope was granted');
    }

    if (oidc.requestParamOIDCScopes.has('openid') && !oidcScope.split(' ').includes('openid')) {
      throw new errors.AccessDenied(undefined, 'authorization request resolved without granting the openid scope');
    }

    oidc.provider.emit('authorization.accepted', ctx);
    await next();
    return;
  }

  // if interaction needed but prompt=none => throw;
  try {
    if (oidc.promptPending('none')) {
      const className = upperFirst(camelCase(failedCheck.error));
      if (errorMap[className]) {
        throw new errorMap[className](failedCheck.error_description);
      }
      throw new errors.CustomOIDCProviderError(failedCheck.error, failedCheck.error_description);
    }
  } catch (err) {
    const code = /^(code|device)_/.test(oidc.route) ? 400 : 303;
    err.status = code;
    err.statusCode = code;
    err.expose = true;
    throw err;
  }

  const uid = nanoid();

  const cookieOptions = instance(oidc.provider).configuration.cookies.short;
  const resumeRouteName = /^(code|device)_/.test(oidc.route) ? 'device_resume' : 'resume';
  const returnTo = oidc.urlFor(resumeRouteName, {
    uid,
  });

  const interactionSession = new oidc.provider.Interaction(uid, {
    returnTo,
    prompt,
    lastSubmission: oidc.result,
    accountId: oidc.session.accountId,
    params: oidc.params.toPlainObject(),
    trusted: oidc.trusted,
    session: oidc.session,
    grant: oidc.grant,
    cid: oidc.entities.Interaction?.cid || nanoid(),
    deviceCode: oidc.deviceCode?.jti,
    parJti: oidc.entities.PushedAuthorizationRequest?.jti || oidc.entities.Interaction?.parJti,
  });

  let ttl = instance(ctx.oidc.provider).configuration.ttl.Interaction;

  if (typeof ttl === 'function') {
    ttl = ttl(ctx, interactionSession);
  }

  ttl = positiveInteger(ttl, 'ttl.Interaction');

  await interactionSession.save(ttl);
  ctx.oidc.entity('Interaction', interactionSession);

  const destination = await interactionUrl(ctx, interactionSession);

  ctx.cookies.set(
    oidc.provider.cookieName('interaction'),
    uid,
    {
      path: new URL(destination, ctx.oidc.issuer).pathname,
      ...cookieOptions,
      maxAge: ttl * 1000,
    },
  );

  ctx.cookies.set(
    oidc.provider.cookieName('resume'),
    uid,
    {
      ...cookieOptions,
      path: new URL(returnTo).pathname,
      domain: undefined,
      httpOnly: true,
      maxAge: ttl * 1000,
    },
  );

  oidc.provider.emit('interaction.started', ctx, prompt);
  ctx.status = 303;
  ctx.redirect(destination);
}

const resumeRoutes = new Set(['resume', 'device_resume']);

export function interactionEmit(ctx, next) {
  if (resumeRoutes.has(ctx.oidc.route)) {
    ctx.oidc.provider.emit('interaction.ended', ctx);
  }

  return next();
}
