import { strict as assert } from 'node:assert';
import * as util from 'node:util';

import LRU from './helpers/lru.js';
import Koa from 'koa';

import ProviderConfiguration from './helpers/configuration.js';
import * as instance from './helpers/weak_cache.js';
import inititalizeKeyStore from './helpers/initialize_keystore.js';
import initializeAdapter from './helpers/initialize_adapter.js';
import initializeApp from './helpers/initialize_app.js';
import initializeClients from './helpers/initialize_clients.js';
import ResourceServerModel from './helpers/resource_server.js';
import combinedScope from './helpers/combined_scope.js';
import { isWebUri } from './helpers/valid_url.js';
import epochTime from './helpers/epoch_time.js';
import getClaims from './helpers/claims.js';
import getContext from './helpers/oidc_context.js';
import { SessionNotFound, OIDCProviderError } from './helpers/errors.js';
import * as models from './models/index.js';
import ServerChallenge from './helpers/challenge.js';
import als from './helpers/als.js';

/** @import {
 *   OIDCContext,
 *   Interaction,
 *   BackchannelAuthenticationRequest,
 *   Client,
 *   Grant,
 *   AccessToken,
 *   AuthorizationCode,
 *   ClientCredentials,
 *   DeviceCode,
 *   InitialAccessToken,
 *   ReplayDetection,
 *   PreAuthorizedCode,
 *   PushedAuthorizationRequest,
 *   RefreshToken,
 *   RegistrationAccessToken,
 *   Session,
 *   PromptDetail,
 *   TokenEndpointGrantParameters,
 *   InteractionResults,
 *   AuthorizationDetail,
 *   ResourceServer,
 *   ResourceServerInstance,
 *   UnknownObject,
 *   Configuration,
 *   Provider as PublicProvider,
 * } from '../types/index.js' */
/** @import { CanBePromise } from './index.js' */
/** @import * as errors from './helpers/errors.js' */
/** @import * as http from 'node:http' */
/** @import * as http2 from 'node:http2' */

/**
 * @typedef {{
 *     persistsLogout?: boolean | undefined;
 *     sid?: string | undefined;
 *     grantId?: string | undefined;
 * }} ClientAuthorizationStateShape
 */

/**
 * @typedef {{
 *     name: "login" | "consent" | string;
 *     reasons: string[];
 *     details: UnknownObject;
 * }} PromptDetailShape
 */

/**
 * @typedef {Koa.ParameterizedContext<
 *     Koa.DefaultState,
 *     Koa.DefaultContext & {
 *         oidc: OIDCContext;
 *     }
 * >} KoaContextWithOIDC
 */

/**
 * @typedef {UnknownObject & {
 *     grant_type: string;
 *     scope?: string | undefined;
 *     resource?: string | string[] | undefined;
 *     authorization_details?: string | undefined;
 * }} TokenEndpointGrantParametersShape
 */

/**
 * Context passed to a handler registered with `Provider.registerGrantType()`.
 *
 * @template {object} [Params=UnknownObject]
 * @typedef {KoaContextWithOIDC & {
 *     oidc: OIDCContext & {
 *         readonly provider: PublicProvider;
 *         readonly client: Client;
 *         readonly params: TokenEndpointGrantParameters & Params;
 *         readonly resourceServers: { [identifier: string]: ResourceServerInstance };
 *     };
 * }} TokenEndpointGrantContext
 */

/**
 * @typedef {{
 *     login?:
 *         | {
 *             remember?: boolean | undefined;
 *             accountId: string;
 *             ts?: number | undefined;
 *             amr?: string[] | undefined;
 *             acr?: string | undefined;
 *             [key: string]: unknown;
 *         }
 *         | undefined;

 *     consent?:
 *         | {
 *             grantId?: string | undefined;
 *             [key: string]: unknown;
 *         }
 *         | undefined;

 *     [key: string]: unknown;
 * }} InteractionResultsShape
 */


/**
 * Arguments emitted for each documented Provider event.
 *
 * @typedef {{
 *   ['access_token.destroyed']: [accessToken: AccessToken];
 *   ['access_token.saved']: [accessToken: AccessToken];
 *   ['access_token.issued']: [accessToken: AccessToken];
 *   ['authorization_code.consumed']: [authorizationCode: AuthorizationCode];
 *   ['authorization_code.destroyed']: [authorizationCode: AuthorizationCode];
 *   ['authorization_code.saved']: [authorizationCode: AuthorizationCode];
 *   ['authorization.accepted']: [ctx: KoaContextWithOIDC];
 *   ['authorization.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['authorization.success']: [ctx: KoaContextWithOIDC, response?: UnknownObject];
 *   ['backchannel.error']: [ctx: KoaContextWithOIDC, err: Error, client: Client, accountId: string, sid: string];
 *   ['backchannel.success']: [ctx: KoaContextWithOIDC, client: Client, accountId: string, sid: string];
 *   ['backchannel_authentication.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['backchannel_authentication_request.consumed']: [request: BackchannelAuthenticationRequest];
 *   ['backchannel_authentication_request.destroyed']: [request: BackchannelAuthenticationRequest];
 *   ['backchannel_authentication_request.saved']: [request: BackchannelAuthenticationRequest];
 *   ['challenge.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['jwks.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['client_credentials.destroyed']: [clientCredentials: ClientCredentials];
 *   ['client_credentials.saved']: [clientCredentials: ClientCredentials];
 *   ['client_credentials.issued']: [clientCredentials: ClientCredentials];
 *   ['code_verification.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['credential.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['device_authorization.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['device_authorization.success']: [ctx: KoaContextWithOIDC, body: UnknownObject];
 *   ['device_code.consumed']: [deviceCode: DeviceCode];
 *   ['device_code.destroyed']: [deviceCode: DeviceCode];
 *   ['device_code.saved']: [deviceCode: DeviceCode];
 *   ['device_resume.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['discovery.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['end_session.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['end_session.success']: [ctx: KoaContextWithOIDC];
 *   ['end_session_confirm.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['end_session_success.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['grant.destroyed']: [grant: Grant];
 *   ['grant.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['grant.revoked']: [ctx: KoaContextWithOIDC, grantId: string];
 *   ['grant.saved']: [grant: Grant];
 *   ['grant.success']: [ctx: KoaContextWithOIDC];
 *   ['initial_access_token.destroyed']: [token: InitialAccessToken];
 *   ['initial_access_token.saved']: [token: InitialAccessToken];
 *   ['interaction.destroyed']: [interaction: Interaction];
 *   ['interaction.ended']: [ctx: KoaContextWithOIDC];
 *   ['interaction.saved']: [interaction: Interaction];
 *   ['interaction.started']: [ctx: KoaContextWithOIDC, interaction: PromptDetail];
 *   ['introspection.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['replay_detection.destroyed']: [replayDetection: ReplayDetection];
 *   ['replay_detection.saved']: [replayDetection: ReplayDetection];
 *   ['openid_credential_issuer.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['pre_authorized_code.consumed']: [code: PreAuthorizedCode];
 *   ['pre_authorized_code.destroyed']: [code: PreAuthorizedCode];
 *   ['pre_authorized_code.saved']: [code: PreAuthorizedCode];
 *   ['pushed_authorization_request.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['pushed_authorization_request.success']: [ctx: KoaContextWithOIDC, client: Client];
 *   ['pushed_authorization_request.destroyed']: [pushedAuthorizationRequest: PushedAuthorizationRequest];
 *   ['pushed_authorization_request.saved']: [pushedAuthorizationRequest: PushedAuthorizationRequest];
 *   ['refresh_token.consumed']: [refreshToken: RefreshToken];
 *   ['refresh_token.destroyed']: [refreshToken: RefreshToken];
 *   ['refresh_token.saved']: [refreshToken: RefreshToken];
 *   ['registration_access_token.destroyed']: [registrationAccessToken: RegistrationAccessToken];
 *   ['registration_access_token.saved']: [registrationAccessToken: RegistrationAccessToken];
 *   ['registration_create.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['registration_create.success']: [ctx: KoaContextWithOIDC, client: Client];
 *   ['registration_delete.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['registration_delete.success']: [ctx: KoaContextWithOIDC, client: Client];
 *   ['registration_read.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['registration_update.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['registration_update.success']: [ctx: KoaContextWithOIDC, client: Client];
 *   ['revocation.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 *   ['server_error']: [ctx: KoaContextWithOIDC, err: Error];
 *   ['session.destroyed']: [session: Session];
 *   ['session.saved']: [session: Session];
 *   ['userinfo.error']: [ctx: KoaContextWithOIDC, err: errors.OIDCProviderError];
 * }} ProviderEventArguments
 */

const featuresDescriptor = {
  enumerable: true,
  configurable: true,
  get() { return this.configuration.features; },
};

export class Provider extends Koa {
  #AccessToken;

  #AuthorizationCode;

  #BaseToken;

  #Claims;

  #Client;

  #ClientCredentials;

  #DeviceCode;

  #BackchannelAuthenticationRequest;

  #Grant;

  #IdToken;

  #InitialAccessToken;

  #Interaction;

  #mountPath;

  #OIDCContext;

  #PreAuthorizedCode;

  #PushedAuthorizationRequest;

  #RefreshToken;

  #RegistrationAccessToken;

  #ReplayDetection;

  #Session;

  #exec;

  #int = Object.defineProperty({
    dynamicClients: new LRU({ maxSize: 100 }),
  }, 'features', featuresDescriptor);

  static {
    instance.setReader((provider) => {
      if (provider === null || (typeof provider !== 'object' && typeof provider !== 'function')) {
        return undefined;
      }
      return #int in provider ? provider.#int : undefined;
    });
  }

  /**
   * @public
   * @param {string} issuer
   * @param {Configuration} [setup]
   */
  constructor(issuer, setup) {
    assert(issuer, 'first argument must be the Issuer Identifier, i.e. https://op.example.com');
    assert.equal(typeof issuer, 'string', 'Issuer Identifier must be a string');
    assert(isWebUri(issuer), 'Issuer Identifier must be a valid web uri');

    const {
      pathname, host, protocol, search, hash, href,
    } = new URL(issuer);
    assert(host, 'Issuer Identifier must have a host component');
    assert(protocol, 'Issuer Identifier must have an URI scheme component');
    assert(!search && !href.endsWith('?'), 'Issuer Identifier must not have a query component');
    assert(!hash && !href.endsWith('#'), 'Issuer Identifier must not have a fragment component');

    super();

    /** @public @readonly @type {string} */
    this.issuer = issuer;

    const configuration = new ProviderConfiguration(setup);

    this.#int.configuration = configuration;

    if (Array.isArray(configuration.cookies.keys)) {
      if (configuration.cookies.keys.length) {
        this.keys = configuration.cookies.keys;
      }
    } else if (configuration.cookies.keys) {
      this.keys = configuration.cookies.keys;
    }

    if (
      configuration.features.dPoP.enabled
      && configuration.features.dPoP.nonceSecret !== undefined
    ) {
      try {
        this.#int.DPoPNonces = new ServerChallenge(configuration.features.dPoP.nonceSecret, 'DPoP');
      } catch (cause) {
        throw new TypeError('features.dPoP.nonceSecret secret must be a 32-byte Buffer instance', { cause });
      }
    }

    if (configuration.features.attestClientAuth.enabled) {
      try {
        this.#int.AttestChallenges = new ServerChallenge(
          configuration.features.attestClientAuth.challengeSecret,
          'OAuth-Client-Attestation-PoP',
        );
      } catch (cause) {
        throw new TypeError('features.attestClientAuth.challengeSecret secret must be a 32-byte Buffer instance', { cause });
      }
    }

    if (configuration.features.openid4vci.enabled) {
      try {
        this.#int.CNonceChallenges = new ServerChallenge(
          configuration.features.openid4vci.nonceSecret,
          'OpenID4VCI c_nonce',
        );
      } catch (cause) {
        throw new TypeError('features.openid4vci.nonceSecret secret must be a 32-byte Buffer instance', { cause });
      }
    }

    this.#int.responseModes = new Map();
    this.#int.grantTypeHandlers = new Map();
    this.#int.grantTypeDupes = new Map();
    this.#int.grantTypeParams = new Map([[undefined, new Set()]]);
    this.#int.BaseModel = models.getBaseModel(this);

    this.#mountPath = pathname.endsWith('/') ? pathname.slice(0, -1) : pathname;

    initializeAdapter.call(this, configuration.adapter);

    inititalizeKeyStore.call(this, configuration.jwks);
    delete configuration.jwks;

    this.#exec = initializeApp.call(this);
    Koa.prototype.use.call(this, this.#exec);

    initializeClients.call(this, configuration.clients);
    delete configuration.clients;
  }

  /**
   * @public
   * @param {string} name
   * @param {UnknownObject} [opt]
   * @returns {string}
   */
  urlFor(name, opt) {
    return new URL(this.pathFor(name, opt), this.issuer).href;
  }

  /**
   * @public
   * @template {object} [Params=UnknownObject]
   * @param {string} name
   * @param {(ctx: TokenEndpointGrantContext<Params>) => CanBePromise<void>} handler
   * @param {string | readonly string[] | ReadonlySet<string>} [params]
   * @param {string | readonly string[] | ReadonlySet<string>} [dupes]
   * @returns {void}
   */
  registerGrantType(name, handler, params, dupes) {
    this.#int.configuration.grantTypes.add(name);

    const { grantTypeHandlers, grantTypeParams, grantTypeDupes } = this.#int;

    const grantParams = new Set(['grant_type']);
    grantTypeHandlers.set(name, handler);

    if (dupes && typeof dupes === 'string') {
      grantTypeDupes.set(name, new Set([dupes]));
    } else if (dupes && (Array.isArray(dupes) || dupes instanceof Set)) {
      grantTypeDupes.set(name, new Set(dupes));
    }

    if (params && typeof params === 'string') {
      grantParams.add(params);
    } else if (params && (Array.isArray(params) || params instanceof Set)) {
      params.forEach(Set.prototype.add.bind(grantParams));
    }

    grantTypeParams.set(name, grantParams);
    grantParams.forEach(Set.prototype.add.bind(grantTypeParams.get(undefined)));
  }

  /**
   * @public
   * @param {string} type
   * @returns {string}
   */
  cookieName(type) {
    const name = this.#int.configuration.cookies.names[type];
    if (!name) {
      throw new Error(`cookie name for type ${type} is not configured`);
    }
    return name;
  }

  /**
   * @public
   * @param {string} name
   * @param {(
   *         ctx: KoaContextWithOIDC,
   *         redirectUri: string,
   *         payload: UnknownObject,
   *     ) => CanBePromise<void>} handler
   * @returns {void}
   */
  registerResponseMode(name, handler) {
    const { responseModes } = this.#int;
    if (!responseModes.has(name)) {
      responseModes.set(name, handler.bind(this));
    }
  }

  /**
   * @public
   * @param {string} name
   * @param {UnknownObject & { mountPath?: string | undefined }} [options]
   * @returns {string}
   */
  pathFor(name, { mountPath = this.#mountPath, ...opts } = {}) {
    const routerUrl = this.#int.router.url(name, opts);

    if (routerUrl instanceof Error) {
      throw routerUrl;
    }

    return [mountPath, routerUrl].join('');
  }

  /**
   * @public
   * @param {http.IncomingMessage | http2.Http2ServerRequest} req
   * @param {http.ServerResponse | http2.Http2ServerResponse} res
   * @param {InteractionResults} result
   * @param {{ mergeWithLastSubmission?: boolean | undefined }} [options]
   * @returns {Promise<string>}
   */
  async interactionResult(req, res, result, { mergeWithLastSubmission = true } = {}) {
    const interaction = await this.#getInteraction.call(this, req, res);

    if (mergeWithLastSubmission && !('error' in result)) {
      interaction.result = { ...interaction.lastSubmission, ...result };
    } else {
      interaction.result = result;
    }

    await interaction.save(interaction.exp - epochTime());

    return interaction.returnTo;
  }

  /**
   * @public
   * @param {http.IncomingMessage | http2.Http2ServerRequest} req
   * @param {http.ServerResponse | http2.Http2ServerResponse} res
   * @param {InteractionResults} result
   * @param {{ mergeWithLastSubmission?: boolean | undefined }} [options]
   * @returns {Promise<void>}
   */
  async interactionFinished(req, res, result, { mergeWithLastSubmission = true } = {}) {
    const returnTo = await this.interactionResult(req, res, result, { mergeWithLastSubmission });

    res.statusCode = 303;
    res.setHeader('Location', returnTo);
    res.setHeader('Content-Length', '0');
    res.end();
  }

  /**
   * @public
   * @param {http.IncomingMessage | http2.Http2ServerRequest} req
   * @param {http.ServerResponse | http2.Http2ServerResponse} res
   * @returns {Promise<Interaction>}
   */
  async interactionDetails(req, res) {
    return this.#getInteraction.call(this, req, res);
  }

  /**
   * @public
   * @param {BackchannelAuthenticationRequest | string} request
   * @param {Grant | errors.OIDCProviderError | string} result
   * @param {{
   *         acr?: string | undefined;
   *         amr?: string[] | undefined;
   *         authTime?: number | undefined;
   *         sessionUid?: string | undefined;
   *         expiresWithSession?: boolean | undefined;
   *         sid?: string | undefined;
   *         rar?: AuthorizationDetail[] | undefined;
   *     }} [opts]
   * @returns {Promise<void>}
   */
  async backchannelResult(request, result, {
    acr,
    amr,
    authTime,
    sessionUid,
    expiresWithSession,
    sid,
    rar,
  } = {}) {
    if (typeof request === 'string' && request) {
      request = await this.BackchannelAuthenticationRequest.find(request, {
        ignoreExpiration: true,
      });
      if (!request) {
        throw new Error('BackchannelAuthenticationRequest not found');
      }
    } else if (!(request instanceof this.BackchannelAuthenticationRequest)) {
      throw new TypeError('invalid "request" argument');
    }

    const client = await this.Client.find(request.clientId);
    if (!client) {
      throw new Error('Client not found');
    }

    if (typeof result === 'string' && result) {
      result = await this.Grant.find(result);
      if (!result) {
        throw new Error('Grant not found');
      }
    }

    switch (true) {
      case result instanceof this.Grant: {
        if (request.clientId !== result.clientId) {
          throw new Error('client mismatch');
        }

        if (request.accountId !== result.accountId) {
          throw new Error('accountId mismatch');
        }

        const requestedScopes = request.scopes;
        const grantedScopes = combinedScope(result, requestedScopes, request.resourceIndicators);
        request.scope = [...grantedScopes].join(' ');

        if (
          (!request.scope && !rar?.length)
          || (requestedScopes.has('openid') && !result.getOIDCScopeFiltered(['openid']))
        ) {
          request.grantId = undefined;
          request.error = 'access_denied';
          request.errorDescription = undefined;
          break;
        }

        Object.assign(request, {
          grantId: result.jti,
          acr,
          amr,
          authTime,
          sessionUid,
          expiresWithSession,
          sid,
          rar,
        });
        break;
      }
      case result instanceof OIDCProviderError:
        Object.assign(request, {
          error: result.error,
          errorDescription: result.error_description,
        });
        break;
      default:
        throw new TypeError('invalid "result" argument');
    }

    await request.save();

    if (client.backchannelTokenDeliveryMode === 'ping') {
      await client.backchannelPing(request);
    }
  }

  /**
   * @public
   * @returns {import('./helpers/oidc_context.js').OIDCContextConstructor}
   */
  get OIDCContext() {
    this.#OIDCContext ||= getContext(this);
    return this.#OIDCContext;
  }

  /**
   * @public
   * @returns {typeof import('../types/index.js').Claims}
   */
  get Claims() {
    this.#Claims ||= getClaims(this);
    return this.#Claims;
  }

  /**
   * @public
   * @returns {import('./models/base_token.js').BaseTokenConstructor}
   */
  get BaseToken() {
    this.#BaseToken ||= models.getBaseToken(this);
    return this.#BaseToken;
  }

  /**
   * @public
   * @returns {import('./models/id_token.js').IdTokenConstructor}
   */
  get IdToken() {
    this.#IdToken ||= models.getIdToken(this);
    return this.#IdToken;
  }

  /**
   * @public
   * @returns {import('./models/client.js').ClientConstructor}
   */
  get Client() {
    this.#Client ||= models.getClient(this);
    return this.#Client;
  }

  /**
   * @public
   * @returns {import('./models/grant.js').GrantConstructor}
   */
  get Grant() {
    this.#Grant ||= models.getGrant(this);
    return this.#Grant;
  }

  /**
   * @public
   * @returns {import('./models/session.js').SessionConstructor}
   */
  get Session() {
    this.#Session ||= models.getSession(this);
    return this.#Session;
  }

  /**
   * @public
   * @returns {import('./models/interaction.js').InteractionConstructor}
   */
  get Interaction() {
    this.#Interaction ||= models.getInteraction(this);
    return this.#Interaction;
  }

  /**
   * @public
   * @returns {import('./models/access_token.js').AccessTokenConstructor}
   */
  get AccessToken() {
    this.#AccessToken ||= models.getAccessToken(this);
    return this.#AccessToken;
  }

  /**
   * @public
   * @returns {import('./models/authorization_code.js').AuthorizationCodeConstructor}
   */
  get AuthorizationCode() {
    this.#AuthorizationCode ||= models.getAuthorizationCode(this);
    return this.#AuthorizationCode;
  }

  /**
   * @public
   * @returns {import('./models/refresh_token.js').RefreshTokenConstructor}
   */
  get RefreshToken() {
    this.#RefreshToken ||= models.getRefreshToken(this);
    return this.#RefreshToken;
  }

  /**
   * @public
   * @returns {import('./models/client_credentials.js').ClientCredentialsConstructor}
   */
  get ClientCredentials() {
    this.#ClientCredentials ||= models.getClientCredentials(this);
    return this.#ClientCredentials;
  }

  /**
   * @public
   * @returns {import('./models/initial_access_token.js').InitialAccessTokenConstructor}
   */
  get InitialAccessToken() {
    this.#InitialAccessToken ||= models.getInitialAccessToken(this);
    return this.#InitialAccessToken;
  }

  /**
   * @public
   * @returns {import('./models/registration_access_token.js').RegistrationAccessTokenConstructor}
   */
  get RegistrationAccessToken() {
    this.#RegistrationAccessToken ||= models.getRegistrationAccessToken(this);
    return this.#RegistrationAccessToken;
  }

  /**
   * @public
   * @returns {import('./models/device_code.js').DeviceCodeConstructor}
   */
  get DeviceCode() {
    this.#DeviceCode ||= models.getDeviceCode(this);
    return this.#DeviceCode;
  }

  /**
   * @public
   * @returns {import('./models/backchannel_authentication_request.js').BackchannelAuthenticationRequestConstructor}
   */
  get BackchannelAuthenticationRequest() {
    this.#BackchannelAuthenticationRequest ||= models.getBackchannelAuthenticationRequest(this);
    return this.#BackchannelAuthenticationRequest;
  }

  /**
   * @public
   * @returns {import('./models/pre_authorized_code.js').PreAuthorizedCodeConstructor}
   */
  get PreAuthorizedCode() {
    this.#PreAuthorizedCode ||= models.getPreAuthorizedCode(this);
    return this.#PreAuthorizedCode;
  }

  /**
   * @public
   * @returns {import('./models/pushed_authorization_request.js').PushedAuthorizationRequestConstructor}
   */
  get PushedAuthorizationRequest() {
    this.#PushedAuthorizationRequest ||= models.getPushedAuthorizationRequest(this);
    return this.#PushedAuthorizationRequest;
  }

  /**
   * @public
   * @returns {import('./models/replay_detection.js').ReplayDetectionConstructor}
   */
  get ReplayDetection() {
    this.#ReplayDetection ||= models.getReplayDetection(this);
    return this.#ReplayDetection;
  }

  /**
   * @public
   * @returns {{ new(identifier: string, data: ResourceServer): ResourceServerInstance }}
   */
  get ResourceServer() { return ResourceServerModel; }

  async #getInteraction(req, res) {
    const ctx = this.createContext(req, res);
    const id = ctx.cookies.get(
      this.cookieName('interaction'),
      this.#int.configuration.cookies.short,
    );
    if (!id) {
      throw new SessionNotFound('interaction session id cookie not found');
    }
    const interaction = await this.Interaction.find(id);
    if (!interaction) {
      throw new SessionNotFound('interaction session not found');
    }

    if (interaction.session?.uid) {
      const session = await this.Session.findByUid(interaction.session.uid);
      if (!session) {
        throw new SessionNotFound('session not found');
      }
      if (interaction.session.accountId !== session.accountId) {
        throw new SessionNotFound('session principal changed');
      }
    }

    return interaction;
  }

  /** @type {Koa['use']} */
  use(fn) {
    Koa.prototype.use.call(this, fn);
    this.middleware.splice(this.middleware.indexOf(this.#exec), 0, this.middleware.pop());
    return this;
  }

  get [Symbol.toStringTag]() {
    return 'Provider';
  }

  toJSON() {
    return { issuer: this.issuer };
  }

  inspect() {
    return `[${this[Symbol.toStringTag]} ${this.issuer}]`;
  }

  /**
   * @public
   * @returns {KoaContextWithOIDC | undefined}
   */
  static get ctx() {
    return als.getStore();
  }
}

/** @public @deprecated @type {Koa} */
Object.defineProperty(Provider.prototype, 'app', {
  get: util.deprecate(function app() {
    return this;
  }, '.app getter is deprecated. The Provider instance is now the Koa app itself'),
});
