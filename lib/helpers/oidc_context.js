import * as events from 'node:events';

import isJsonObject from './_/is_json_object.js';
import { InvalidRequest, InvalidToken } from './errors.js';
import instance from './weak_cache.js';
import resolveResponseMode from './resolve_response_mode.js';

const COOKIES = Symbol();

export class NoAccessTokenProvided extends InvalidToken {
  constructor() {
    super();
    this.error_detail = this.error_description = 'no access token provided';
  }
}

/** @import * as Koa from 'koa' */
/** @import {
 *   OIDCContext,
 *   Interaction,
 *   Session,
 *   Grant,
 *   PushedAuthorizationRequest,
 *   RefreshToken,
 *   AuthorizationCode,
 *   DeviceCode,
 *   BackchannelAuthenticationRequest,
 *   PreAuthorizedCode,
 *   ClientCredentials,
 *   InitialAccessToken,
 *   RegistrationAccessToken,
 *   AccessToken,
 *   Client,
 *   UnknownObject,
 *   InteractionResults,
 *   Account,
 *   CookiesSetOptions,
 *   JWTVerificationResult,
 *   ResourceServerInstance,
 *   ClaimsParameter,
 *   Provider,
 * } from '../../types/index.js' */
/** @import { FapiProfile } from './defaults.js' */

/**
 * Request properties populated by endpoint middleware.
 *
 * @typedef {{
 *   readonly clientAttestation?: | {
 *     method: 'attestation_pop_jwt' | 'dpop_combined';
 *     signal: boolean;
 *     attestation: JWTVerificationResult;
 *     pop: JWTVerificationResult;
 *   }
 *   | undefined;
 *   readonly result?: InteractionResults | undefined;
 *   readonly trusted?: string[] | undefined;
 *   readonly session?: Session | undefined;
 *   readonly body?: UnknownObject | undefined;
 *   readonly params?: UnknownObject | undefined;
 * }} OIDCContextFields
 */

/**
 * @typedef {OIDCContextFields & {
 *   readonly route: string;
 *   readonly redirectUriCheckPerformed?: boolean | undefined;
 *   readonly entities: {
 *     readonly AccessToken?: AccessToken | undefined;
 *     readonly Account?: Account | undefined;
 *     readonly AuthorizationCode?: AuthorizationCode | undefined;
 *     readonly Client?: Client | undefined;
 *     readonly Grant?: Grant | undefined;
 *     readonly ClientCredentials?: ClientCredentials | undefined;
 *     readonly DeviceCode?: DeviceCode | undefined;
 *     readonly IdTokenHint?: {
 *       header: UnknownObject;
 *       payload: UnknownObject;
 *     } | undefined;
 *     readonly InitialAccessToken?: InitialAccessToken | undefined;
 *     readonly Interaction?: Interaction | undefined;
 *     readonly PushedAuthorizationRequest?: PushedAuthorizationRequest | undefined;
 *     readonly PreAuthorizedCode?: PreAuthorizedCode | undefined;
 *     readonly BackchannelAuthenticationRequest?: BackchannelAuthenticationRequest | undefined;
 *     readonly RefreshToken?: RefreshToken | undefined;
 *     readonly RegistrationAccessToken?: RegistrationAccessToken | undefined;
 *     readonly RotatedRefreshToken?: RefreshToken | undefined;
 *     readonly RotatedRegistrationAccessToken?: RegistrationAccessToken | undefined;
 *     readonly Session?: Session | undefined;
 *     readonly [key: string]: unknown;
 *   };
 *   readonly claims: ClaimsParameter;
 *   readonly resourceServers?: {
 *     [key: string]: ResourceServerInstance;
 *   } | undefined;
 *   readonly cookies: {
 *     get(name: string, opts?: {
 *       signed?: boolean | undefined;
 *     }): string | undefined;
 *     set(name: string, value: string | null, opts?: CookiesSetOptions): undefined;
 *   };
 *   readonly fapiProfile?: FapiProfile | undefined;
 *   isFapi(...oneOf: FapiProfile[]): FapiProfile | undefined;
 *   readonly issuer: string;
 *   readonly provider: Provider;
 *   entity(key: string, value: any): void;
 *   urlFor(name: string, opt?: UnknownObject): string;
 *   promptPending(name: string): boolean;
 *   readonly requestParamClaims: Set<string>;
 *   clientJwtAuthExpectedAudience(): Set<string>;
 *   readonly requestParamScopes: Set<string>;
 *   readonly requestParamOIDCScopes: Set<string>;
 *   readonly responseMode?: string | undefined;
 *   readonly acr: string;
 *   readonly amr: string[];
 *   readonly prompts: Set<string>;
 *   readonly registrationAccessToken?: RegistrationAccessToken | undefined;
 *   readonly deviceCode?: DeviceCode | undefined;
 *   readonly authorizationCode?: AuthorizationCode | undefined;
 *   readonly refreshToken?: RefreshToken | undefined;
 *   readonly accessToken?: AccessToken | undefined;
 *   readonly account?: Account | undefined;
 *   readonly client?: Client | undefined;
 *   readonly grant?: Grant | undefined;
 *   getAccessToken(opts?: {
 *     acceptDPoP?: boolean | undefined;
 *     acceptQueryParam?: boolean | undefined;
 *   }): string;
 * }} OIDCContextShape
 */

/**
 * @typedef {{
 *   new (ctx: Koa.Context): OIDCContext;
 *   prototype: OIDCContext;
 * }} OIDCContextConstructor
 */

/** @returns {OIDCContextConstructor} */
export default function getContext(provider) {
  const state = instance(provider);

  class OIDCContext extends events.EventEmitter {
    #requestParamClaims = null;

    #accessToken = null;

    #fapiProfile = null;

    /**
     * @param {ConstructorParameters<OIDCContextConstructor>[0]} ctx
     */
    constructor(ctx) {
      super();
      this.ctx = ctx;
      /** @type {NonNullable<import('../../types/index.js').OIDCContext['route']>} */
      this.route = ctx._matchedRouteName;
      /** @type {NonNullable<import('../../types/index.js').OIDCContext['redirectUriCheckPerformed']>} */
      this.redirectUriCheckPerformed = false;
      /** @type {NonNullable<import('../../types/index.js').OIDCContext['entities']>} */
      this.entities = {};
      /** @type {NonNullable<import('../../types/index.js').OIDCContext['claims']>} */
      this.claims = {};
      /** @type {NonNullable<import('../../types/index.js').OIDCContext['resourceServers']>} */
      this.resourceServers = {};
    }

    /** @type {import('../../types/index.js').OIDCContext['cookies']} */
    get cookies() {
      if (!this[COOKIES]) {
        this[COOKIES] = provider.createContext(this.ctx.req, this.ctx.res).cookies;
        this[COOKIES].secure = !this[COOKIES].secure && this.ctx.secure
          ? true : this[COOKIES].secure;
      }

      return this[COOKIES];
    }

    /** @type {import('../../types/index.js').OIDCContext['fapiProfile']} */
    get fapiProfile() {
      if (this.#fapiProfile === null) {
        this.#fapiProfile = state.configuration.features.fapi.profile(this.ctx, this.client);
      }

      return this.#fapiProfile;
    }

    /** @type {import('../../types/index.js').OIDCContext['isFapi']} */
    isFapi(...oneOf) {
      const i = oneOf.indexOf(this.fapiProfile);
      return i !== -1 ? oneOf[i] : undefined;
    }

    /** @type {import('../../types/index.js').OIDCContext['issuer']} */
    get issuer() {
      return provider.issuer;
    }

    /** @type {import('../../types/index.js').OIDCContext['provider']} */
    get provider() {
      return provider;
    }

    /** @type {import('../../types/index.js').OIDCContext['entity']} */
    entity(key, value) {
      this.entities[key] = value;

      if (key === 'Client') {
        this.emit('assign.client', this.ctx, value);
      }
    }

    /** @type {import('../../types/index.js').OIDCContext['urlFor']} */
    urlFor(name, opt) {
      const { originalUrl } = this.ctx.req;
      const mountPath = originalUrl?.substring(0, originalUrl?.indexOf(this.ctx.request.url))
        || this.ctx.mountPath // koa-mount
        || this.ctx.req.baseUrl // expressApp.use('/op', provider.callback());
        || ''; // no mount

      return new URL(provider.pathFor(name, { mountPath, ...opt }), this.ctx.href).href;
    }

    /** @type {import('../../types/index.js').OIDCContext['promptPending']} */
    promptPending(name) {
      if (this.ctx.oidc.route.endsWith('resume')) {
        const should = new Set([...this.prompts]);
        Object.keys(this.result || {}).forEach(Set.prototype.delete.bind(should));

        return should.has(name);
      }

      // first pass
      return this.prompts.has(name);
    }

    /** @type {import('../../types/index.js').OIDCContext['requestParamClaims']} */
    get requestParamClaims() {
      if (this.#requestParamClaims) {
        return this.#requestParamClaims;
      }
      const requestParamClaims = new Set();

      if (this.params.claims) {
        const {
          userinfo, id_token: idToken,
        } = JSON.parse(this.params.claims);

        const claims = state.configuration.claimsSupported;
        if (userinfo) {
          Object.entries(userinfo).forEach(([claim, value]) => {
            if (claims.has(claim) && (value === null || isJsonObject(value))) {
              requestParamClaims.add(claim);
            }
          });
        }

        if (idToken) {
          Object.entries(idToken).forEach(([claim, value]) => {
            if (claims.has(claim) && (value === null || isJsonObject(value))) {
              requestParamClaims.add(claim);
            }
          });
        }
      }

      this.#requestParamClaims = requestParamClaims;

      return requestParamClaims;
    }

    /** @type {import('../../types/index.js').OIDCContext['clientJwtAuthExpectedAudience']} */
    clientJwtAuthExpectedAudience() {
      return new Set([this.issuer, this.urlFor('token'), this.urlFor(this.route)]);
    }

    /** @type {import('../../types/index.js').OIDCContext['requestParamScopes']} */
    get requestParamScopes() {
      return new Set(this.params.scope?.split(' '));
    }

    /** @type {import('../../types/index.js').OIDCContext['requestParamOIDCScopes']} */
    get requestParamOIDCScopes() {
      return new Set(this.params.scope?.split(' ').filter(Set.prototype.has.bind(state.configuration.scopes)));
    }

    /** @type {import('../../types/index.js').OIDCContext['responseMode']} */
    get responseMode() {
      if (typeof this.params.response_mode === 'string') {
        return this.params.response_mode;
      }

      if (this.params.response_type !== undefined) {
        return resolveResponseMode(this.params.response_type);
      }

      return undefined;
    }

    /** @type {import('../../types/index.js').OIDCContext['acr']} */
    get acr() {
      return this.session.acr;
    }

    /** @type {import('../../types/index.js').OIDCContext['amr']} */
    get amr() {
      return this.session.amr;
    }

    /** @type {import('../../types/index.js').OIDCContext['prompts']} */
    get prompts() {
      return new Set(this.params.prompt ? this.params.prompt.split(' ') : []);
    }

    /** @type {import('../../types/index.js').OIDCContext['registrationAccessToken']} */
    get registrationAccessToken() {
      return this.entities.RegistrationAccessToken;
    }

    /** @type {import('../../types/index.js').OIDCContext['deviceCode']} */
    get deviceCode() {
      return this.entities.DeviceCode;
    }

    /** @type {import('../../types/index.js').OIDCContext['authorizationCode']} */
    get authorizationCode() {
      return this.entities.AuthorizationCode;
    }

    /** @type {import('../../types/index.js').OIDCContext['refreshToken']} */
    get refreshToken() {
      return this.entities.RefreshToken;
    }

    /** @type {import('../../types/index.js').OIDCContext['accessToken']} */
    get accessToken() {
      return this.entities.AccessToken;
    }

    /** @type {import('../../types/index.js').OIDCContext['account']} */
    get account() {
      return this.entities.Account;
    }

    /** @type {import('../../types/index.js').OIDCContext['client']} */
    get client() {
      return this.entities.Client;
    }

    /** @type {import('../../types/index.js').OIDCContext['grant']} */
    get grant() {
      return this.entities.Grant;
    }

    /** @type {import('../../types/index.js').OIDCContext['getAccessToken']} */
    getAccessToken({
      acceptDPoP = false,
      acceptQueryParam = state.configuration.acceptQueryParamAccessTokens
        && !state.configuration.features.fapi.enabled,
    } = {}) {
      if (this.#accessToken) {
        return this.#accessToken;
      }

      const { ctx } = this;
      const body = ctx.is('application/x-www-form-urlencoded') && ctx.oidc.body?.access_token;
      const query = acceptQueryParam && ctx.query.access_token;

      if (Array.isArray(body) || Array.isArray(query)) {
        throw new InvalidRequest("'access_token' parameter must not be provided twice");
      }

      let mechanism;
      let token;

      for (const [source, value] of [
        ['body', body],
        ['header', ctx.headers.authorization],
        ['query', query],
      ]) {
        if (typeof value !== 'string' || !value) {
          continue;
        }

        if (mechanism) {
          throw new InvalidRequest('access token must only be provided using one mechanism');
        }

        mechanism = source;
        token = value;
      }

      if (!mechanism) {
        throw new NoAccessTokenProvided();
      }

      const dpop = acceptDPoP && state.configuration.features.dPoP.enabled && ctx.get('DPoP');

      if (mechanism === 'header') {
        const header = token;
        const { 0: scheme, 1: value, length: parts } = header.split(/ +/);

        if (parts !== 2) {
          throw new InvalidRequest('invalid authorization header value format');
        }

        if (dpop && scheme.toLowerCase() !== 'dpop') {
          throw new InvalidRequest('authorization header scheme must be `DPoP` when DPoP is used');
        } else if (!dpop && scheme.toLowerCase() === 'dpop') {
          throw new InvalidRequest('`DPoP` header not provided');
        } else if (!dpop && scheme.toLowerCase() !== 'bearer') {
          throw new InvalidRequest('authorization header scheme must be `Bearer`');
        }

        token = value;
      }

      if (dpop && mechanism !== 'header') {
        throw new InvalidRequest('`DPoP` tokens must be provided via an authorization header');
      }

      this.#accessToken = token;

      return token;
    }
  }

  return OIDCContext;
}
