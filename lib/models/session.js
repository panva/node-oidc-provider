import nanoid from '../helpers/nanoid.js';
import epochTime from '../helpers/epoch_time.js';
import instance from '../helpers/weak_cache.js';

/** @import { Session, UnknownObject, ClientAuthorizationState } from '../../types/index.js' */
/** @import * as Koa from 'koa' */

/**
 * @typedef {<T>(this: { new(...args: any[]): T }, cookieId: string) => Promise<T | undefined>} SessionFind
 */

/** @import { BaseModel, BaseModelConstructor } from './base_model.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'Session';
 *   iat: number;
 *   exp: number;
 *   accountId?: string | undefined;
 *   acr?: string | undefined;
 *   amr?: string[] | undefined;
 *   loginTs?: number | undefined;
 *   transient?: boolean | undefined;
 *   state?: UnknownObject | undefined;
 *   authorizations?: | {
 *     [clientId: string]: ClientAuthorizationState;
 *   }
 *   | undefined;
 * }} SessionFields
 */

/**
 * @typedef {ReturnType<typeof import('./session.js').default>} SessionClass
 */

/**
 * @typedef {Omit<BaseModel, 'kind' | 'iat' | 'exp' | 'jti' | 'save' | 'destroy'> & SessionFields
 *   & Pick<InstanceType<SessionClass>,
 *       | 'uid'
 *       | 'jti'
 *       | 'save'
 *       | 'persist'
 *       | 'destroy'
 *       | 'resetIdentifier'
 *       | 'authTime'
 *       | 'past'
 *       | 'authorizationFor'
 *       | 'sidFor'
 *       | 'grantIdFor'
 *       | 'ensureClientContainer'
 *       | 'loginAccount'
 *     >} SessionShape
 */

/**
 * @typedef {Omit<BaseModelConstructor, 'find' | 'prototype'> & Pick<SessionClass, 'findByUid' | 'get'> & {
 *   new (): Session;
 *   prototype: Session;
 *   find: SessionFind;
 * }} SessionConstructor
 */

export default (provider) => class Session extends instance(provider).BaseModel {
  constructor(payload) {
    super(payload);
    if (!payload) {
      Object.defineProperty(this, 'new', { value: true });
    }
    /**
     * @type {string}
     */
    this.uid = this.uid || nanoid();
    /**
     * @type {string}
     */
    this.jti = this.jti || nanoid();
  }

  get id() {
    return this.jti;
  }

  set id(value) {
    this.jti = value;
  }

  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'uid',
      'acr',
      'amr',
      'accountId',
      'loginTs',
      'transient',
      'state',
      'authorizations',
    ];
  }

  /**
   * @param {string} uid
   * @returns {Promise<import('../../types/index.js').Session | undefined>}
   */
  static async findByUid(uid) {
    const stored = await this.adapter.findByUid(uid);
    if (!stored) {
      return undefined;
    }
    try {
      const payload = await this.verify(stored);
      return this.instantiate(payload);
    } catch {
      return undefined;
    }
  }

  /**
   * @param {Koa.Context} ctx
   * @returns {Promise<import('../../types/index.js').Session>}
   */
  static async get(ctx) {
    const cookies = ctx.oidc
      ? ctx.oidc.cookies : provider.createContext(ctx.req, ctx.res).cookies;
    cookies.secure = !cookies.secure && ctx.secure ? true : cookies.secure;

    // is there supposed to be a session bound? generate if not
    const cookieSessionId = cookies.get(
      provider.cookieName('session'),
      instance(provider).configuration.cookies.long,
    );

    let session;

    if (cookieSessionId) {
      session = await this.find(cookieSessionId);
    }

    if (!session) {
      if (cookieSessionId) {
        // underlying session was removed since we have a session id in cookie, let's assign an
        // empty data so that session.new is not true and cookie will get written even if nothing
        // gets written to it
        session = this.instantiate({});
      } else {
        session = this.instantiate();
      }
    }

    if (ctx.oidc instanceof provider.OIDCContext) {
      ctx.oidc.entity('Session', session);
    }

    return session;
  }

  /**
   * @param {number} ttl
   * @returns {Promise<string>}
   */
  async save(ttl) {
    if (typeof ttl !== 'number') {
      throw new TypeError('"ttl" argument must be a number');
    }
    // one by one adapter ops to allow for uid to have a unique index
    if (this.oldId) {
      await this.adapter.destroy(this.oldId);
    }

    const result = await super.save(ttl);

    this.touched = false;

    return result;
  }

  /**
   * @returns {Promise<string>}
   */
  async persist() {
    if (typeof this.exp !== 'number') {
      throw new TypeError('persist can only be called on previously persisted Sessions');
    }
    return this.save(this.exp - epochTime());
  }

  /**
   * @returns {Promise<void>}
   */
  async destroy() {
    await super.destroy();
    this.destroyed = true;
  }

  /**
   * @returns {void}
   */
  resetIdentifier() {
    this.oldId = this.id;
    this.id = nanoid();
    this.touched = true;
  }

  /**
   * @returns {number | undefined}
   */
  authTime() {
    return this.loginTs;
  }

  /**
   * @param {number} age
   * @returns {boolean}
   */
  past(age) {
    const maxAge = +age;

    if (this.loginTs) {
      return epochTime() - this.loginTs > maxAge;
    }

    return true;
  }

  /**
   * @overload
   * @param {string} clientId
   * @returns {ClientAuthorizationState}
   */
  /**
   * @param {string} clientId
   * @param {unknown} [value]
   * @returns {ClientAuthorizationState}
   */
  authorizationFor(clientId, value) {
    // the call will not set, let's not modify the session object
    if (value === undefined && !this.authorizations) {
      return {};
    }

    this.authorizations = this.authorizations || {};
    if (!this.authorizations[clientId]) {
      this.authorizations[clientId] = {};
    }

    return this.authorizations[clientId];
  }

  /**
   * @overload
   * @param {string} clientId
   * @returns {string | undefined}
   */
  /**
   * @overload
   * @param {string} clientId
   * @param {string} value
   * @returns {void}
   */
  /**
   * @param {string} clientId
   * @param {string} [value]
   * @returns {string | undefined}
   */
  sidFor(clientId, value) {
    const authorization = this.authorizationFor(clientId, value);

    if (value) {
      authorization.sid = value;
      return undefined;
    }

    return authorization.sid;
  }

  /**
   * @overload
   * @param {string} clientId
   * @returns {string | undefined}
   */
  /**
   * @overload
   * @param {string} clientId
   * @param {string} value
   * @returns {void}
   */
  /**
   * @param {string} clientId
   * @param {string} [value]
   * @returns {string | undefined}
   */
  grantIdFor(clientId, value) {
    const authorization = this.authorizationFor(clientId, value);

    if (value) {
      authorization.grantId = value;
      return undefined;
    }

    return authorization.grantId;
  }

  /**
   * @param {string} clientId
   * @returns {void}
   */
  ensureClientContainer(clientId) {
    if (!this.sidFor(clientId)) {
      this.sidFor(clientId, nanoid());
    }
  }

  /**
   * @param {{
   *   accountId: string;
   *   acr?: string | undefined;
   *   amr?: string[] | undefined;
   *   loginTs?: number | undefined;
   *   transient?: boolean | undefined;
   * }} details
   * @returns {void}
   */
  loginAccount(details) {
    const {
      transient = false, accountId, loginTs = epochTime(), amr, acr,
    } = details;

    Object.assign(this, { accountId, loginTs, amr, acr });
    if (transient) {
      this.transient = true;
    } else {
      delete this.transient;
    }
  }
};
