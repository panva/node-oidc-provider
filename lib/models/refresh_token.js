import epochTime from '../helpers/epoch_time.js';

import { checkSessionBinding, setThumbprint, setAttestBinding } from './token_helpers.js';

/** @import { RefreshToken, Client, AuthorizationDetail, ClaimsParameter } from '../../types/index.js' */

/**
 * @typedef {{
 *   client: Client;
 *   accountId: string;
 *   acr?: string | undefined;
 *   amr?: string[] | undefined;
 *   authTime?: number | undefined;
 *   claims?: ClaimsParameter | undefined;
 *   nonce?: string | undefined;
 *   resource?: string | string[] | undefined;
 *   scope: string;
 *   sid?: string | undefined;
 *   sessionUid?: string | undefined;
 *   expiresWithSession?: boolean | undefined;
 *   ['x5t#S256']?: string | undefined;
 *   jkt?: string | undefined;
 *   grantId: string;
 *   gty: string;
 *   rar?: AuthorizationDetail[] | undefined;
 *   [key: string]: unknown;
 * }} RefreshTokenInput
 */

/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'RefreshToken';
 *   rotations?: number | undefined;
 *   iiat?: number | undefined;
 *   accountId: string;
 *   acr?: string | undefined;
 *   amr?: string[] | undefined;
 *   authTime?: number | undefined;
 *   claims?: ClaimsParameter | undefined;
 *   nonce?: string | undefined;
 *   resource?: string | string[] | undefined;
 *   scope?: string | undefined;
 *   sid?: string | undefined;
 *   sessionUid?: string | undefined;
 *   expiresWithSession?: boolean | undefined;
 *   ['x5t#S256']?: string | undefined;
 *   jkt?: string | undefined;
 *   grantId?: string | undefined;
 *   gty?: string | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 *   attestationJkt?: string | undefined;
 *   consumed: unknown;
 * }} RefreshTokenFields
 */

/**
 * @typedef {ReturnType<typeof import('./refresh_token.js').default>} RefreshTokenClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & RefreshTokenFields
 *   & Pick<InstanceType<RefreshTokenClass>,
 *       | 'totalLifetime'
 *       | 'consume'
 *       | 'isSenderConstrained'
 *     >} RefreshTokenShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & Pick<RefreshTokenClass, 'revokeByGrantId'> & {
 *   new (properties: RefreshTokenInput): RefreshToken;
 *   prototype: RefreshToken;
 * }} RefreshTokenConstructor
 */

export default (provider) => class RefreshToken extends provider.BaseToken {
  /**
   * @param {[properties: RefreshTokenInput]} args
   */
  constructor(...args) {
    super(...args);
    if (!this.iiat) {
      this.iiat = this.iat || epochTime();
    }
  }

  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'consumed',
      'gty',
      'grantId',
      'x5t#S256',
      'jkt',
      'attestationJkt',
      'sessionUid',
      'expiresWithSession',
      'accountId',
      'acr',
      'amr',
      'authTime',
      'claims',
      'nonce',
      'resource',
      'scope',
      'sid',
      'rar',
      'rotations',
      'iiat',
    ];
  }

  /*
   * totalLifetime()
   * number of seconds since the very first refresh token chain iat
   */
  /**
   * @returns {number}
   */
  totalLifetime() {
    return epochTime() - this.iiat;
  }

  /**
   * @returns {Promise<void>}
   */
  async consume() {
    await this.adapter.consume(this.jti);
    this.emit('consumed');
  }

  get isValid() {
    return !this.consumed && !this.isExpired;
  }

  static async find(...args) {
    return checkSessionBinding(provider, await super.find(...args), args[1]);
  }

  /**
   * @param {string} grantId
   * @returns {Promise<void>}
   */
  static async revokeByGrantId(grantId) {
    await this.adapter.revokeByGrantId(grantId);
  }

  setThumbprint(prop, input) {
    setThumbprint(this, prop, input);
  }

  /**
   * @returns {boolean}
   */
  isSenderConstrained() {
    return !!(this.jkt || this['x5t#S256']);
  }

  get tokenType() {
    return this.jkt ? 'DPoP' : 'Bearer';
  }

  async setAttestBinding(ctx) {
    await setAttestBinding(this, ctx);
  }
};
