import { generateTokenId, getValueAndPayload } from './formats/index.js';
import { checkSessionBinding, setThumbprint, setAudience } from './token_helpers.js';

/** @import { AccessToken, Client, UnknownObject, AuthorizationDetail, ResourceServerInstance, ClaimsParameter } from '../../types/index.js' */
/** @import * as crypto from 'node:crypto' */

/**
 * @typedef {{
 *   client: Client;
 *   accountId: string;
 *   resourceServer?: ResourceServerInstance | undefined;
 *   claims?: ClaimsParameter | undefined;
 *   aud?: string | string[] | undefined;
 *   scope?: string | undefined;
 *   sid?: string | undefined;
 *   sessionUid?: string | undefined;
 *   expiresWithSession?: boolean | undefined;
 *   ['x5t#S256']?: string | undefined;
 *   jkt?: string | undefined;
 *   grantId: string;
 *   gty: string;
 *   rar?: AuthorizationDetail[] | undefined;
 *   [key: string]: unknown;
 * }} AccessTokenInput
 */

/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'AccessToken';
 *   accountId: string;
 *   resourceServer?: ResourceServerInstance | undefined;
 *   aud?: string | string[] | undefined;
 *   claims?: ClaimsParameter | undefined;
 *   extra?: UnknownObject | undefined;
 *   grantId: string;
 *   scope?: string | undefined;
 *   gty: string;
 *   rar?: AuthorizationDetail[] | undefined;
 *   sid?: string | undefined;
 *   sessionUid?: string | undefined;
 *   expiresWithSession?: boolean | undefined;
 *   ['x5t#S256']?: string | undefined;
 *   jkt?: string | undefined;
 * }} AccessTokenFields
 */

/**
 * @typedef {ReturnType<typeof import('./access_token.js').default>} AccessTokenClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & AccessTokenFields
 *   & Pick<InstanceType<AccessTokenClass>,
 *       | 'setThumbprint'
 *       | 'isSenderConstrained'
 *       | 'tokenType'
 *       | 'setAudience'
 *     >} AccessTokenShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & Pick<AccessTokenClass, 'revokeByGrantId'> & {
 *   new (properties: AccessTokenInput): AccessToken;
 *   prototype: AccessToken;
 * }} AccessTokenConstructor
 */

export default (provider) => class AccessToken extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'gty',
      'grantId',
      'x5t#S256',
      'jkt',
      'sessionUid',
      'expiresWithSession',
      'accountId',
      'aud',
      'rar',
      'claims',
      'extra',
      'grantId',
      'scope',
      'sid',
    ];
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

  /**
   * @overload
   * @param {'x5t'} prop
   * @param {string | crypto.X509Certificate} input
   * @returns {void}
   */
  /**
   * @overload
   * @param {'jkt'} prop
   * @param {string} input
   * @returns {void}
   */
  /**
   * @param {'x5t' | 'jkt'} prop
   * @param {string | crypto.X509Certificate} input
   * @returns {void}
   */
  setThumbprint(prop, input) {
    setThumbprint(this, prop, input);
  }

  /**
   * @returns {boolean}
   */
  isSenderConstrained() {
    return !!(this.jkt || this['x5t#S256']);
  }

  /**
   * @readonly
   * @returns {string}
   */
  get tokenType() {
    return this.jkt ? 'DPoP' : 'Bearer';
  }

  /**
   * @param {string | string[]} audience
   * @returns {void}
   */
  setAudience(audience) {
    setAudience(this, audience);
  }

  generateTokenId() {
    return generateTokenId(provider, this);
  }

  async getValueAndPayload() {
    return getValueAndPayload(provider, this);
  }
};
