import { generateTokenId, getValueAndPayload } from './formats/index.js';
import { setThumbprint, setAudience } from './token_helpers.js';

/** @import { ClientCredentials, Client, UnknownObject, AuthorizationDetail, ResourceServerInstance } from '../../types/index.js' */
/** @import * as crypto from 'node:crypto' */

/**
 * @typedef {{
 *   client: Client;
 *   resourceServer?: ResourceServerInstance | undefined;
 *   aud?: string | string[] | undefined;
 *   scope?: string | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 *   [key: string]: unknown;
 * }} ClientCredentialsInput
 */

/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'ClientCredentials';
 *   scope?: string | undefined;
 *   extra?: UnknownObject | undefined;
 *   aud?: string | string[] | undefined;
 *   ['x5t#S256']?: string | undefined;
 *   jkt?: string | undefined;
 *   resourceServer?: ResourceServerInstance | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 * }} ClientCredentialsFields
 */

/**
 * @typedef {ReturnType<typeof import('./client_credentials.js').default>} ClientCredentialsClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & ClientCredentialsFields
 *   & Pick<InstanceType<ClientCredentialsClass>,
 *       | 'setThumbprint'
 *       | 'isSenderConstrained'
 *       | 'tokenType'
 *       | 'setAudience'
 *     >} ClientCredentialsShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & {
 *   new (properties: ClientCredentialsInput): ClientCredentials;
 *   prototype: ClientCredentials;
 * }} ClientCredentialsConstructor
 */

export default (provider) => class ClientCredentials extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'x5t#S256',
      'jkt',
      'aud',
      'extra',
      'rar',
      'scope',
    ];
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
