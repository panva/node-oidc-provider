import { checkSessionBinding, setAttestBinding } from './token_helpers.js';

/** @import { AuthorizationCode, Client, AuthorizationDetail, ClaimsParameter } from '../../types/index.js' */

/**
 * @typedef {{
 *   client: Client;
 *   accountId: string;
 *   redirectUri?: string | undefined;
 *   acr?: string | undefined;
 *   amr?: string[] | undefined;
 *   authTime?: number | undefined;
 *   claims?: ClaimsParameter | undefined;
 *   nonce?: string | undefined;
 *   resource?: string | string[] | undefined;
 *   codeChallenge?: string | undefined;
 *   codeChallengeMethod?: string | undefined;
 *   scope: string;
 *   sid?: string | undefined;
 *   sessionUid?: string | undefined;
 *   expiresWithSession?: boolean | undefined;
 *   ['x5t#S256']?: string | undefined;
 *   dpopJkt?: string | undefined;
 *   grantId: string;
 *   gty: string;
 *   rar?: AuthorizationDetail[] | undefined;
 *   [key: string]: unknown;
 * }} AuthorizationCodeInput
 */

/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'AuthorizationCode';
 *   redirectUri?: string | undefined;
 *   codeChallenge?: string | undefined;
 *   codeChallengeMethod?: string | undefined;
 *   accountId?: string | undefined;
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
 *   dpopJkt?: string | undefined;
 *   grantId?: string | undefined;
 *   gty?: string | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 *   attestationJkt?: string | undefined;
 * }} AuthorizationCodeFields
 */

/**
 * @typedef {ReturnType<typeof import('./authorization_code.js').default>} AuthorizationCodeClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & AuthorizationCodeFields
 *   & Pick<InstanceType<AuthorizationCodeClass>,
 *       | 'consume'
 *     >} AuthorizationCodeShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & Pick<AuthorizationCodeClass, 'revokeByGrantId'> & {
 *   new (properties: AuthorizationCodeInput): AuthorizationCode;
 *   prototype: AuthorizationCode;
 * }} AuthorizationCodeConstructor
 */

export default (provider) => class AuthorizationCode extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'consumed',
      'sessionUid',
      'expiresWithSession',
      'grantId',
      'attestationJkt',
      'accountId',
      'acr',
      'amr',
      'authTime',
      'claims',
      'nonce',
      'resource',
      'scope',
      'sid',
      'codeChallenge',
      'codeChallengeMethod',
      'redirectUri',
      'dpopJkt',
      'rar',
    ];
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

  async setAttestBinding(ctx) {
    await setAttestBinding(this, ctx);
  }
};
