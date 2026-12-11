import { checkSessionBinding, setAttestBinding } from './token_helpers.js';


/**
 * @typedef {{ clientId?: string | undefined; accountId?: string | undefined }} BackchannelAuthenticationRequestInput
 */

/** @import { BackchannelAuthenticationRequest, UnknownObject, AuthorizationDetail, ClaimsParameter } from '../../types/index.js' */
/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'BackchannelAuthenticationRequest';
 *   error?: string | undefined;
 *   errorDescription?: string | undefined;
 *   params?: UnknownObject | undefined;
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
 *   grantId: string;
 *   rar?: AuthorizationDetail[] | undefined;
 *   attestationJkt?: string | undefined;
 *   consumed: unknown;
 * }} BackchannelAuthenticationRequestFields
 */

/**
 * @typedef {ReturnType<typeof import('./backchannel_authentication_request.js').default>} BackchannelAuthenticationRequestClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & BackchannelAuthenticationRequestFields} BackchannelAuthenticationRequestShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & Pick<BackchannelAuthenticationRequestClass, 'revokeByGrantId'> & {
 *   new (properties?: BackchannelAuthenticationRequestInput): BackchannelAuthenticationRequest;
 *   prototype: BackchannelAuthenticationRequest;
 * }} BackchannelAuthenticationRequestConstructor
 */

export default (provider) => class BackchannelAuthenticationRequest extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'consumed',
      'grantId',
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
      'error',
      'errorDescription',
      'params',
      'rar',
    ];
  }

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
