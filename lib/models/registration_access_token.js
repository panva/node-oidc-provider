import { validatePolicies } from './token_helpers.js';

/** @import { RegistrationAccessToken } from '../../types/index.js' */
/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'RegistrationAccessToken';
 *   policies?: string[] | undefined;
 * }} RegistrationAccessTokenFields
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & RegistrationAccessTokenFields} RegistrationAccessTokenShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & {
 *   new (): RegistrationAccessToken;
 *   prototype: RegistrationAccessToken;
 * }} RegistrationAccessTokenConstructor
 */

export default (provider) => class RegistrationAccessToken extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'policies',
    ];
  }

  async save() {
    if (typeof this.policies !== 'undefined') validatePolicies(provider, this.policies);
    return super.save();
  }

  static async find(...args) {
    const result = await super.find(...args);
    if (result && typeof result.policies !== 'undefined') validatePolicies(provider, result.policies);
    return result;
  }
};
