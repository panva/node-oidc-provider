import { validatePolicies } from './token_helpers.js';

/**
 * @typedef {{
 *   expiresIn?: number | undefined;
 *   policies?: string[] | undefined;
 *   [key: string]: unknown;
 * }} InitialAccessTokenInput
 */

/** @import { InitialAccessToken } from '../../types/index.js' */
/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'InitialAccessToken';
 *   clientId: undefined;
 *   policies?: string[] | undefined;
 * }} InitialAccessTokenFields
 */

/**
 * @typedef {Omit<BaseToken, 'kind' | 'clientId'> & InitialAccessTokenFields} InitialAccessTokenShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & {
 *   new (properties?: InitialAccessTokenInput): InitialAccessToken;
 *   prototype: InitialAccessToken;
 * }} InitialAccessTokenConstructor
 */

export default (provider) => class InitialAccessToken extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [...super.IN_PAYLOAD, 'policies'].filter((v) => v !== 'clientId');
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
