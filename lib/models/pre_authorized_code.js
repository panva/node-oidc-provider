
/**
 * @typedef {{
 *   accountId: string;
 *   clientId: string;
 *   grantId: string;
 *   claims?: ClaimsParameter | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 *   resource?: string | string[] | undefined;
 *   scope: string;
 *   txCode?: string | undefined;
 *   [key: string]: unknown;
 * }} PreAuthorizedCodeInput
 */

/** @import { PreAuthorizedCode, AuthorizationDetail, ClaimsParameter } from '../../types/index.js' */
/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'PreAuthorizedCode';
 *   accountId: string;
 *   grantId: string;
 *   claims?: ClaimsParameter | undefined;
 *   rar?: AuthorizationDetail[] | undefined;
 *   resource?: string | string[] | undefined;
 *   scope: string;
 *   txCode?: string | undefined;
 *   consumed: unknown;
 * }} PreAuthorizedCodeFields
 */

/**
 * @typedef {ReturnType<typeof import('./pre_authorized_code.js').default>} PreAuthorizedCodeClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & PreAuthorizedCodeFields
 *   & Pick<InstanceType<PreAuthorizedCodeClass>,
 *       | 'consume'
 *     >} PreAuthorizedCodeShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & Pick<PreAuthorizedCodeClass, 'revokeByGrantId'> & {
 *   new (properties: PreAuthorizedCodeInput): PreAuthorizedCode;
 *   prototype: PreAuthorizedCode;
 * }} PreAuthorizedCodeConstructor
 */

export default (provider) => class PreAuthorizedCode extends provider.BaseToken {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'consumed',
      'grantId',
      'accountId',
      'claims',
      'rar',
      'resource',
      'scope',
      'txCode',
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

  /**
   * @param {string} grantId
   * @returns {Promise<void>}
   */
  static async revokeByGrantId(grantId) {
    await this.adapter.revokeByGrantId(grantId);
  }
};
