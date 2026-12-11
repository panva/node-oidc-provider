import constantEquals from '../helpers/constant_equals.js';

import { checkSessionBinding, setAttestBinding } from './token_helpers.js';

/** @import { DeviceCode, Client, UnknownObject, AuthorizationDetail, ClaimsParameter } from '../../types/index.js' */

/**
 * @typedef {{
 *   params: UnknownObject;
 *   userCode: string;
 *   grantId: string;
 *   client: Client;
 *   deviceInfo: UnknownObject;
 *   rar?: AuthorizationDetail[] | undefined;
 *   [key: string]: unknown;
 * }} DeviceCodeInput
 */

/** @import { BaseToken, BaseTokenConstructor } from './base_token.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'DeviceCode';
 *   error?: string | undefined;
 *   errorDescription?: string | undefined;
 *   params?: UnknownObject | undefined;
 *   userCode: string;
 *   inFlight?: boolean | undefined;
 *   deviceInfo?: UnknownObject | undefined;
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
 * }} DeviceCodeFields
 */

/**
 * @typedef {ReturnType<typeof import('./device_code.js').default>} DeviceCodeClass
 */

/**
 * @typedef {Omit<BaseToken, 'kind'> & DeviceCodeFields & Pick<InstanceType<DeviceCodeClass>, 'consume'>} DeviceCodeShape
 */

/**
 * @typedef {Omit<BaseTokenConstructor, 'prototype'> & Pick<DeviceCodeClass, 'findByUserCode' | 'revokeByGrantId'> & {
 *   new (properties: DeviceCodeInput): DeviceCode;
 *   prototype: DeviceCode;
 * }} DeviceCodeConstructor
 */

export default (provider) => class DeviceCode extends provider.BaseToken {
  /**
   * @param {string} userCode
   * @param {{ ignoreExpiration?: boolean | undefined }} [options]
   * @returns {Promise<import('../../types/index.js').DeviceCode | undefined>}
   */
  static async findByUserCode(userCode, { ignoreExpiration = false } = {}) {
    const stored = await this.adapter.findByUserCode(userCode);
    if (!stored) return undefined;
    try {
      const payload = await this.verify(stored, { ignoreExpiration });
      if (!constantEquals(userCode, payload.userCode)) {
        return undefined;
      }
      return this.instantiate(payload);
    } catch {
      return undefined;
    }
  }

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
      'userCode',
      'inFlight',
      'deviceInfo',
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
