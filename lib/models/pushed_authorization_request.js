import instance from '../helpers/weak_cache.js';

import { setAttestBinding } from './token_helpers.js';

/**
 * @typedef {{
 *   request: string;
 *   attestationJkt?: string | undefined;
 *   dpopJkt?: string | undefined;
 *   trusted?: boolean | undefined;
 * }} PushedAuthorizationRequestInput
 */

/** @import { PushedAuthorizationRequest } from '../../types/index.js' */
/** @import { BaseModel, BaseModelConstructor } from './base_model.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'PushedAuthorizationRequest';
 *   request: string;
 *   attestationJkt?: string | undefined;
 *   dpopJkt?: string | undefined;
 *   trusted?: boolean | undefined;
 *   consumed: unknown;
 * }} PushedAuthorizationRequestFields
 */

/**
 * @typedef {ReturnType<typeof import('./pushed_authorization_request.js').default>} PushedAuthorizationRequestClass
 */

/**
 * @typedef {Omit<BaseModel, 'kind'> & PushedAuthorizationRequestFields
 *   & Pick<InstanceType<PushedAuthorizationRequestClass>,
 *       | 'consume'
 *     >} PushedAuthorizationRequestShape
 */

/**
 * @typedef {Omit<BaseModelConstructor, 'prototype'> & {
 *   new (properties: PushedAuthorizationRequestInput): PushedAuthorizationRequest;
 *   prototype: PushedAuthorizationRequest;
 * }} PushedAuthorizationRequestConstructor
 */

export default (provider) => class PushedAuthorizationRequest extends instance(provider).BaseModel {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'consumed',
      'attestationJkt',
      'request',
      'dpopJkt',
      'trusted',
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

  async setAttestBinding(ctx) {
    await setAttestBinding(this, ctx);
  }
};
