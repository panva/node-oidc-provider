import * as crypto from 'node:crypto';

import instance from '../helpers/weak_cache.js';
import epochTime from '../helpers/epoch_time.js';

/** @import { ReplayDetection } from '../../types/index.js' */
/** @import { BaseModel, BaseModelConstructor } from './base_model.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   readonly kind: 'ReplayDetection';
 *   iss?: string | undefined;
 * }} ReplayDetectionFields
 */

/**
 * @typedef {ReturnType<typeof import('./replay_detection.js').default>} ReplayDetectionClass
 */

/**
 * @typedef {Omit<BaseModel, 'kind'> & ReplayDetectionFields} ReplayDetectionShape
 */

/**
 * @typedef {Omit<BaseModelConstructor, 'prototype'> & Pick<ReplayDetectionClass, 'unique'> & {
 *   new (): ReplayDetection;
 *   prototype: ReplayDetection;
 * }} ReplayDetectionConstructor
 */

export default (provider) => class ReplayDetection extends instance(provider).BaseModel {
  static get IN_PAYLOAD() {
    return [
      ...super.IN_PAYLOAD,
      'iss',
    ];
  }

  /**
   * @param {string} iss
   * @param {string} jti
   * @param {number} exp
   * @returns {Promise<boolean>}
   */
  static async unique(iss, jti, exp) {
    const id = crypto.hash('sha256', `${iss}${jti}`, 'base64url');

    const found = await this.find(id);

    if (found) {
      return false;
    }

    const inst = this.instantiate({ jti: id, iss });

    await inst.save(exp - epochTime());

    return true;
  }
};
