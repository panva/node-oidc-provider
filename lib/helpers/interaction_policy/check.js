/** @import { UnknownObject } from '../../../types/index.js' */
/** @import { CanBePromise } from '../../index.js' */
/** @import { KoaContextWithOIDC } from '../../provider.js' */

/** @typedef {(ctx: KoaContextWithOIDC) => CanBePromise<boolean>} CheckPredicate */
/** @typedef {(ctx: KoaContextWithOIDC) => CanBePromise<UnknownObject | undefined>} PolicyDetails */

class Check {
  /** @readonly @type {true} */
  static REQUEST_PROMPT = true;

  /** @readonly @type {false} */
  static NO_NEED_TO_PROMPT = false;

  /**
   * @overload
   * @param {string} reason
   * @param {string} description
   * @param {string} error
   * @param {CheckPredicate} check
   * @param {PolicyDetails} [details]
   */
  /**
   * @overload
   * @param {string} reason
   * @param {string} description
   * @param {CheckPredicate} check
   * @param {PolicyDetails} [details]
   */
  /**
   * @param {string} reason
   * @param {string} description
   * @param {string | CheckPredicate | undefined} error
   * @param {CheckPredicate | PolicyDetails | (() => void)} [check]
   * @param {PolicyDetails | (() => void)} [details]
   */
  constructor(reason, description, error, check = () => {}, details = () => {}) {
    if (typeof error === 'function') {
      details = /** @type {PolicyDetails} */ (check);
      check = error;
      error = undefined;
    }
    /** @type {string} */
    this.reason = reason;
    /** @type {string} */
    this.description = description;
    /** @type {string | undefined} */
    this.error = error;
    /** @type {PolicyDetails} */
    this.details = /** @type {PolicyDetails} */ (details);
    /** @type {CheckPredicate} */
    this.check = /** @type {CheckPredicate} */ (check);
  }
}

export default Check;
