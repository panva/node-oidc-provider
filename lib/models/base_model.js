/** @import { Adapter } from '../../types/index.js' */
import snakeCase from '../helpers/_/snake_case.js';
import epochTime from '../helpers/epoch_time.js';
import isConstructable from '../helpers/type_validators.js';
import instance from '../helpers/weak_cache.js';

import * as opaque from './formats/opaque.js';
import pickPayload from './payload.js';

const IN_PAYLOAD = [
  'iat',
  'exp',
  'jti',
  'kind',
];

const adapterCache = new WeakMap();


/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   iat?: number | undefined;
 *   exp?: number | undefined;
 * }} BaseModelFields
 */

/**
 * @typedef {ReturnType<typeof getBaseModel>} BaseModelClass
 */

/**
 * @typedef {BaseModelFields
 *   & Pick<InstanceType<BaseModelClass>,
 *       | 'kind'
 *       | 'jti'
 *       | 'save'
 *       | 'destroy'
 *       | 'adapter'
 *       | 'emit'
 *       | 'ttlPercentagePassed'
 *       | 'isValid'
 *       | 'isExpired'
 *       | 'remainingTTL'
 *     >} BaseModel
 */

/**
 * @typedef {Pick<BaseModelClass, 'adapter' | 'find'> & {
 *   new (): BaseModel;
 *   prototype: BaseModel;
 *   IN_PAYLOAD: string[];
 * }} BaseModelConstructor
 */

export default function getBaseModel(provider) {
  function adapter(ctx) {
    const obj = typeof ctx === 'function' ? ctx : ctx.constructor;

    if (!adapterCache.has(obj)) {
      if (isConstructable(instance(provider).Adapter)) {
        adapterCache.set(obj, new (instance(provider).Adapter)(obj.name));
      } else {
        adapterCache.set(obj, instance(provider).Adapter(obj.name));
      }
    }

    return adapterCache.get(obj);
  }

  class BaseModel {
    constructor(input = {}) {
      const payload = pickPayload(this.constructor, input);
      const { jti, kind } = payload;

      for (const key of Object.keys(payload)) {
        if (key !== 'jti' && key !== 'kind') {
          if (key === '__proto__') {
            Object.defineProperty(this, key, {
              configurable: true,
              enumerable: true,
              value: payload[key],
              writable: true,
            });
          } else {
            this[key] = payload[key];
          }
        }
      }

      if (kind && kind !== this.constructor.name) {
        throw new TypeError('kind mismatch');
      }

      /**
       * @type {string}
       */
      this.kind = kind || this.constructor.name;
      /**
       * @type {string}
       */
      this.jti = jti;
    }

    static instantiate(payload) {
      return new this(payload);
    }

    generateTokenId() {
      return opaque.generateTokenId(provider, this);
    }

    async getValueAndPayload() {
      return opaque.getValueAndPayload(provider, this);
    }

    static async verify(stored, options = {}) {
      return opaque.verify(provider, stored, options);
    }

    /**
     * @param {number} [ttl]
     * @returns {Promise<string>}
     */
    async save(ttl) {
      if (!this.jti) {
        this.jti = this.generateTokenId();
      }

      // this is true for all BaseToken descendants
      if (typeof this.constructor.expiresIn !== 'function') {
        this.exp = epochTime() + ttl;
      }

      const { value, payload } = await this.getValueAndPayload();

      if (payload) {
        await this.adapter.upsert(this.jti, payload, ttl);
        this.iat = payload.iat;
        if (payload.exp !== undefined) this.exp = payload.exp;
        this.emit('saved');
      } else {
        this.emit('issued');
      }

      return value;
    }

    /**
     * @returns {Promise<void>}
     */
    async destroy() {
      await this.adapter.destroy(this.jti);
      this.emit('destroyed');
    }

    /**
     * @readonly
     * @returns {Adapter}
     */
    static get adapter() {
      return adapter(this);
    }

    /**
     * @readonly
     * @returns {Adapter}
     */
    get adapter() {
      return adapter(this);
    }

    /**
     * @returns {string[]}
     */
    static get IN_PAYLOAD() { return IN_PAYLOAD; }

    /**
     * @template T
     * @overload
     * @this {{ new(...args: any[]): T }}
     * @param {string} id
     * @param {object} [options]
     * @returns {Promise<T | undefined>}
     */
    /**
     * @template T
     * @this {{ new(...args: any[]): T }}
     * @param {string} value
     * @param {{ ignoreExpiration?: boolean | undefined }} [options]
     * @returns {Promise<T | undefined>}
     */
    static async find(value, { ignoreExpiration = false } = {}) {
      if (typeof value !== 'string') {
        return undefined;
      }

      const stored = await this.adapter.find(value);
      if (!stored) {
        return undefined;
      }

      try {
        const payload = await this.verify(stored, { ignoreExpiration });

        return this.instantiate(payload);
      } catch {
        return undefined;
      }
    }

    /**
     * @param {string} eventName
     * @returns {void}
     */
    emit(eventName) {
      provider.emit(`${snakeCase(this.kind)}.${eventName}`, this);
    }

    /*
     * ttlPercentagePassed
     * returns a Number (0 to 100) with the value being percentage of the token's ttl already
     * passed. The higher the percentage the older the token is. At 0 the token is fresh, at a 100
     * it is expired.
     */
    /**
     * @returns {number}
     */
    ttlPercentagePassed() {
      const now = epochTime();
      const percentage = Math.floor(100 * ((now - this.iat) / (this.exp - this.iat)));
      return Math.max(Math.min(100, percentage), 0);
    }

    /**
     * @readonly
     * @returns {boolean}
     */
    get isValid() { return !this.isExpired; }

    /**
     * @readonly
     * @returns {boolean}
     */
    get isExpired() { return this.exp <= epochTime(); }

    /**
     * @readonly
     * @returns {number}
     */
    get remainingTTL() {
      if (!this.exp) {
        return this.expiration;
      }
      return this.exp - epochTime();
    }
  }

  return BaseModel;
}
