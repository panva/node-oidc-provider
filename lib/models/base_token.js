import als from '../helpers/als.js';
import { positiveInteger } from '../helpers/configuration_result.js';
import instance from '../helpers/weak_cache.js';


/**
 * @typedef {<T>(this: { new(...args: any[]): T }, jti: string, options?: { ignoreExpiration?: boolean | undefined }) => Promise<T | undefined>} BaseTokenFind
 */

/** @import { Client } from '../../types/index.js' */
/** @import { BaseModel, BaseModelConstructor } from './base_model.js' */

/**
 * Fields populated from the model payload and runtime state.
 *
 * @typedef {{
 *   iat: number;
 *   exp?: number | undefined;
 *   jti: string;
 *   readonly kind: string;
 *   clientId?: string | undefined;
 *   readonly format?: string | undefined;
 * }} BaseTokenFields
 */

/**
 * @typedef {Omit<BaseModel, 'iat' | 'exp' | 'jti' | 'kind' | 'save'> & BaseTokenFields & {
 *   client?: Client | undefined;
 *   save(): Promise<string>;
 *   readonly expiration: number;
 *   readonly scopes: Set<string>;
 *   readonly resourceIndicators: Set<string | undefined>;
 * }} BaseToken
 */

/**
 * @typedef {Omit<BaseModelConstructor, 'find' | 'prototype'> & {
 *   new (): BaseToken;
 *   prototype: BaseToken;
 *   find: BaseTokenFind;
 * }} BaseTokenConstructor
 */

/** @returns {BaseTokenConstructor} */
export default function getBaseToken(provider) {
  class BaseToken extends instance(provider).BaseModel {
    #client;

    #resourceServer;

    constructor({
      client, resourceServer, expiresIn, ...rest
    } = {}) {
      super(rest);
      if (typeof client !== 'undefined') {
        this.client = client;
      }
      if (typeof resourceServer !== 'undefined') {
        this.resourceServer = resourceServer;
      }
      if (typeof expiresIn !== 'undefined') {
        this.expiresIn = expiresIn;
      }
    }

    /** @param {Client} client */
    set client(client) {
      this.clientId = client.clientId;
      this.#client = client;
    }

    /** @type {import('./base_token.js').BaseToken['client']} */
    get client() {
      return this.#client;
    }

    set resourceServer(resourceServer) {
      this.setAudience(resourceServer.audience || resourceServer.identifier());
      this.#resourceServer = resourceServer;
    }

    get resourceServer() {
      return this.#resourceServer;
    }

    static expiresIn(...args) {
      const ttl = instance(provider).configuration.ttl[this.name];
      const path = `ttl.${this.name}`;

      if (typeof ttl === 'number') {
        return positiveInteger(ttl, path);
      }

      if (typeof ttl === 'function') {
        return positiveInteger(ttl(...args), path);
      }

      return undefined;
    }

    /** @type {import('./base_token.js').BaseToken['save']} */
    async save() {
      return super.save(this.remainingTTL);
    }

    /** @type {BaseTokenConstructor['IN_PAYLOAD']} */
    static get IN_PAYLOAD() {
      return [
        ...super.IN_PAYLOAD,
        'clientId',
      ];
    }

    /** @type {import('./base_token.js').BaseToken['expiration']} */
    get expiration() {
      if (!this.expiresIn) {
        this.expiresIn = this.constructor.expiresIn(als.getStore(), this, this.#client);
      }

      return this.expiresIn;
    }

    /** @type {import('./base_token.js').BaseToken['scopes']} */
    get scopes() {
      return new Set(this.scope?.split(' '));
    }

    /** @type {import('./base_token.js').BaseToken['resourceIndicators']} */
    get resourceIndicators() {
      return new Set(Array.isArray(this.resource) ? this.resource : [this.resource]);
    }
  }

  return BaseToken;
}
