/** @import { ResourceServer, ResourceServerInstance } from '../../types/index.js' */
/** @import * as crypto from 'node:crypto' */
/** @import { AsymmetricSigningAlgorithm, EncryptionAlgValues, EncryptionEncValues, SymmetricSigningAlgorithm } from '../consts/jwa.js' */
/** @import { TokenFormat } from './defaults.js' */

/**
 * @typedef {object} ResourceServerShape
 * @property {string} scope
 * @property {string | undefined} [audience]
 * @property {number | undefined} [accessTokenTTL] A positive safe integer number of seconds.
 * @property {TokenFormat | undefined} [accessTokenFormat]
 * @property {{
 *   sign?:
 *     | false
 *     | {alg?: AsymmetricSigningAlgorithm | undefined; kid?: string | undefined}
 *     | {
 *       alg: SymmetricSigningAlgorithm;
 *       key: crypto.KeyObject | crypto.webcrypto.CryptoKey | Buffer;
 *       kid?: string | undefined;
 *     }
 *     | undefined;
 *   encrypt?:
 *     | false
 *     | {
 *       alg: EncryptionAlgValues;
 *       enc: EncryptionEncValues;
 *       key: crypto.KeyObject | crypto.webcrypto.CryptoKey | Buffer;
 *       kid?: string | undefined;
 *     }
 *     | undefined;
 * } | undefined} [jwt]
 */

/**
 * @typedef {ResourceServer & {
 *   readonly scopes: Set<string>;
 *   identifier(): string;
 * }} ResourceServerInstanceShape
 */

/** @typedef {ResourceServer} ResourceServerOptions */

/** @type {new (identifier: string, data: ResourceServer) => ResourceServerInstance} */
const ResourceServerModel = class ResourceServer {
  /**
   * @param {string} identifier
   * @param {ResourceServerOptions} data
   */
  constructor(identifier, data) {
    this._identifier = identifier;
    this.audience = data.audience;
    this.scope = data.scope;
    this.accessTokenTTL = data.accessTokenTTL;
    this.accessTokenFormat = data.accessTokenFormat;
    this.jwt = data.jwt;
  }

  get scopes() {
    return new Set(this.scope?.split(' '));
  }

  identifier() {
    return this._identifier;
  }
};

export default ResourceServerModel;
