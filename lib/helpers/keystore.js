/** @import * as crypto from 'node:crypto' */
/** @typedef {crypto.webcrypto.JsonWebKey & {kty: string; pub?: string}} PublicJwk */

export class ExternalSigningKey {
  /** @type {PublicJwk | undefined} */
  #publicJwk;

  /** @type {string | undefined} */
  #kid;

  /** @type {string | undefined} */
  #alg;

  /** @returns {string | undefined} */
  get kid() {
    return this.#kid;
  }

  /** @param {string | undefined} value */
  set kid(value) {
    this.#kid = value;
  }

  /** @returns {string | undefined} */
  get alg() {
    return this.#alg;
  }

  /** @param {string | undefined} value */
  set alg(value) {
    this.#alg = value;
  }

  /** @returns {"sig"} */
  get use() {
    return 'sig';
  }

  #getPublicJwk() {
    this.#publicJwk ||= /** @type {PublicJwk} */ (
      /** @type {crypto.KeyObject} */ (this.keyObject()).export({ format: 'jwk' })
    );
    return this.#publicJwk;
  }

  /** @returns {string} */
  get kty() {
    return this.#getPublicJwk().kty;
  }

  /** @returns {string | undefined} */
  get pub() {
    return this.#getPublicJwk().pub;
  }

  /** @returns {string | undefined} */
  get e() {
    return this.#getPublicJwk().e;
  }

  /** @returns {string | undefined} */
  get n() {
    return this.#getPublicJwk().n;
  }

  /** @returns {string | undefined} */
  get x() {
    return this.#getPublicJwk().x;
  }

  /** @returns {string | undefined} */
  get y() {
    return this.#getPublicJwk().y;
  }

  /** @returns {string | undefined} */
  get crv() {
    return this.#getPublicJwk().crv;
  }

  /** @returns {string[] | undefined} */
  get x5c() {
    return undefined;
  }

  /** @returns {Promise<crypto.KeyObject> | crypto.KeyObject} */
  keyObject() {
    throw new Error('not implemented');
  }

  /**
   * @overload
   * @param {Uint8Array} data
   * @returns {Promise<Uint8Array> | Uint8Array}
   */
  /**
   * @param {Uint8Array} [_data]
   * @returns {Promise<Uint8Array> | Uint8Array}
   */
  sign(_data = undefined) {
    throw new Error('not implemented');
  }
}

const keyscore = (key, { alg, use }) => {
  let score = 0;

  if (alg && key.alg) {
    score++;
  }

  if (use && key.use) {
    score++;
  }

  return score;
};

const getKtyFromJWSAlg = (alg) => {
  switch (alg.substring(0, 2)) {
    case 'RS':
    case 'PS': return 'RSA';
    case 'HS': return 'oct';
    case 'ES': return 'EC';
    case 'Ed': return 'OKP';
    case 'ML': return 'AKP';
    default:
      throw new Error(`unsupported JWS algorithm (${alg})`);
  }
};

const getCrvFromJWSAlg = (alg) => {
  switch (alg) {
    case 'ES256': return 'P-256';
    case 'ES384': return 'P-384';
    case 'ES512': return 'P-521';
    case 'EdDSA':
    case 'Ed25519': return 'Ed25519';
    default:
      return undefined;
  }
};

const getKtyFromJWEAlg = (alg, epk) => {
  switch (alg[0]) {
    case 'A': return 'oct';
    case 'R': return 'RSA';
    case 'E': {
      if (epk) {
        return epk.crv.startsWith('X') ? 'OKP' : 'EC';
      }

      return ['OKP', 'EC'];
    }
    default:
      throw new Error(`unsupported JWE key management algorithm (${alg})`);
  }
};

const selectForDSA = Symbol();
const selectForEncDec = Symbol();
const filter = Symbol();

function stripPrivate(jwk) {
  const {
    d, p, q, dp, dq, qi, oth, priv, ...pub
  } = jwk;
  return pub;
}

class KeyStore {
  #keys;

  #cachedPub;

  constructor(keys = []) {
    this.#keys = keys;
  }

  [selectForDSA](options, operation) {
    const {
      alg,
      kid,
      kty = getKtyFromJWSAlg(alg),
      crv = getCrvFromJWSAlg(alg),
    } = options;

    const scoring = { alg, use: 'sig' };

    return this[filter]((jwk) => {
      let candidate = jwk.kty === kty;

      if (candidate && typeof kid === 'string') {
        candidate = kid === jwk.kid;
      }

      if (candidate && (typeof jwk.alg === 'string' || kty === 'AKP')) {
        candidate = alg === jwk.alg;
      }

      if (candidate && typeof jwk.use === 'string') {
        candidate = jwk.use === 'sig';
      }

      if (candidate && crv) {
        candidate = jwk.crv === crv;
      }

      if (candidate && Array.isArray(jwk.key_ops)) {
        candidate = jwk.key_ops.includes(operation);
      }

      return candidate;
    }, scoring);
  }

  selectForVerify(options) {
    return this[selectForDSA](options, 'verify');
  }

  selectForSign(options) {
    return this[selectForDSA](options, 'sign');
  }

  [selectForEncDec](options, operation) {
    const {
      alg,
      kid,
      epk,
      kty = getKtyFromJWEAlg(alg, epk),
    } = options;

    const scoring = { alg, use: 'enc' };

    return this[filter]((jwk) => {
      let candidate = Array.isArray(kty) ? kty.includes(jwk.kty) : jwk.kty === kty;

      if (candidate && kid !== undefined) {
        candidate = kid === jwk.kid;
      }

      if (candidate && jwk.alg !== undefined) {
        candidate = alg === jwk.alg;
      }

      if (candidate && jwk.use !== undefined) {
        candidate = jwk.use === 'enc';
      }

      if (candidate && epk) {
        candidate = epk.crv === jwk.crv;
      }

      if (candidate && Array.isArray(jwk.key_ops)) {
        switch (kty) {
          case 'RSA': {
            candidate = jwk.key_ops.includes(operation);
            break;
          }
          case 'EC':
          case 'OKP': {
            if (operation === 'decrypt') candidate = jwk.key_ops.includes('deriveBits');
            break;
          }
          default:
        }
      }

      return candidate;
    }, scoring);
  }

  selectForDecrypt(options) {
    return this[selectForEncDec](options, 'decrypt');
  }

  selectForEncrypt(options) {
    return this[selectForEncDec](options, 'encrypt');
  }

  [filter](selector, scoring) {
    return this.#keys
      .filter(selector)
      .sort((first, second) => keyscore(second, scoring) - keyscore(first, scoring));
  }

  add(key) {
    this.#keys.push(key);
  }

  clear() {
    this.#keys = [];
  }

  getKeyObject(input, getPublic = false) {
    if (input instanceof ExternalSigningKey) {
      return getPublic ? input.keyObject() : input;
    }

    if (input.kty === 'oct' || (!input.d && !input.priv) || !getPublic) {
      return input;
    }

    this.#cachedPub ||= new WeakMap();

    if (!this.#cachedPub.has(input)) {
      this.#cachedPub.set(input, stripPrivate(input));
    }

    return this.#cachedPub.get(input);
  }

  * [Symbol.iterator]() {
    for (const key of this.#keys) {
      yield key;
    }
  }
}

export default KeyStore;
