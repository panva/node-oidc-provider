import * as crypto from 'node:crypto';
import { STATUS_CODES } from 'node:http';

import KeyStore from '../helpers/keystore.js';
import snakeCase from '../helpers/_/snake_case.js';
import mapKeys from '../helpers/_/map_keys.js';
import camelCase from '../helpers/_/camel_case.js';
import isPlainObject from '../helpers/_/is_plain_object.js';
import * as base64url from '../helpers/base64url.js';
import nanoid from '../helpers/nanoid.js';
import epochTime from '../helpers/epoch_time.js';
import isConstructable from '../helpers/type_validators.js';
import instance from '../helpers/weak_cache.js';
import constantEquals from '../helpers/constant_equals.js';
import { InvalidClient, InvalidClientMetadata } from '../helpers/errors.js';
import certificateThumbprint from '../helpers/certificate_thumbprint.js';
import sectorIdentifier from '../helpers/sector_identifier.js';
import { LOOPBACKS } from '../consts/client_attributes.js';
import sectorValidate from '../helpers/sector_validate.js';
import addClient from '../helpers/add_client.js';
import getSchema from '../helpers/client_schema.js';
import fetchRequest from '../helpers/fetch_request.js';
import fetchBodyCheck from '../helpers/fetch_body_check.js';
import { isValidClientIdUrl, resolveClientByMetadataDocument } from '../helpers/client_id_metadata_document.js';

// intentionally ignore x5t#S256 so that they are left to be calculated by the library
const EC_CURVES = new Set(['P-256', 'P-384', 'P-521']);
const OKP_SUBTYPES = new Set(['Ed25519', 'X25519']);
const CLIENT_JWK_REQUIREMENTS = new Map([
  ['EC', { required: ['x', 'y'], privateParameters: ['d'], subtype: { parameter: 'crv', values: EC_CURVES } }],
  ['OKP', { required: ['x'], privateParameters: ['d'], subtype: { parameter: 'crv', values: OKP_SUBTYPES } }],
  ['AKP', { required: ['alg', 'pub'], privateParameters: ['priv'] }],
  ['RSA', { required: ['e', 'n'], privateParameters: ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'] }],
]);

function stripLoopbackPort(uri) {
  const parsed = URL.parse(uri);
  if (!parsed || parsed.protocol !== 'http:' || !LOOPBACKS.has(parsed.hostname)) {
    return undefined;
  }

  const schemeEnd = uri.indexOf('://');
  if (schemeEnd === -1) {
    return undefined;
  }

  const authorityStart = schemeEnd + 3;
  const authorityEndOffset = uri.slice(authorityStart).search(/[/?#]/u);
  const authorityEnd = authorityEndOffset === -1
    ? uri.length
    : authorityStart + authorityEndOffset;
  const authority = uri.slice(authorityStart, authorityEnd);
  const hostStart = authority.lastIndexOf('@') + 1;
  const hostAndPort = authority.slice(hostStart);

  let portStart;
  if (hostAndPort.startsWith('[')) {
    const bracketEnd = hostAndPort.indexOf(']');
    if (bracketEnd === -1 || hostAndPort[bracketEnd + 1] !== ':') {
      return uri;
    }
    portStart = hostStart + bracketEnd + 1;
  } else {
    const portOffset = hostAndPort.lastIndexOf(':');
    if (portOffset === -1) {
      return uri;
    }
    portStart = hostStart + portOffset;
  }

  if (!/^\d*$/u.test(authority.slice(portStart + 1))) {
    return undefined;
  }

  return `${uri.slice(0, authorityStart + portStart)}${uri.slice(authorityEnd)}`;
}

const validateJWKS = (jwks) => {
  if (jwks !== undefined) {
    if (!Array.isArray(jwks?.keys) || !jwks.keys.every(isPlainObject)) {
      throw new InvalidClientMetadata('client JSON Web Key Set is invalid');
    }
  }
};

const nonSecretAuthMethods = new Set([
  'private_key_jwt',
  'none',
  'tls_client_auth',
  'self_signed_tls_client_auth',
  'attest_jwt_client_auth',
  'attest_jwt_client_auth_dpop',
]);
const clientEncryptions = [
  'id_token_encrypted_response_alg',
  'request_object_encryption_alg',
  'userinfo_encrypted_response_alg',
  'introspection_encrypted_response_alg',
  'authorization_encrypted_response_alg',
];
const signAlgAttributes = [
  'id_token_signed_response_alg',
  'request_object_signing_alg',
  'token_endpoint_auth_signing_alg',
  'userinfo_signed_response_alg',
  'introspection_signed_response_alg',
  'authorization_signed_response_alg',
];

function isSymmetricAlg(prop) {
  const value = this[prop];
  return /^(A|dir$)/.test(value);
}

function isHmac(prop) {
  const value = this[prop];
  return /^HS/.test(value);
}

function checkJWK(jwk, i) {
  const prefix = `jwks.keys[${i}]`;

  try {
    const invalid = (message) => {
      throw new Error(message, { cause: jwk });
    };
    const requireString = (parameter, { keyType, optional = false } = {}) => {
      if (optional && jwk[parameter] === undefined) return;

      if (!(typeof jwk[parameter] === 'string' && jwk[parameter])) {
        const qualifier = keyType ? ` for ${keyType} keys` : optional ? ' if provided' : '';
        invalid(`${prefix}.${parameter} must be a non-empty string${qualifier}`);
      }
    };

    if (!(isPlainObject(jwk))) invalid(`${prefix} must be a plain object`);
    requireString('kty');

    const requirements = CLIENT_JWK_REQUIREMENTS.get(jwk.kty);
    if (!requirements) {
      if (jwk.kty === 'oct') invalid(`${prefix} must not contain symmetric keys`);
      return undefined;
    }

    const keyType = jwk.kty;
    if (requirements.subtype) {
      requireString(requirements.subtype.parameter, { keyType });
      if (!requirements.subtype.values.has(jwk[requirements.subtype.parameter])) return undefined;
    }

    for (const parameter of requirements.required) {
      requireString(parameter, { keyType });
    }

    for (const parameter of requirements.privateParameters) {
      if (jwk[parameter] !== undefined) {
        invalid(`${prefix}.${parameter} must not be provided for ${keyType} keys`);
      }
    }

    for (const parameter of ['alg', 'kid', 'use']) {
      requireString(parameter, { optional: true });
    }

    if (!(jwk.x5c === undefined || (Array.isArray(jwk.x5c) && jwk.x5c.every((x) => typeof x === 'string' && x)))) {
      invalid(`${prefix}.x5c must be an array of non-empty strings if provided`);
    }
  } catch (cause) {
    throw new InvalidClientMetadata('client JSON Web Key Set is invalid', { cause });
  }

  return jwk;
}

function deriveEncryptionKey(secret, length) {
  const digest = length <= 32 ? 'sha256' : length <= 48 ? 'sha384' : length <= 64 ? 'sha512' : false;
  if (!digest) {
    throw new Error('unsupported symmetric encryption key derivation');
  }
  return crypto.hash(digest, secret, 'buffer').subarray(0, length);
}

/** @import { Client, BackchannelAuthenticationRequest, UnknownObject, ClientMetadata, Adapter } from '../../types/index.js' */
/** @import { CanBePromise } from '../index.js' */
/** @import { ResponseType } from '../consts/configuration.js' */
/** @import { FapiProfile } from '../helpers/defaults.js' */

/**
 * Camel-case recognized metadata just as the Client constructor does.
 *
 * @template {string} Key
 * @typedef {Key extends `${infer Head}_${infer Tail}` ? `${Head}${Capitalize<CamelCaseMetadataKey<Tail>>}` : Key} CamelCaseMetadataKey
 */

/**
 * @template Metadata
 * @typedef {{
 *   readonly [Key in keyof Metadata as Key extends string
 *     ? string extends Key ? never : CamelCaseMetadataKey<Key>
 *     : never]: Metadata[Key];
 * }} CamelCasedMetadata
 */

/**
 * Client instances preserve unknown metadata and widen algorithm identifiers to strings.
 *
 * @typedef {{
 *   readonly idTokenSignedResponseAlg?: string | undefined;
 *   readonly tokenEndpointAuthMethod?: string | undefined;
 *   readonly tokenEndpointAuthSigningAlg?: string | undefined;
 *   readonly userinfoSignedResponseAlg?: string | undefined;
 *   readonly introspectionSignedResponseAlg?: string | undefined;
 *   readonly introspectionEncryptedResponseAlg?: string | undefined;
 *   readonly introspectionEncryptedResponseEnc?: string | undefined;
 *   readonly requestObjectSigningAlg?: string | undefined;
 *   readonly requestObjectEncryptionAlg?: string | undefined;
 *   readonly requestObjectEncryptionEnc?: string | undefined;
 *   readonly idTokenEncryptedResponseAlg?: string | undefined;
 *   readonly idTokenEncryptedResponseEnc?: string | undefined;
 *   readonly userinfoEncryptedResponseAlg?: string | undefined;
 *   readonly userinfoEncryptedResponseEnc?: string | undefined;
 *   readonly authorizationSignedResponseAlg?: string | undefined;
 *   readonly authorizationEncryptedResponseAlg?: string | undefined;
 *   readonly authorizationEncryptedResponseEnc?: string | undefined;
 * }} ClientFieldOverrides
 */

/**
 * @typedef {Omit<CamelCasedMetadata<ClientMetadata>, keyof ClientFieldOverrides> & ClientFieldOverrides & UnknownObject} ClientFields
 */

/**
 * @typedef {ClientFields & {
 *   backchannelPing(backchannelAuthenticationRequest: BackchannelAuthenticationRequest): Promise<void>;
 *   responseTypeAllowed(type: ResponseType): boolean;
 *   responseModeAllowed(responseMode: string, responseType: ResponseType, fapiProfile: FapiProfile | undefined): boolean;
 *   grantTypeAllowed(type: string): boolean;
 *   redirectUriAllowed(value: string): boolean;
 *   postLogoutRedirectUriAllowed(value: string): boolean;
 *   metadata(): ClientMetadata;
 *   includeSid(): boolean;
 *   compareClientSecret(actual: string): CanBePromise<boolean>;
 *   readonly clientAuthMethod?: string | undefined;
 *   readonly clientAuthSigningAlg?: string | undefined;
 * }} ClientShape
 */

/**
 * @typedef {{
 *   new (): Client;
 *   prototype: Client;
 *   readonly adapter: Adapter;
 *   validate(metadata: ClientMetadata): Promise<void>;
 *   find(id: string): Promise<Client | undefined>;
 * }} ClientConstructor
 */

/** @returns {ClientConstructor} */
export default function getClient(provider) {
  class ClientKeyStore extends KeyStore {
    #client;

    #provider = provider;

    constructor(clientInstance) {
      super();

      this.#client = clientInstance;
    }

    get client() {
      return this.#client;
    }

    get provider() {
      return this.#provider;
    }

    get jwksUri() {
      return this.client?.jwksUri;
    }

    fresh() {
      if (!this.jwksUri) return true;
      const now = epochTime();
      return !!this.freshUntil && this.freshUntil > now;
    }

    stale() {
      return !this.fresh();
    }

    add(key) {
      if (this.client.clientAuthMethod === 'self_signed_tls_client_auth' && Array.isArray(key.x5c) && key.x5c.length) {
        key['x5t#S256'] = certificateThumbprint(key.x5c[0]);
      }
      super.add(key);
    }

    async refresh() {
      if (this.fresh()) return;

      if (!this.lock) {
        this.lock = (async () => {
          const response = await fetchRequest(provider, new URL(this.jwksUri).href, {
            method: 'GET',
            headers: {
              Accept: 'application/json',
            },
          });

          const buf = await fetchBodyCheck(provider, 'jwks_uri', response);
          const body = JSON.parse(buf.toString());
          const { headers, status } = response;

          if (status !== 200) {
            throw new Error(`unexpected jwks_uri response status code, expected 200 OK, got ${status} ${STATUS_CODES[status]}`, { cause: response });
          }

          validateJWKS(body);
          const keys = body.keys.map(checkJWK).filter(Boolean);

          // min refetch in 60 seconds unless cache headers say a longer response ttl
          const freshUntil = [epochTime() + 60];

          if (headers.has('expires')) {
            freshUntil.push(epochTime(Date.parse(headers.get('expires'))));
          }

          if (headers.has('cache-control') && /max-age=(\d+)/.test(headers.get('cache-control'))) {
            const maxAge = parseInt(RegExp.$1, 10);
            freshUntil.push(epochTime() + maxAge);
          }

          this.clear();
          keys.forEach(ClientKeyStore.prototype.add.bind(this));
          this.freshUntil = Math.max(...freshUntil.filter(Boolean));

          delete this.lock;
        })().catch((cause) => {
          delete this.lock;
          throw new InvalidClientMetadata('client JSON Web Key Set failed to be refreshed', { cause });
        });
      }

      await this.lock;
    }
  }

  function buildAsymmetricKeyStore(client) {
    Object.defineProperty(client, 'asymmetricKeyStore', {
      configurable: true,
      get() {
        const keystore = new ClientKeyStore(this);
        Object.defineProperty(this, 'asymmetricKeyStore', {
          configurable: false,
          value: keystore,
        });

        return this.asymmetricKeyStore;
      },
    });
  }

  function buildSymmetricKeyStore(client) {
    const { configuration } = instance(provider);
    Object.defineProperty(client, 'symmetricKeyStore', {
      configurable: false,
      value: new KeyStore(),
    });

    const algs = new Set();

    if (client.clientSecret) {
      if (client.clientAuthMethod === 'client_secret_jwt') {
        if (client.clientAuthSigningAlg) {
          algs.add(client.clientAuthSigningAlg);
        } else {
          configuration.clientAuthSigningAlgValues?.forEach(Set.prototype.add.bind(algs));
        }
      }

      [
        'introspectionSignedResponseAlg',
        'userinfoSignedResponseAlg',
        'authorizationSignedResponseAlg',
        'idTokenSignedResponseAlg',
        'requestObjectSigningAlg',
      ].forEach((prop) => {
        algs.add(client[prop]);
      });

      if (!client.requestObjectSigningAlg) {
        configuration.requestObjectSigningAlgValues.forEach(Set.prototype.add.bind(algs));
      }

      configuration.requestObjectEncryptionAlgValues.forEach(Set.prototype.add.bind(algs));

      if (configuration.requestObjectEncryptionAlgValues.includes('dir')) {
        configuration.requestObjectEncryptionEncValues.forEach(Set.prototype.add.bind(algs));
      }

      [
        'idTokenEncryptedResponse',
        'userinfoEncryptedResponse',
        'introspectionEncryptedResponse',
        'authorizationEncryptedResponse',
      ].forEach((prop) => {
        algs.add(client[`${prop}Alg`]);
        if (client[`${prop}Alg`] === 'dir') {
          algs.add(client[`${prop}Enc`]);
        }
      });

      algs.delete(undefined);

      for (const alg of algs) {
        if (!(
          alg.startsWith('HS')
          || /^A(\d{3})(?:GCM)?KW$/.test(alg)
          || /^A(\d{3})(?:GCM|CBC-HS(\d{3}))$/.test(alg)
        )) {
          algs.delete(alg);
        }
      }

      for (const alg of algs) {
        if (alg.startsWith('HS')) {
          client.symmetricKeyStore.add({
            alg, use: 'sig', kty: 'oct', k: base64url.encode(client.clientSecret),
          });
        } else if (/^A(\d{3})(?:GCM)?KW$/.test(alg)) {
          const len = parseInt(RegExp.$1, 10) / 8;
          client.symmetricKeyStore.add({
            alg, use: 'enc', kty: 'oct', k: deriveEncryptionKey(client.clientSecret, len).toString('base64url'),
          });
        } else if (/^A(\d{3})(?:GCM|CBC-HS(\d{3}))$/.test(alg)) {
          const len = parseInt(RegExp.$2 || RegExp.$1, 10) / 8;
          client.symmetricKeyStore.add({
            alg, use: 'enc', kty: 'oct', k: deriveEncryptionKey(client.clientSecret, len).toString('base64url'),
          });
        }
      }
    }
  }

  class Client {
    #sectorIdentifier = null;

    static #Schema = getSchema(provider);

    static #adapter;

    constructor(metadata, ctx, { cimd } = {}) {
      const schema = new Client.Schema(metadata, ctx, undefined, cimd);

      Object.assign(this, mapKeys(schema, (_value, key) => {
        if (!instance(provider).RECOGNIZED_METADATA.includes(key)) {
          return key;
        }

        return camelCase(key);
      }));

      buildAsymmetricKeyStore(this);
      buildSymmetricKeyStore(this);

      validateJWKS(this.jwks);

      if (this.jwks) {
        this.jwks.keys
          .map(checkJWK)
          .filter(Boolean)
          .forEach(ClientKeyStore.prototype.add.bind(this.asymmetricKeyStore));
      }
    }

    /** @type {ClientConstructor['adapter']} */
    static get adapter() {
      this.#adapter ||= isConstructable(instance(provider).Adapter)
        ? new (instance(provider).Adapter)('Client')
        : instance(provider).Adapter('Client');
      return this.#adapter;
    }

    /** @type {import('../../types/index.js').Client['backchannelPing']} */
    async backchannelPing(backchannelAuthenticationRequest) {
      if (
        !this.backchannelClientNotificationEndpoint
        || this.backchannelTokenDeliveryMode !== 'ping'
        || !backchannelAuthenticationRequest
        || !backchannelAuthenticationRequest.jti
        || backchannelAuthenticationRequest.kind !== 'BackchannelAuthenticationRequest'
        || !backchannelAuthenticationRequest.params.client_notification_token
      ) {
        throw new TypeError();
      }

      return fetchRequest(provider, new URL(this.backchannelClientNotificationEndpoint).href, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          authorization: `Bearer ${backchannelAuthenticationRequest.params.client_notification_token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ auth_req_id: backchannelAuthenticationRequest.jti }),
      }).then((response) => {
        const { status } = response;
        if (status !== 204 && status !== 200) {
          const error = new Error(`expected 204 No Content from ${this.backchannelClientNotificationEndpoint}, got: ${status} ${STATUS_CODES[status]}`);
          error.response = response;
          throw error;
        }
      });
    }

    async backchannelLogout(sub, sid) {
      const logoutToken = new provider.IdToken({ sub }, { client: this, ctx: undefined });
      logoutToken.mask = { sub: null };
      logoutToken.set('events', {
        'http://schemas.openid.net/event/backchannel-logout': {},
      });
      logoutToken.set('jti', nanoid());

      if (this.backchannelLogoutSessionRequired) {
        logoutToken.set('sid', sid);
      }

      return fetchRequest(provider, new URL(this.backchannelLogoutUri).href, {
        method: 'POST',
        redirect: 'manual',
        headers: {
          'content-type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ logout_token: await logoutToken.issue({ use: 'logout' }) }),
      }).then((response) => {
        const { status } = response;
        if (status !== 200 && status !== 204) {
          const error = new Error(`expected 200 OK from ${this.backchannelLogoutUri}, got: ${status} ${STATUS_CODES[status]}`);
          error.response = response;
          throw error;
        }
      });
    }

    /** @type {import('../../types/index.js').Client['responseTypeAllowed']} */
    responseTypeAllowed(type) {
      return this.responseTypes.includes(type);
    }

    /** @type {import('../../types/index.js').Client['responseModeAllowed']} */
    responseModeAllowed(responseMode, responseType, fapiProfile) {
      if (fapiProfile === '1.0 Final' && !responseType.includes('id_token') && !responseMode.includes('jwt')) {
        return false;
      }

      return this.responseModes?.includes(responseMode) !== false;
    }

    /** @type {import('../../types/index.js').Client['grantTypeAllowed']} */
    grantTypeAllowed(type) {
      return this.grantTypes.includes(type);
    }

    #redirectAllowed(value, allowedUris) {
      if (allowedUris.includes(value)) {
        return true;
      }

      if (this.applicationType !== 'native') {
        return false;
      }

      const withoutPort = stripLoopbackPort(value);
      if (withoutPort === undefined) {
        return false;
      }

      return allowedUris.some((allowed) => stripLoopbackPort(allowed) === withoutPort);
    }

    /** @type {import('../../types/index.js').Client['redirectUriAllowed']} */
    redirectUriAllowed(value) {
      return this.#redirectAllowed(value, this.redirectUris);
    }

    /** @type {import('../../types/index.js').Client['postLogoutRedirectUriAllowed']} */
    postLogoutRedirectUriAllowed(value) {
      return this.#redirectAllowed(value, this.postLogoutRedirectUris);
    }

    /** @type {ClientConstructor['validate']} */
    static async validate(metadata) {
      const client = new Client(metadata);

      if (client.sectorIdentifierUri !== undefined) {
        await sectorValidate(provider, client);
      }
    }

    /** @type {import('../../types/index.js').Client['metadata']} */
    metadata() {
      return mapKeys(this, (_value, key) => {
        const snaked = snakeCase(key);
        if (!instance(provider).RECOGNIZED_METADATA.includes(snaked)) {
          return key;
        }

        return snaked;
      });
    }

    get sectorIdentifier() {
      if (this.#sectorIdentifier === null) {
        this.#sectorIdentifier = sectorIdentifier(this);
      }

      return this.#sectorIdentifier;
    }

    /** @type {import('../../types/index.js').Client['includeSid']} */
    includeSid() {
      return this.backchannelLogoutUri && this.backchannelLogoutSessionRequired;
    }

    /** @type {import('../../types/index.js').Client['compareClientSecret']} */
    compareClientSecret(actual) {
      return constantEquals(this.clientSecret, actual, 1000);
    }

    checkClientSecretExpiration(message, errorOverride) {
      if (!this.clientSecretExpiresAt) {
        return;
      }

      const { clockTolerance } = instance(provider).configuration;

      if (epochTime() - clockTolerance >= this.clientSecretExpiresAt) {
        const err = new InvalidClient(message, `client_id ${this.clientId} client_secret expired at ${this.clientSecretExpiresAt}`);
        if (errorOverride) {
          err.error = errorOverride;
          err.message = errorOverride;
        }
        throw err;
      }
    }

    /** @type {import('../../types/index.js').Client['clientAuthMethod']} */
    get clientAuthMethod() {
      return this.tokenEndpointAuthMethod;
    }

    /** @type {import('../../types/index.js').Client['clientAuthSigningAlg']} */
    get clientAuthSigningAlg() {
      return this.tokenEndpointAuthSigningAlg;
    }

    /** @type {ClientConstructor['find']} */
    static async find(id) {
      if (typeof id !== 'string' || !id.length) {
        return undefined;
      }

      const { staticClients, dynamicClients } = instance(provider);

      const cached = staticClients?.get(id);
      if (cached) {
        if (!(cached instanceof Client)) {
          const client = new Client(cached);
          if (client.sectorIdentifierUri !== undefined) {
            await sectorValidate(provider, client);
          }
          Object.defineProperty(client, 'noManage', { value: true });
          staticClients.set(id, client);
          return client;
        }

        return cached;
      }

      const properties = await this.adapter.find(id);

      if (properties) {
        const propHash = crypto.hash('sha256', JSON.stringify(properties), 'base64url');
        let client = dynamicClients.get(propHash);

        if (!client) {
          client = await addClient(provider, properties);
          dynamicClients.set(propHash, client);
        }

        return client;
      }

      if (
        instance(provider).features.clientIdMetadataDocument.enabled
        && isValidClientIdUrl(id)
      ) {
        return resolveClientByMetadataDocument(provider, id);
      }

      return undefined;
    }

    static needsSecret(metadata) {
      if (!nonSecretAuthMethods.has(metadata.token_endpoint_auth_method)) {
        return true;
      }

      if (signAlgAttributes.some(isHmac, metadata)) {
        return true;
      }

      if (clientEncryptions.some(isSymmetricAlg, metadata)) {
        return true;
      }

      return false;
    }

    static get Schema() {
      return this.#Schema;
    }
  }

  return Client;
}
