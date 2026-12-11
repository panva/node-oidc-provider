/** @typedef {typeof responseTypes[number]} ResponseType */
/** @typedef {typeof cibaDeliveryModes[number]} CIBADeliveryMode */
/** @typedef {typeof subjectTypes[number]} SubjectTypes */
/** @typedef {typeof clientAuthMethods[number]} ClientAuthMethod */

export const responseTypes = /** @type {const} */ ([
  'code', 'id_token', 'code id_token', 'id_token token', 'code token', 'code id_token token', 'none',
]);

export const cibaDeliveryModes = /** @type {const} */ (['poll', 'ping']);
export const subjectTypes = /** @type {const} */ (['public', 'pairwise']);

export const defaultClientAuthMethods = /** @type {const} */ ([
  'none', 'client_secret_basic', 'client_secret_jwt', 'client_secret_post', 'private_key_jwt',
]);

export const tlsClientAuth = 'tls_client_auth';
export const selfSignedTlsClientAuth = 'self_signed_tls_client_auth';
export const attestClientAuth = 'attest_jwt_client_auth';
export const attestDpopClientAuth = 'attest_jwt_client_auth_dpop';

export const clientAuthMethods = /** @type {const} */ ([
  ...defaultClientAuthMethods, tlsClientAuth, selfSignedTlsClientAuth,
  attestClientAuth, attestDpopClientAuth,
]);

