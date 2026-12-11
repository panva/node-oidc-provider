export const symmetricSigningAlgorithms = /** @type {const} */ (['HS256', 'HS384', 'HS512']);

const baseAsymmetricSigningAlgorithms = /** @type {const} */ ([
  'RS256', 'RS384', 'RS512',
  'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512',
  'Ed25519', 'EdDSA',
]);

const mlDsaSigningAlgorithms = /** @type {const} */ (['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);

export const asymmetricSigningAlgorithms = /** @type {const} */ ([
  ...baseAsymmetricSigningAlgorithms, ...mlDsaSigningAlgorithms,
]);

/** @typedef {typeof asymmetricSigningAlgorithms[number]} AsymmetricSigningAlgorithm */
/** @typedef {typeof symmetricSigningAlgorithms[number]} SymmetricSigningAlgorithm */

/**
 * @typedef {AsymmetricSigningAlgorithm | SymmetricSigningAlgorithm} SigningAlgorithm
 */

/**
 * @typedef {AsymmetricSigningAlgorithm | SymmetricSigningAlgorithm} SigningAlgorithmWithNone
 */

/** @type {SigningAlgorithm[]} */
const signingAlgValues = [...symmetricSigningAlgorithms, ...baseAsymmetricSigningAlgorithms];

const version = globalThis.process?.version?.substring(1).split('.').map((i) => parseInt(i, 10));

if (version[0] > 24 || (version[0] === 24 && version[1] >= 7)) {
  signingAlgValues.push(...mlDsaSigningAlgorithms);
}

const asymmetricEncryptionAlgValues = /** @type {const} */ ([
  'RSA-OAEP',
  'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512',
  'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
]);

const symmetricEncryptionAlgValues = /** @type {const} */ ([
  'A128GCMKW', 'A192GCMKW', 'A256GCMKW', 'A128KW', 'A192KW', 'A256KW',
  'dir',
]);

export const encryptionAlgValues = /** @type {const} */ ([
  ...asymmetricEncryptionAlgValues, ...symmetricEncryptionAlgValues,
]);

export const encryptionEncValues = /** @type {const} */ ([
  'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM',
]);

/** @typedef {typeof encryptionAlgValues[number]} EncryptionAlgValues */
/** @typedef {typeof encryptionEncValues[number]} EncryptionEncValues */

export const clientAuthSigningAlgValues = [...signingAlgValues];
export const idTokenSigningAlgValues = [...signingAlgValues];
export const requestObjectSigningAlgValues = [...signingAlgValues];
export const userinfoSigningAlgValues = [...signingAlgValues];
export const introspectionSigningAlgValues = [...signingAlgValues];
export const authorizationSigningAlgValues = [...signingAlgValues];
export const idTokenEncryptionAlgValues = [...encryptionAlgValues];
export const requestObjectEncryptionAlgValues = [...encryptionAlgValues];
export const userinfoEncryptionAlgValues = [...encryptionAlgValues];
export const introspectionEncryptionAlgValues = [...encryptionAlgValues];
export const authorizationEncryptionAlgValues = [...encryptionAlgValues];
export const credentialEncryptionAlgValues = [...asymmetricEncryptionAlgValues];
export const idTokenEncryptionEncValues = [...encryptionEncValues];
export const requestObjectEncryptionEncValues = [...encryptionEncValues];
export const userinfoEncryptionEncValues = [...encryptionEncValues];
export const introspectionEncryptionEncValues = [...encryptionEncValues];
export const authorizationEncryptionEncValues = [...encryptionEncValues];
export const credentialEncryptionEncValues = [...encryptionEncValues];
export const dPoPSigningAlgValues = [...signingAlgValues].filter((alg) => !alg.startsWith('HS'));
export const attestSigningAlgValues = [...signingAlgValues].filter((alg) => !alg.startsWith('HS'));
