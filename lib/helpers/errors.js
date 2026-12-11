import upperFirst from './_/upper_first.js';
import camelCase from './_/camel_case.js';

/** @import { OIDCProviderErrorOptions as PublicErrorOptions } from '../../types/native-errors.js' */

/**
 * @typedef {{
 *   cause?: unknown;
 *   detail?: string;
 * }} OIDCProviderErrorOptions
 */

/**
 * The native Error cause and the descriptions added by individual errors.
 * @type {Pick<typeof Error, keyof typeof Error> & (
 *   new (message?: string, options?: PublicErrorOptions) => Error & {
 *     cause?: unknown;
 *     error_description?: string | undefined;
 *     error_detail?: string | undefined;
 *   }
 * )}
 */
const ErrorBase = Error;

export class OIDCProviderError extends ErrorBase {
  /** @type {boolean} */
  allow_redirect = true;

  /**
   * @param {number} status
   * @param {string} message
   * @param {string | PublicErrorOptions} [options]
   */
  constructor(status, message, options = undefined) {
    if (typeof options === 'string') {
      options = { detail: options };
    }

    let detail = options?.detail;
    if (detail === undefined && options?.cause instanceof Error) {
      // TODO(v10): Stop duplicating cause.message in error_detail.
      detail = options.cause.message;
    }

    super(message, options);
    this.name = this.constructor.name;
    this.message = message;
    /** @type {string} */
    this.error = message;
    /** @type {number} */
    this.status = status;
    /** @type {number} */
    this.statusCode = status;
    /** @type {boolean} */
    this.expose = status < 500;

    if (detail !== undefined) {
      Object.assign(this, { error_detail: detail });
    }
  }
}

export class CustomOIDCProviderError extends OIDCProviderError {
  /**
   * @param {string} message
   * @param {string} [description]
   * @param {PublicErrorOptions} [options]
   */
  constructor(message, description, options = undefined) {
    super(400, message, options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { error_description: description });
  }
}

export class InvalidToken extends OIDCProviderError {
  /** @internal */
  error_description = 'invalid token provided';

  /** @param {string | PublicErrorOptions} [options] */
  constructor(options) {
    super(401, 'invalid_token', options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { error_detail: this.error_detail });
  }
}

export class InvalidClientMetadata extends OIDCProviderError {
  /**
   * @param {string} description
   * @param {string | PublicErrorOptions} [options]
   */
  constructor(description, options) {
    const message = description.startsWith('redirect_uris')
      ? 'invalid_redirect_uri' : 'invalid_client_metadata';
    super(400, message, options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { error_description: description, error_detail: this.error_detail });
  }
}

export class InvalidScope extends OIDCProviderError {
  /**
   * @param {string} description
   * @param {string} [scope]
   * @param {string | PublicErrorOptions} [options]
   */
  constructor(description, scope, options) {
    super(400, 'invalid_scope', options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { scope, error_description: description, error_detail: this.error_detail });
  }
}

export class InsufficientScope extends OIDCProviderError {
  /**
   * @param {string} description
   * @param {string} scope
   * @param {string | PublicErrorOptions} [options]
   */
  constructor(description, scope, options) {
    super(403, 'insufficient_scope', options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { scope, error_description: description, error_detail: this.error_detail });
  }
}

export class InvalidRequest extends OIDCProviderError {
  /**
   * @param {string} description
   * @param {number} [code]
   * @param {string | PublicErrorOptions} [options]
   */
  constructor(description, code, options) {
    super(code ?? 400, 'invalid_request', options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { error_description: description || 'request is invalid', error_detail: this.error_detail, expose: true });
  }
}

export class SessionNotFound extends InvalidRequest {}

export class InvalidClientAuth extends OIDCProviderError {
  /** @internal */
  error_description = 'client authentication failed';

  /** @param {string | PublicErrorOptions} [options] */
  constructor(options) {
    super(401, 'invalid_client', options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { error_detail: this.error_detail });
  }
}

export class InvalidGrant extends OIDCProviderError {
  /** @internal */
  error_description = 'grant request is invalid';

  /** @param {string | PublicErrorOptions} [options] */
  constructor(options) {
    super(400, 'invalid_grant', options);
    Error.captureStackTrace(this, this.constructor);
    Object.assign(this, { error_detail: this.error_detail });
  }
}

export class InvalidRedirectUri extends OIDCProviderError {
  /** @internal */
  error_description = 'redirect_uri did not match any of the client\'s registered redirect_uris';

  allow_redirect = false;

  /**
   * @overload
   * @param {PublicErrorOptions} [options]
   */
  /**
   * @overload
   * @param {string} [description]
   * @param {string} [detail]
   */
  /**
   * @param {string | PublicErrorOptions} [options]
   * @param {string} [_legacyDetail]
   */
  constructor(options = undefined, _legacyDetail = undefined) {
    super(400, 'invalid_redirect_uri', typeof options === 'object' ? options : undefined);
    Error.captureStackTrace(this, this.constructor);
  }
}

/**
 * @param {string} message
 * @param {string} [errorDescription]
 * @returns {(new (description?: string, options?: string | PublicErrorOptions) => OIDCProviderError) & Pick<typeof OIDCProviderError, keyof typeof OIDCProviderError>}
 */
function E(message, errorDescription) {
  const klassName = upperFirst(camelCase(message));
  const klass = class extends OIDCProviderError {
    error_description = errorDescription;

    /**
     * @param {string} [description]
     * @param {string | PublicErrorOptions} [options]
     */
    constructor(description, options) {
      super(400, message, options);
      Error.captureStackTrace(this, this.constructor);

      if (description) {
        this.error_description = description;
      }

      if (!this.error_detail) {
        delete this.error_detail;
      }
    }
  };
  Object.defineProperty(klass, 'name', { value: klassName });
  return klass;
}

/** @typedef {InstanceType<typeof AccessDenied>} AccessDenied */
export const AccessDenied = E('access_denied');
/** @typedef {InstanceType<typeof AuthorizationPending>} AuthorizationPending */
export const AuthorizationPending = E('authorization_pending', 'authorization request is still pending as the end-user hasn\'t yet completed the user interaction steps');
/** @typedef {InstanceType<typeof ConsentRequired>} ConsentRequired */
export const ConsentRequired = E('consent_required');
/** @typedef {InstanceType<typeof ExpiredLoginHintToken>} ExpiredLoginHintToken */
export const ExpiredLoginHintToken = E('expired_login_hint_token');
/** @typedef {InstanceType<typeof ExpiredToken>} ExpiredToken */
export const ExpiredToken = E('expired_token');
/** @typedef {InstanceType<typeof InteractionRequired>} InteractionRequired */
export const InteractionRequired = E('interaction_required');
/** @typedef {InstanceType<typeof InvalidBindingMessage>} InvalidBindingMessage */
export const InvalidBindingMessage = E('invalid_binding_message');
/** @typedef {InstanceType<typeof InvalidAuthorizationDetails>} InvalidAuthorizationDetails */
export const InvalidAuthorizationDetails = E('invalid_authorization_details');
/** @typedef {InstanceType<typeof InvalidCredentialRequest>} InvalidCredentialRequest */
export const InvalidCredentialRequest = E('invalid_credential_request');
/** @typedef {InstanceType<typeof InvalidEncryptionParameters>} InvalidEncryptionParameters */
export const InvalidEncryptionParameters = E('invalid_encryption_parameters');
/** @typedef {InstanceType<typeof InvalidNonce>} InvalidNonce */
export const InvalidNonce = E('invalid_nonce');
/** @typedef {InstanceType<typeof InvalidClient>} InvalidClient */
export const InvalidClient = E('invalid_client');
/** @typedef {InstanceType<typeof InvalidDpopProof>} InvalidDpopProof */
export const InvalidDpopProof = E('invalid_dpop_proof');
/** @typedef {InstanceType<typeof InvalidRequestObject>} InvalidRequestObject */
export const InvalidRequestObject = E('invalid_request_object');
/** @typedef {InstanceType<typeof InvalidRequestUri>} InvalidRequestUri */
export const InvalidRequestUri = E('invalid_request_uri');
/** @typedef {InstanceType<typeof InvalidProof>} InvalidProof */
export const InvalidProof = E('invalid_proof');
/** @typedef {InstanceType<typeof InvalidSoftwareStatement>} InvalidSoftwareStatement */
export const InvalidSoftwareStatement = E('invalid_software_statement');
/** @typedef {InstanceType<typeof InvalidTarget>} InvalidTarget */
export const InvalidTarget = E('invalid_target', 'resource indicator is missing, or unknown');
/** @typedef {InstanceType<typeof UnknownCredentialConfiguration>} UnknownCredentialConfiguration */
export const UnknownCredentialConfiguration = E('unknown_credential_configuration');
/** @typedef {InstanceType<typeof UnknownCredentialIdentifier>} UnknownCredentialIdentifier */
export const UnknownCredentialIdentifier = E('unknown_credential_identifier');
/** @typedef {InstanceType<typeof InvalidUserCode>} InvalidUserCode */
export const InvalidUserCode = E('invalid_user_code');
/** @typedef {InstanceType<typeof LoginRequired>} LoginRequired */
export const LoginRequired = E('login_required');
/** @typedef {InstanceType<typeof MissingUserCode>} MissingUserCode */
export const MissingUserCode = E('missing_user_code');
/** @typedef {InstanceType<typeof RegistrationNotSupported>} RegistrationNotSupported */
export const RegistrationNotSupported = E('registration_not_supported');
/** @typedef {InstanceType<typeof RequestNotSupported>} RequestNotSupported */
export const RequestNotSupported = E('request_not_supported');
/** @typedef {InstanceType<typeof RequestUriNotSupported>} RequestUriNotSupported */
export const RequestUriNotSupported = E('request_uri_not_supported');
/** @typedef {InstanceType<typeof SlowDown>} SlowDown */
export const SlowDown = E('slow_down', 'you are polling too quickly and should back off at a reasonable rate');
/** @typedef {InstanceType<typeof TemporarilyUnavailable>} TemporarilyUnavailable */
export const TemporarilyUnavailable = E('temporarily_unavailable');
/** @typedef {InstanceType<typeof TransactionFailed>} TransactionFailed */
export const TransactionFailed = E('transaction_failed');
/** @typedef {InstanceType<typeof UnapprovedSoftwareStatement>} UnapprovedSoftwareStatement */
export const UnapprovedSoftwareStatement = E('unapproved_software_statement');
/** @typedef {InstanceType<typeof UnauthorizedClient>} UnauthorizedClient */
export const UnauthorizedClient = E('unauthorized_client');
/** @typedef {InstanceType<typeof UnknownUserId>} UnknownUserId */
export const UnknownUserId = E('unknown_user_id');
/** @typedef {InstanceType<typeof UnmetAuthenticationRequirements>} UnmetAuthenticationRequirements */
export const UnmetAuthenticationRequirements = E('unmet_authentication_requirements');
/** @typedef {InstanceType<typeof UnsupportedGrantType>} UnsupportedGrantType */
export const UnsupportedGrantType = E('unsupported_grant_type', 'unsupported grant_type requested');
/** @typedef {InstanceType<typeof UnsupportedResponseMode>} UnsupportedResponseMode */
export const UnsupportedResponseMode = E('unsupported_response_mode', 'unsupported response_mode requested');
/** @typedef {InstanceType<typeof UnsupportedResponseType>} UnsupportedResponseType */
export const UnsupportedResponseType = E('unsupported_response_type', 'unsupported response_type requested');
/** @typedef {InstanceType<typeof CredentialRequestDenied>} CredentialRequestDenied */
export const CredentialRequestDenied = E('credential_request_denied');
/** @typedef {InstanceType<typeof UseDpopNonce>} UseDpopNonce */
export const UseDpopNonce = E('use_dpop_nonce');
/** @typedef {InstanceType<typeof UnsupportedTokenType>} UnsupportedTokenType */
export const UnsupportedTokenType = E('unsupported_token_type');
/** @typedef {InstanceType<typeof UseAttestationChallenge>} UseAttestationChallenge */
export const UseAttestationChallenge = E('use_attestation_challenge');
/** @typedef {InstanceType<typeof UseFreshAttestation>} UseFreshAttestation */
export const UseFreshAttestation = E('use_fresh_attestation');
/** @typedef {InstanceType<typeof InvalidClientAttestation>} InvalidClientAttestation */
export const InvalidClientAttestation = E('invalid_client_attestation');
