import * as crypto from 'node:crypto';

import * as JWA from '../consts/jwa.js';
import * as attention from './attention.js';
import * as errors from './errors.js';
import htmlSafe from './html_safe.js';
import { base as defaultPolicy } from './interaction_policy/index.js';
import nanoid from './nanoid.js';
import isJsonObject from './_/is_json_object.js';

/** @import {
 *   AccessToken,
 *   AuthorizationCode,
 *   BackchannelAuthenticationRequest,
 *   Client,
 *   ClientCredentials,
 *   DeviceCode,
 *   Grant,
 *   IdToken,
 *   Interaction,
 *   PreAuthorizedCode,
 *   RefreshToken,
 *   Session,
 *   AuthorizationDetail,
 *   JWTVerificationResult,
 *   KeyAttestation,
 *   OpenID4VCIProofType,
 *   OpenID4VCICredentialConfiguration,
 *   OpenID4VCICredentialEncryption,
 *   OpenID4VCIMetadata,
 *   OpenID4VCICredentialContext,
 *   OpenID4VCIIssueCredentialContext,
 *   OpenID4VCICredentialResponse,
 *   AccountClaims,
 *   Account,
 *   CookiesSetOptions,
 *   JWTStructured,
 *   RichAuthorizationRequestType,
 *   RichAuthorizationRequestsConfigurationBase,
 *   RichAuthorizationRequestsDisabledConfiguration,
 *   RichAuthorizationRequestsInactiveConfiguration,
 *   RichAuthorizationRequestsActiveConfiguration,
 *   FapiDisabledConfiguration,
 *   FapiEnabledConfiguration,
 *   CIBAConfigurationBase,
 *   CIBADisabledConfiguration,
 *   CIBAEnabledConfiguration,
 *   MTLSConfigurationBase,
 *   MTLSDisabledConfiguration,
 *   MTLSEnabledWithoutCertificateConfiguration,
 *   MTLSEnabledClientAuthenticationConfiguration,
 *   MTLSEnabledDynamicTlsClientAuthConfiguration,
 *   AttestClientAuthConfigurationBase,
 *   AttestClientAuthDisabledConfiguration,
 *   AttestClientAuthEnabledConfiguration,
 *   OpenID4VCIConfigurationBase,
 *   OpenID4VCIDisabledConfiguration,
 *   OpenID4VCIEnabledConfiguration,
 *   Configuration,
 *   UnknownObject,
 *   ClaimsParameterMember,
 *   AllClientMetadata,
 *   ClientMetadata,
 *   ErrorOut,
 *   HttpOptions,
 *   AdapterConstructor,
 *   JWK,
 *   JWKS,
 *   ResourceServer,
 * } from '../../types/index.js' */
/** @import KeyGrip from 'keygrip' */
/** @import { CanBePromise } from '../index.js' */
/** @import { AsymmetricSigningAlgorithm, EncryptionAlgValues, EncryptionEncValues, SigningAlgorithm, SigningAlgorithmWithNone, SymmetricSigningAlgorithm } from '../consts/jwa.js' */
/** @import { CIBADeliveryMode, ClientAuthMethod, ResponseType, SubjectTypes } from '../consts/configuration.js' */
/** @import { BaseModel } from '../models/base_model.js' */
/** @import { KoaContextWithOIDC } from '../provider.js' */
/** @import { AdapterFactory } from './initialize_adapter.js' */
/** @import * as interactionPolicy from './interaction_policy/index.js' */

// Give each documented option its path in the defaults documentation. These types
// preserve their second argument and also identify the property to the generator.
/**
 * @template {string} Path
 * @template Value
 * @typedef {Value} ConfigurationOption
 */
/**
 * @template {string} Path
 * @template Value
 * @typedef {Value} ConfigurationOptionDocumentation
 */
/**
 * @template {string} Path
 * @template Value
 * @typedef {Value} DynamicConfigurationOption
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     sub: string,
 *     token?:
 *         | AuthorizationCode
 *         | AccessToken
 *         | RefreshToken
 *         | DeviceCode
 *         | BackchannelAuthenticationRequest
 *         | PreAuthorizedCode,
 * ) => CanBePromise<Account | undefined>} FindAccount
 */

/**
 * @typedef {"opaque" | "jwt"} TokenFormat
 */

/**
 * @typedef {"1.0 Final" | "2.0"} FapiProfile
 */

/**
 * A synchronous TTL policy callback. The returned number of seconds must be a
 * positive safe integer.
 *
 * @template T
 * @template {boolean} [WithClient=true]
 * @typedef {WithClient extends true
 *     ? (ctx: KoaContextWithOIDC, token: T, client: Client) => number
 *     : (ctx: KoaContextWithOIDC, token: T) => number} TTLFunction
 */

/**
 * @typedef {UnknownObject & {
 *     type: string;
 * }} AuthorizationDetailShape
 */

/**
 * @typedef {{
 *     protectedHeader: UnknownObject;
 *     payload: UnknownObject;
 *     key: crypto.KeyObject | crypto.webcrypto.CryptoKey;
 * }} JWTVerificationResultShape
 */

/**
 * @typedef {{
 *     jwt: string;
 *     attestedKeys: readonly JWK[];
 *     payload: UnknownObject;
 * }} KeyAttestationShape
 */

/**
 * @typedef {{
 *     proof_signing_alg_values_supported?: readonly string[] | undefined;
 *     key_attestations_required?:
 *         | {
 *             key_storage?: readonly string[] | undefined;
 *             user_authentication?: readonly string[] | undefined;
 *         }
 *         | undefined;
 *     [key: string]: unknown;
 * }} OpenID4VCIProofTypeShape
 */

/**
 * @typedef {{
 *     format: string;
 *     scope?: string | undefined;
 *     cryptographic_binding_methods_supported?: readonly "jwk"[] | undefined;
 *     proof_types_supported?:
 *         | {
 *             jwt?: OpenID4VCIProofType | undefined;
 *             attestation?: OpenID4VCIProofType | undefined;
 *         }
 *         | undefined;
 *     [key: string]: unknown;
 * }} OpenID4VCICredentialConfigurationShape
 */

/**
 * @typedef {{
 *     required: boolean;
 * }} OpenID4VCICredentialEncryptionShape
 */

/**
 * @typedef {UnknownObject & {
 *     credential_request_encryption?: never;
 *     credential_response_encryption?: never;
 *     batch_credential_issuance?:
 *         | {
 *             batch_size: number;
 *             [key: string]: unknown;
 *         }
 *         | undefined;
 * }} OpenID4VCIMetadataShape
 */

/**
 * @typedef {{
 *         jwt: readonly string[];
 *         key_attestation?: KeyAttestation | undefined;
 *         key_attestations?: readonly (KeyAttestation | undefined)[] | undefined;
 *         attestation?: never;
 *     }
 *     | {
 *         attestation: KeyAttestation;
 *         jwt?: never;
 *         key_attestation?: never;
 *         key_attestations?: never;
 *     }} OpenID4VCIProofs
 */

/**
 * @typedef {{
 *     credentialConfigurationId: string;
 *     credentialConfiguration: OpenID4VCICredentialConfiguration;
 *     credentialIdentifier?: string | undefined;
 *     client: Client;
 *     account: Account;
 *     grant: Grant;
 *     accessToken: AccessToken;
 * }} OpenID4VCICredentialContextShape
 */

/**
 * @typedef {OpenID4VCICredentialContext & {
 *     body: UnknownObject;
 *     proofs?: OpenID4VCIProofs | undefined;
 * }} OpenID4VCIIssueCredentialContextShape
 */

/**
 * @typedef {UnknownObject & {
 *     credentials: readonly unknown[];
 *     notification_id?: string | undefined;
 * }} OpenID4VCICredentialResponseShape
 */

/**
 * @typedef {"tls_client_auth_subject_dn"
 *     | "tls_client_auth_san_dns"
 *     | "tls_client_auth_san_uri"
 *     | "tls_client_auth_san_ip"
 *     | "tls_client_auth_san_email"} TLSClientAuthProperty
 */

/**
 * @typedef {{
 *     sub: string;
 *     [key: string]: unknown;
 * }} AccountClaimsShape
 */

/**
 * @typedef {{
 *     accountId: string;
 *     claims: (
 *         use: string,
 *         scope: string,
 *         claims: { [key: string]: null | ClaimsParameterMember },
 *         rejected: string[],
 *     ) => CanBePromise<AccountClaims>;
 *     [key: string]: unknown;
 * }} AccountShape
 */

/**
 * @typedef {Exclude<
 *     (
 *         | boolean
 *         | ((ctx: KoaContextWithOIDC) => CanBePromise<boolean>)
 *     ),
 *     boolean
 * >} RotateRegistrationAccessTokenFunction
 */

/**
 * @typedef {Exclude<
 *     (
 *         | boolean
 *         | ((ctx: KoaContextWithOIDC) => CanBePromise<boolean>)
 *     ),
 *     boolean
 * >} IssueRegistrationAccessTokenFunction
 */

/**
 * @typedef {{
 *     path?: string | undefined;
 *     domain?: string | undefined;
 *     secure?: boolean | undefined;
 *     httpOnly?: boolean | undefined;
 *     partitioned?: boolean | undefined;
 *     priority?: "low" | "medium" | "high" | undefined;
 *     sameSite?: boolean | "strict" | "lax" | "none" | undefined;
 *     signed?: boolean | undefined;
 *     overwrite?: boolean | undefined;
 * }} CookiesSetOptionsShape
 */

/**
 * @typedef {{
 *     header?: UnknownObject | undefined;
 *     payload: UnknownObject;
 * }} JWTStructuredShape
 */

/**
 * @typedef {{ [Key in string]?: JsonValue }} JsonObject
 */

/**
 * @typedef {JsonValue[]} JsonArray
 */

/**
 * @typedef {string | number | boolean | null} JsonPrimitive
 */

/**
 * @typedef {JsonPrimitive | JsonObject | JsonArray} JsonValue
 */

/**
 * @typedef {({
 *     [type: string]: {
 *         validate: (
 *             ctx: KoaContextWithOIDC,
 *             detail: AuthorizationDetail,
 *             client: Client,
 *         ) => CanBePromise<void>;
 *     };
 * })[string]} RichAuthorizationRequestTypeBase
 */

/**
 * @typedef {RichAuthorizationRequestTypeBase & {}} RichAuthorizationRequestTypeShape
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     source: AuthorizationCode | DeviceCode,
 * ) => CanBePromise<readonly AuthorizationDetail[] | undefined>} AuthorizationDetailsForGrantSource
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     token: AccessToken | ClientCredentials,
 *     source:
 *         | AuthorizationCode
 *         | BackchannelAuthenticationRequest
 *         | DeviceCode
 *         | PreAuthorizedCode
 *         | RefreshToken
 *         | undefined,
 *     grantType: string,
 * ) => CanBePromise<readonly AuthorizationDetail[] | undefined>} AuthorizationDetailsForAccessToken
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     token: AccessToken | ClientCredentials | RefreshToken,
 * ) => CanBePromise<readonly AuthorizationDetail[] | undefined>} AuthorizationDetailsForIntrospection
 */

/**
 * @typedef {{
 *     enabled?: boolean | undefined;
 *     types?: DynamicConfigurationOption<"features.richAuthorizationRequests.types", Readonly<Record<string, RichAuthorizationRequestType>> | undefined>;
 *     authorizationDetailsForGrantSource?: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForGrantSource", AuthorizationDetailsForGrantSource | undefined>;
 *     authorizationDetailsForAccessToken?: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForAccessToken", AuthorizationDetailsForAccessToken | undefined>;
 *     authorizationDetailsForIntrospection?: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForIntrospection", AuthorizationDetailsForIntrospection | undefined>;
 * }} RichAuthorizationRequestsConfigurationBaseShape
 */

/**
 * @typedef {RichAuthorizationRequestsConfigurationBase & {
 *     enabled?: false | undefined;
 * }} RichAuthorizationRequestsDisabledConfigurationShape
 */

/**
 * @typedef {RichAuthorizationRequestsConfigurationBase & {
 *     enabled: boolean;
 *     types?: ConfigurationOptionDocumentation<"features.richAuthorizationRequests.types", Readonly<Record<string, never>> | undefined>;
 * }} RichAuthorizationRequestsInactiveConfigurationShape
 */

/**
 * @typedef {RichAuthorizationRequestsConfigurationBase & {
 *     enabled: boolean;
 *     types: ConfigurationOption<"features.richAuthorizationRequests.types", Readonly<Record<string, RichAuthorizationRequestType>>>;
 *     authorizationDetailsForGrantSource: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForGrantSource", AuthorizationDetailsForGrantSource>;
 *     authorizationDetailsForAccessToken: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForAccessToken", AuthorizationDetailsForAccessToken>;
 * }} RichAuthorizationRequestsActiveConfigurationShape
 */

/**
 * @typedef {RichAuthorizationRequestsDisabledConfiguration
 *     | RichAuthorizationRequestsInactiveConfiguration
 *     | RichAuthorizationRequestsActiveConfiguration} RichAuthorizationRequestsConfiguration
 */

/**
 * @typedef {{
 *     enabled?: false | undefined;
 *     profile?: ConfigurationOption<"features.fapi.profile",
 *         | (
 *             | FapiProfile
 *             | ((
 *                 ctx: KoaContextWithOIDC,
 *                 client: Client,
 *             ) => FapiProfile | undefined)
 *         )
 *         | undefined>;
 * }} FapiDisabledConfigurationShape
 */

/**
 * @typedef {{
 *     enabled: boolean;
 *     profile: ConfigurationOption<"features.fapi.profile",
 *         | FapiProfile
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             client: Client,
 *         ) => FapiProfile | undefined)>;
 * }} FapiEnabledConfigurationShape
 */

/**
 * @typedef {FapiDisabledConfiguration | FapiEnabledConfiguration} FapiConfiguration
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     request: BackchannelAuthenticationRequest,
 *     account: Account,
 *     client: Client,
 * ) => CanBePromise<void>} CIBATriggerAuthenticationDevice
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     requestContext?: string,
 * ) => CanBePromise<void>} CIBAValidateRequestContext
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     account: Account,
 *     userCode?: string,
 * ) => CanBePromise<void>} CIBAVerifyUserCode
 */

/**
 * @typedef {{
 *     enabled?: boolean | undefined;
 *     deliveryModes?: ConfigurationOption<"features.ciba.deliveryModes", readonly CIBADeliveryMode[] | ReadonlySet<CIBADeliveryMode> | undefined>;
 *     triggerAuthenticationDevice?: ConfigurationOption<"features.ciba.triggerAuthenticationDevice", CIBATriggerAuthenticationDevice | undefined>;
 *     validateBindingMessage?: ConfigurationOption<"features.ciba.validateBindingMessage",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             bindingMessage?: string,
 *         ) => CanBePromise<void>)
 *         | undefined>;
 *     validateRequestContext?: ConfigurationOption<"features.ciba.validateRequestContext", CIBAValidateRequestContext | undefined>;
 *     processLoginHintToken?: ConfigurationOption<"features.ciba.processLoginHintToken",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             loginHintToken?: string,
 *         ) => CanBePromise<string | undefined>)
 *         | undefined>;
 *     processLoginHint?: ConfigurationOption<"features.ciba.processLoginHint",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             loginHint?: string,
 *         ) => CanBePromise<string | undefined>)
 *         | undefined>;
 *     verifyUserCode?: ConfigurationOption<"features.ciba.verifyUserCode", CIBAVerifyUserCode | undefined>;
 * }} CIBAConfigurationBaseShape
 */

/**
 * @typedef {CIBAConfigurationBase & {
 *     enabled?: false | undefined;
 * }} CIBADisabledConfigurationShape
 */

/**
 * @typedef {CIBAConfigurationBase & {
 *     enabled: boolean;
 *     triggerAuthenticationDevice: ConfigurationOption<"features.ciba.triggerAuthenticationDevice", CIBATriggerAuthenticationDevice>;
 *     validateRequestContext: ConfigurationOption<"features.ciba.validateRequestContext", CIBAValidateRequestContext>;
 *     verifyUserCode: ConfigurationOption<"features.ciba.verifyUserCode", CIBAVerifyUserCode>;
 * }} CIBAEnabledConfigurationShape
 */

/**
 * @typedef {CIBADisabledConfiguration | CIBAEnabledConfiguration} CIBAConfiguration
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 * ) => crypto.X509Certificate | string | undefined} MTLSGetCertificate
 */

/**
 * @typedef {(ctx: KoaContextWithOIDC) => boolean} MTLSCertificateAuthorized
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     property: TLSClientAuthProperty,
 *     expected: string,
 * ) => boolean} MTLSCertificateSubjectMatches
 */

/**
 * @typedef {{
 *     enabled?: boolean | undefined;
 *     certificateBoundAccessTokens?: ConfigurationOption<"features.mTLS.certificateBoundAccessTokens", boolean | undefined>;
 *     selfSignedTlsClientAuth?: ConfigurationOption<"features.mTLS.selfSignedTlsClientAuth", boolean | undefined>;
 *     tlsClientAuth?: ConfigurationOption<"features.mTLS.tlsClientAuth", boolean | undefined>;
 *     getCertificate?: ConfigurationOption<"features.mTLS.getCertificate", MTLSGetCertificate | undefined>;
 *     certificateAuthorized?: ConfigurationOption<"features.mTLS.certificateAuthorized", MTLSCertificateAuthorized | undefined>;
 *     certificateSubjectMatches?: ConfigurationOption<"features.mTLS.certificateSubjectMatches", MTLSCertificateSubjectMatches | undefined>;
 * }} MTLSConfigurationBaseShape
 */

/**
 * @typedef {MTLSConfigurationBase & {
 *     enabled?: false | undefined;
 * }} MTLSDisabledConfigurationShape
 */

/**
 * @typedef {MTLSConfigurationBase & {
 *     enabled: boolean;
 *     certificateBoundAccessTokens?: ConfigurationOption<"features.mTLS.certificateBoundAccessTokens", false | undefined>;
 *     selfSignedTlsClientAuth?: ConfigurationOption<"features.mTLS.selfSignedTlsClientAuth", false | undefined>;
 *     tlsClientAuth?: ConfigurationOption<"features.mTLS.tlsClientAuth", false | undefined>;
 * }} MTLSEnabledWithoutCertificateConfigurationShape
 */

/**
 * @typedef {MTLSConfigurationBase
 *     & {
 *         enabled: boolean;
 *         tlsClientAuth?: ConfigurationOption<"features.mTLS.tlsClientAuth", false | undefined>;
 *         getCertificate: ConfigurationOption<"features.mTLS.getCertificate", MTLSGetCertificate>;
 *     }
 *     & (
 *         | {
 *             certificateBoundAccessTokens: ConfigurationOption<"features.mTLS.certificateBoundAccessTokens", true>;
 *         }
 *         | {
 *             selfSignedTlsClientAuth: ConfigurationOption<"features.mTLS.selfSignedTlsClientAuth", true>;
 *         }
 *     )} MTLSEnabledCertificateConfiguration
 */

/**
 * @typedef {MTLSConfigurationBase & {
 *     enabled: boolean;
 *     tlsClientAuth: ConfigurationOption<"features.mTLS.tlsClientAuth", true>;
 *     getCertificate: ConfigurationOption<"features.mTLS.getCertificate", MTLSGetCertificate>;
 *     certificateAuthorized: ConfigurationOption<"features.mTLS.certificateAuthorized", MTLSCertificateAuthorized>;
 *     certificateSubjectMatches: ConfigurationOption<"features.mTLS.certificateSubjectMatches", MTLSCertificateSubjectMatches>;
 * }} MTLSEnabledClientAuthenticationConfigurationShape
 */

/**
 * @typedef {MTLSConfigurationBase
 *     & {
 *         enabled: boolean;
 *         getCertificate: ConfigurationOption<"features.mTLS.getCertificate", MTLSGetCertificate>;
 *         tlsClientAuth?: ConfigurationOption<"features.mTLS.tlsClientAuth", false | undefined>;
 *     }
 *     & (
 *         | {
 *             certificateBoundAccessTokens: ConfigurationOption<"features.mTLS.certificateBoundAccessTokens", boolean>;
 *         }
 *         | {
 *             selfSignedTlsClientAuth: ConfigurationOption<"features.mTLS.selfSignedTlsClientAuth", boolean>;
 *         }
 *     )} MTLSEnabledDynamicCertificateFlagsConfiguration
 */

/**
 * @typedef {MTLSConfigurationBase & {
 *     enabled: boolean;
 *     tlsClientAuth: ConfigurationOption<"features.mTLS.tlsClientAuth", boolean>;
 *     getCertificate: ConfigurationOption<"features.mTLS.getCertificate", MTLSGetCertificate>;
 *     certificateAuthorized: ConfigurationOption<"features.mTLS.certificateAuthorized", MTLSCertificateAuthorized>;
 *     certificateSubjectMatches: ConfigurationOption<"features.mTLS.certificateSubjectMatches", MTLSCertificateSubjectMatches>;
 * }} MTLSEnabledDynamicTlsClientAuthConfigurationShape
 */

/**
 * @typedef {MTLSDisabledConfiguration
 *     | MTLSEnabledWithoutCertificateConfiguration
 *     | MTLSEnabledCertificateConfiguration
 *     | MTLSEnabledClientAuthenticationConfiguration
 *     | MTLSEnabledDynamicCertificateFlagsConfiguration
 *     | MTLSEnabledDynamicTlsClientAuthConfiguration} MTLSConfiguration
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     header: UnknownObject,
 *     payload: UnknownObject,
 *     client: Client,
 * ) => CanBePromise<crypto.KeyObject | crypto.webcrypto.CryptoKey | JWK>} AttestationSignaturePublicKey
 */

/**
 * @typedef {{
 *     enabled?: boolean | undefined;
 *     ack?: string | undefined;
 *     additionalSecuritySignal?: ConfigurationOption<"features.attestClientAuth.additionalSecuritySignal", false | "optional" | "required" | undefined>;
 *     challengeSecret?: ConfigurationOption<"features.attestClientAuth.challengeSecret", Buffer | undefined>;
 *     getAttestationSignaturePublicKey?: ConfigurationOption<"features.attestClientAuth.getAttestationSignaturePublicKey", AttestationSignaturePublicKey | undefined>;
 *     assertAttestationJwtAndPop?: ConfigurationOption<"features.attestClientAuth.assertAttestationJwtAndPop",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             attestation: JWTVerificationResult,
 *             pop: JWTVerificationResult,
 *             client: Client,
 *         ) => CanBePromise<void>)
 *         | undefined>;
 * }} AttestClientAuthConfigurationBaseShape
 */

/**
 * @typedef {AttestClientAuthConfigurationBase & {
 *     enabled?: false | undefined;
 * }} AttestClientAuthDisabledConfigurationShape
 */

/**
 * @typedef {AttestClientAuthConfigurationBase & {
 *     enabled: boolean;
 *     challengeSecret: ConfigurationOption<"features.attestClientAuth.challengeSecret", Buffer>;
 *     getAttestationSignaturePublicKey: ConfigurationOption<"features.attestClientAuth.getAttestationSignaturePublicKey", AttestationSignaturePublicKey>;
 * }} AttestClientAuthEnabledConfigurationShape
 */

/**
 * @typedef {AttestClientAuthDisabledConfiguration
 *     | AttestClientAuthEnabledConfiguration} AttestClientAuthConfiguration
 */

/**
 * @typedef {{
 *         attestClientAuth?: AttestClientAuthDisabledConfiguration | undefined;
 *     }
 *     | {
 *         dPoP: { enabled: false };
 *     }
 *     | {
 *         dPoP: { nonceSecret: Buffer };
 *     }} ConditionalAttestationFeatures
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     details: OpenID4VCIIssueCredentialContext,
 * ) => CanBePromise<OpenID4VCICredentialResponse>} OpenID4VCIIssueCredential
 */

/**
 * @typedef {(
 *     ctx: KoaContextWithOIDC,
 *     issuer: string | undefined,
 *     header: UnknownObject,
 *     client: Client,
 * ) => CanBePromise<crypto.KeyObject | crypto.webcrypto.CryptoKey | JWK>} OpenID4VCIKeyAttestationSignaturePublicKey
 */

/**
 * @typedef {{
 *     enabled?: boolean | undefined;
 *     ack?: string | undefined;
 *     nonceSecret?: ConfigurationOption<"features.openid4vci.nonceSecret", Buffer | undefined>;
 *     preAuthorizedCodeGrant?: ConfigurationOption<"features.openid4vci.preAuthorizedCodeGrant", boolean | undefined>;
 *     credentialRequestEncryption?: ConfigurationOption<"features.openid4vci.credentialRequestEncryption", boolean | OpenID4VCICredentialEncryption | undefined>;
 *     credentialResponseEncryption?: ConfigurationOption<"features.openid4vci.credentialResponseEncryption", boolean | OpenID4VCICredentialEncryption | undefined>;
 *     metadata?: DynamicConfigurationOption<"features.openid4vci.metadata", OpenID4VCIMetadata | undefined>;
 *     credentialConfigurationsSupported?: DynamicConfigurationOption<"features.openid4vci.credentialConfigurationsSupported",
 *         | Readonly<Record<string, OpenID4VCICredentialConfiguration>>
 *         | undefined>;
 *     credentialEndpointExpectedAudience?: ConfigurationOption<"features.openid4vci.credentialEndpointExpectedAudience",
 *         | ((ctx: KoaContextWithOIDC) => CanBePromise<string>)
 *         | undefined>;
 *     credentialConfigurationPolicy?: ConfigurationOption<"features.openid4vci.credentialConfigurationPolicy",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             details: OpenID4VCICredentialContext,
 *         ) => CanBePromise<boolean>)
 *         | undefined>;
 *     issueCredential?: ConfigurationOption<"features.openid4vci.issueCredential", OpenID4VCIIssueCredential | undefined>;
 *     getKeyAttestationSignaturePublicKey?: ConfigurationOption<"features.openid4vci.getKeyAttestationSignaturePublicKey", OpenID4VCIKeyAttestationSignaturePublicKey | undefined>;
 * }} OpenID4VCIConfigurationBaseShape
 */

/**
 * @typedef {OpenID4VCIConfigurationBase & {
 *     enabled?: false | undefined;
 * }} OpenID4VCIDisabledConfigurationShape
 */

/**
 * @typedef {OpenID4VCIConfigurationBase & {
 *     enabled: boolean;
 *     nonceSecret: ConfigurationOption<"features.openid4vci.nonceSecret", Buffer>;
 *     credentialConfigurationsSupported: ConfigurationOption<"features.openid4vci.credentialConfigurationsSupported", Readonly<Record<string, OpenID4VCICredentialConfiguration>>>;
 *     issueCredential: ConfigurationOption<"features.openid4vci.issueCredential", OpenID4VCIIssueCredential>;
 * }} OpenID4VCIEnabledConfigurationShape
 */

/**
 * @typedef {OpenID4VCIDisabledConfiguration | OpenID4VCIEnabledConfiguration} OpenID4VCIConfiguration
 */

/**
 * @typedef {{
 *     enabled?: boolean | undefined;
 *     allowedPolicy?: ConfigurationOption<"features.introspection.allowedPolicy",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             client: Client,
 *             token: AccessToken | ClientCredentials | RefreshToken,
 *         ) => CanBePromise<boolean>)
 *         | undefined>;
 *     resolveResourceIndicator?: ConfigurationOption<"features.introspection.resolveResourceIndicator",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             token: AccessToken,
 *             client: Client,
 *         ) => CanBePromise<string | undefined>)
 *         | undefined>;
 * }} IntrospectionFeatureBase
 */

/**
 * @typedef {IntrospectionFeatureBase & {
 *     enabled?: false | undefined;
 * }} IntrospectionDisabledFeature
 */

/**
 * @typedef {IntrospectionFeatureBase & {
 *     enabled: boolean;
 * }} IntrospectionPossiblyEnabledFeature
 */

/**
 * @typedef {RichAuthorizationRequestsActiveConfiguration & {
 *     authorizationDetailsForIntrospection: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForIntrospection", AuthorizationDetailsForIntrospection>;
 * }} RichAuthorizationRequestsActiveWithIntrospection
 */

/**
 * @typedef {RichAuthorizationRequestsConfigurationBase & {
 *     enabled: boolean;
 *     authorizationDetailsForGrantSource: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForGrantSource", AuthorizationDetailsForGrantSource>;
 *     authorizationDetailsForAccessToken: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForAccessToken", AuthorizationDetailsForAccessToken>;
 * }} RichAuthorizationRequestsEnabledByOpenID4VCI
 */

/**
 * @typedef {RichAuthorizationRequestsEnabledByOpenID4VCI & {
 *     authorizationDetailsForIntrospection: ConfigurationOption<"features.richAuthorizationRequests.authorizationDetailsForIntrospection", AuthorizationDetailsForIntrospection>;
 * }} RichAuthorizationRequestsEnabledByOpenID4VCIWithIntrospection
 */

/**
 * @typedef {{
 *         openid4vci: ConfigurationOption<"features.openid4vci", OpenID4VCIEnabledConfiguration>;
 *         introspection: ConfigurationOption<"features.introspection", IntrospectionPossiblyEnabledFeature>;
 *         richAuthorizationRequests?: ConfigurationOption<"features.richAuthorizationRequests",
 *             | RichAuthorizationRequestsDisabledConfiguration
 *             | RichAuthorizationRequestsEnabledByOpenID4VCIWithIntrospection
 *             | undefined>;
 *     }
 *     | {
 *         openid4vci: ConfigurationOptionDocumentation<"features.openid4vci", OpenID4VCIEnabledConfiguration>;
 *         introspection?: ConfigurationOptionDocumentation<"features.introspection", IntrospectionDisabledFeature | undefined>;
 *         richAuthorizationRequests?: ConfigurationOptionDocumentation<"features.richAuthorizationRequests",
 *             | RichAuthorizationRequestsDisabledConfiguration
 *             | RichAuthorizationRequestsEnabledByOpenID4VCI
 *             | undefined>;
 *     }
 *     | {
 *         openid4vci?: ConfigurationOptionDocumentation<"features.openid4vci", OpenID4VCIDisabledConfiguration | undefined>;
 *         introspection: ConfigurationOptionDocumentation<"features.introspection", IntrospectionPossiblyEnabledFeature>;
 *         richAuthorizationRequests?: ConfigurationOptionDocumentation<"features.richAuthorizationRequests",
 *             | RichAuthorizationRequestsDisabledConfiguration
 *             | RichAuthorizationRequestsInactiveConfiguration
 *             | RichAuthorizationRequestsActiveWithIntrospection
 *             | undefined>;
 *     }
 *     | {
 *         openid4vci?: ConfigurationOptionDocumentation<"features.openid4vci", OpenID4VCIDisabledConfiguration | undefined>;
 *         introspection?: ConfigurationOptionDocumentation<"features.introspection", IntrospectionDisabledFeature | undefined>;
 *         richAuthorizationRequests?: ConfigurationOptionDocumentation<"features.richAuthorizationRequests", RichAuthorizationRequestsConfiguration | undefined>;
 *     }} ConditionalRichAuthorizationRequestFeatures
 */

/**
 * @template {keyof NonNullable<Configuration['features']>} Name
 * @typedef {NonNullable<NonNullable<Configuration['features']>[Name]>} FeatureOptions
 */
/**
 * @template Option
 * @typedef {Extract<Option, (...parameters: never[]) => unknown>} ConfiguredCallback
 */
/**
 * @template Option
 * @typedef {(...parameters: Parameters<ConfiguredCallback<Option>>) => Promise<Awaited<ReturnType<ConfiguredCallback<Option>>>>} ConfiguredAsyncCallback
 */

const warned = new Set();
/** @type {(name: string, msg: string) => void} */
function shouldChange(name, msg) {
  if (!warned.has(name)) {
    warned.add(name);
    attention.info(`default ${name} function called, you SHOULD change it in order to ${msg}.`);
  }
}
/** @type {(name: string, msg: string) => void} */
function mustChange(name, msg) {
  if (!warned.has(name)) {
    warned.add(name);
    attention.warn(`default ${name} function called, you MUST change it in order to ${msg}.`);
  }
}

/** @type {ConfiguredCallback<Configuration['clientBasedCORS']>} */
function clientBasedCORS(ctx, origin, client) {
  shouldChange('clientBasedCORS', 'control allowed CORS Origins based on the client making a CORS request');
  if (origin === 'null') {
    return false;
  }
  if (ctx.oidc.route === 'userinfo' || client.clientAuthMethod === 'none') {
    return client.redirectUris.some((uri) => URL.parse(uri)?.origin === origin);
  }
  return false;
}

/** @type {ConfiguredCallback<FeatureOptions<'mTLS'>['getCertificate']>} */
function getCertificate(ctx) {
  mustChange('features.mTLS.getCertificate', 'retrieve the PEM-formatted client certificate from the request context');
  throw new Error('features.mTLS.getCertificate function not configured');
}

/** @type {ConfiguredCallback<FeatureOptions<'mTLS'>['certificateAuthorized']>} */
function certificateAuthorized(ctx) {
  mustChange('features.mTLS.certificateAuthorized', 'determine if the client certificate is verified and comes from a trusted CA');
  throw new Error('features.mTLS.certificateAuthorized function not configured');
}

/** @type {ConfiguredCallback<FeatureOptions<'mTLS'>['certificateSubjectMatches']>} */
function certificateSubjectMatches(ctx, property, expected) {
  mustChange('features.mTLS.certificateSubjectMatches', 'verify that the tls_client_auth_* registered client property value matches the certificate one');
  throw new Error('features.mTLS.certificateSubjectMatches function not configured');
}

/** @type {ConfiguredCallback<FeatureOptions<'deviceFlow'>['deviceInfo']>} */
function deviceInfo(ctx) {
  return {
    ip: ctx.ip,
    ua: ctx.get('user-agent'),
  };
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'deviceFlow'>['userCodeInputSource']>} */
async function userCodeInputSource(ctx, form, out, err) {
  // @param ctx - koa request context
  // @param form - form source (id="op.deviceInputForm") to be embedded in the page and submitted
  //   by the End-User.
  // @param out - if an error is returned the out object contains details that are fit to be
  //   rendered, i.e. does not include internal error messages
  // @param err - error object with an optional userCode property passed when the form is being
  //   re-rendered due to code missing/invalid/expired
  shouldChange('features.deviceFlow.userCodeInputSource', 'customize the look of the user code input page');
  let msg;
  if (err && (err.userCode || err.name === 'NoCodeError')) {
    msg = '<p class="red">The code you entered is incorrect. Try again</p>';
  } else if (err && err.name === 'AbortedError') {
    msg = '<p class="red">The Sign-in request was interrupted</p>';
  } else if (err) {
    msg = '<p class="red">There was an error processing your request</p>';
  } else {
    msg = '<p>Enter the code displayed on your device</p>';
  }
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Sign-in</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <meta http-equiv="x-ua-compatible" content="ie=edge">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1,h1+p{font-weight:100;text-align:center}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}h1{font-size:2.3em}p.red{color:#d50000}input[type=email],input[type=password],input[type=text]{height:44px;font-size:16px;width:100%;margin-bottom:10px;-webkit-appearance:none;background:#fff;border:1px solid #d9d9d9;border-top:1px solid silver;padding:0 8px;box-sizing:border-box;-moz-box-sizing:border-box}[type=submit]{width:100%;display:block;margin-bottom:10px;position:relative;text-align:center;font-size:14px;font-family:Arial,sans-serif;font-weight:700;height:36px;padding:0 8px;border:0;color:#fff;text-shadow:0 1px rgba(0,0,0,.1);background-color:#4d90fe;cursor:pointer}[type=submit]:hover{border:0;text-shadow:0 1px rgba(0,0,0,.3);background-color:#357ae8}input[type=text]{text-transform:uppercase;text-align: center}input[type=text]::placeholder{text-transform: none}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Sign-in</h1>
        ${msg}
        ${form}
        <button type="submit" form="op.deviceInputForm">Continue</button>
      </div>
    </body>
    </html>`;
}

/** @type {ConfiguredCallback<FeatureOptions<'dPoP'>['requireNonce']>} */
function requireNonce(ctx) {
  return false;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'attestClientAuth'>['getAttestationSignaturePublicKey']>} */
async function getAttestationSignaturePublicKey(ctx, header, payload, client) {
  // @param ctx - koa request context
  // @param header - Protected Header of the Client Attestation JWT
  // @param payload - decoded, untrusted payload of the Client Attestation JWT
  // @param client - client making the request
  mustChange('features.attestClientAuth.getAttestationSignaturePublicKey', 'be able to verify the Client Attestation JWT signature');
  throw new Error('features.attestClientAuth.getAttestationSignaturePublicKey not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'attestClientAuth'>['assertAttestationJwtAndPop']>} */
async function assertAttestationJwtAndPop(ctx, attestation, pop, client) {
  // @param ctx - koa request context
  // @param attestation - verified and parsed Attestation JWT
  //        attestation.protectedHeader - parsed protected header object
  //        attestation.payload - parsed protected header object
  //        attestation.key - CryptoKey that verified the Attestation JWT signature
  // @param pop - verified and parsed Client Attestation PoP JWT or combined DPoP proof
  //        pop.protectedHeader - parsed protected header object
  //        pop.payload - parsed protected header object
  //        pop.key - CryptoKey that verified the proof signature
  // @param client - client making the request
  //
  // When features.attestClientAuth.additionalSecuritySignal is enabled this function
  // is also invoked after regular client authentication succeeds. At that point the
  // attestation is available as an additional request security signal.
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'deviceFlow'>['userCodeConfirmSource']>} */
async function userCodeConfirmSource(ctx, form, client, deviceInfo, userCode) {
  // @param ctx - koa request context
  // @param form - form source (id="op.deviceConfirmForm") to be embedded in the page and
  //   submitted by the End-User.
  // @param deviceInfo - device information from the device_authorization_endpoint call
  // @param userCode - formatted user code by the configured mask
  shouldChange('features.deviceFlow.userCodeConfirmSource', 'customize the look of the user code confirmation page');
  const display = htmlSafe(ctx.oidc.client.clientName || ctx.oidc.client.clientId);
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Device Login Confirmation</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);.help,h1,h1+p{text-align:center}h1,h1+p{font-weight:100}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#f7f7f7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}h1{font-size:2.3em}button[autofocus]{width:100%;display:block;margin-bottom:10px;position:relative;font-size:14px;font-family:Arial,sans-serif;font-weight:700;height:36px;padding:0 8px;border:0;color:#fff;text-shadow:0 1px rgba(0,0,0,.1);background-color:#4d90fe;cursor:pointer}button[autofocus]:hover{border:0;text-shadow:0 1px rgba(0,0,0,.3);background-color:#357ae8}button[name=abort]{background:0 0!important;border:none;padding:0!important;font:inherit;cursor:pointer}a,button[name=abort]{text-decoration:none;color:#666;font-weight:400;display:inline-block;opacity:.6}.help{width:100%;font-size:12px}code{font-size:2em}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Confirm Device</h1>
        <p>
          <strong>${display}</strong>
          <br/><br/>
          The following code should be displayed on your device<br/><br/>
          <code>${userCode}</code>
          <br/><br/>
          <small>If you did not initiate this action, the code does not match or are unaware of such device in your possession please close this window or click abort.</small>
        </p>
        ${form}
        <button autofocus type="submit" form="op.deviceConfirmForm">Continue</button>
        <div class="help">
          <button type="submit" form="op.deviceConfirmForm" value="yes" name="abort">[ Abort ]</button>
        </div>
      </div>
    </body>
    </html>`;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'deviceFlow'>['successSource']>} */
async function successSource(ctx) {
  // @param ctx - koa request context
  shouldChange('features.deviceFlow.successSource', 'customize the look of the device code success page');
  const display = ctx.oidc.client.clientName ? `with ${htmlSafe(ctx.oidc.client.clientName)}` : '';
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Sign-in Success</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1,h1+p{font-weight:100;text-align:center}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}h1{font-size:2.3em}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Sign-in Success</h1>
        <p>Your sign-in ${display} was successful, you can now close this page.</p>
      </div>
    </body>
    </html>`;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'introspection'>['allowedPolicy']>} */
async function introspectionAllowedPolicy(ctx, client, token) {
  // @param ctx - koa request context
  // @param client - authenticated client making the request
  // @param token - token being introspected
  shouldChange('features.introspection.allowedPolicy', 'to check whether the caller is authorized to receive the introspection response');

  if (
    client.clientAuthMethod === 'none'
    && token.clientId !== ctx.oidc.client.clientId
  ) {
    return false;
  }

  return true;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'revocation'>['allowedPolicy']>} */
async function revocationAllowedPolicy(ctx, client, token) {
  // @param ctx - koa request context
  // @param client - authenticated client making the request
  // @param token - token being revoked
  shouldChange('features.revocation.allowedPolicy', 'to check whether the caller is authorized to revoke the token');

  if (token.clientId !== client.clientId) {
    if (client.clientAuthMethod === 'none') {
      // do not revoke but respond as success to disallow guessing valid tokens
      return false;
    }

    throw new errors.InvalidRequest('client is not authorized to revoke the presented token');
  }

  return true;
}

/** @type {ConfiguredCallback<FeatureOptions<'openid4vci'>['credentialConfigurationPolicy']>} */
function openid4vciCredentialConfigurationPolicy(
  ctx,
  {
    credentialConfigurationId,
    credentialConfiguration,
    credentialIdentifier,
    client,
    account,
    grant,
    accessToken,
  },
) {
  return true;
}

/** @type {ConfiguredCallback<FeatureOptions<'openid4vci'>['credentialEndpointExpectedAudience']>} */
function openid4vciCredentialEndpointExpectedAudience(ctx) {
  return ctx.oidc.urlFor('credential');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'openid4vci'>['getKeyAttestationSignaturePublicKey']>} */
async function openid4vciGetKeyAttestationSignaturePublicKey(ctx, iss, header, client) {
  // @param ctx - koa request context
  // @param iss - Issuer Identifier from the Key Attestation JWT
  // @param header - Protected Header of the Key Attestation JWT
  // @param client - the Client instance
  mustChange('features.openid4vci.getKeyAttestationSignaturePublicKey', 'be able to verify the Key Attestation JWT signature');
  throw new Error('features.openid4vci.getKeyAttestationSignaturePublicKey not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'openid4vci'>['issueCredential']>} */
async function openid4vciIssueCredential(
  ctx,
  {
    credentialConfigurationId,
    credentialConfiguration,
    credentialIdentifier,
    body,
    proofs,
    client,
    account,
    grant,
    accessToken,
  },
) {
  mustChange('features.openid4vci.issueCredential', 'issue and return one or more credentials for a validated credential request');
  throw new Error('features.openid4vci.issueCredential not implemented');
}

/** @type {ConfiguredCallback<FeatureOptions<'registration'>['idFactory']>} */
function idFactory(ctx) {
  return nanoid();
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'registration'>['secretFactory']>} */
async function secretFactory(ctx) {
  return crypto.randomBytes(64).toString('base64url');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'resourceIndicators'>['defaultResource']>} */
async function defaultResource(_ctx, _client, oneOf) {
  if (oneOf) return oneOf;
  return undefined;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'resourceIndicators'>['useGrantedResource']>} */
async function useGrantedResource(_ctx, _source) {
  return false;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'resourceIndicators'>['getResourceServerInfo']>} */
async function getResourceServerInfo(ctx, resourceIndicator, client) {
  // @param ctx - koa request context
  // @param resourceIndicator - resource indicator value either requested or resolved by the defaultResource helper.
  // @param client - client making the request
  mustChange('features.resourceIndicators.getResourceServerInfo', 'to provide details about the Resource Server identified by the Resource Indicator');
  throw new errors.InvalidTarget();
}

/** @type {ConfiguredAsyncCallback<Configuration['extraTokenClaims']>} */
async function extraTokenClaims(ctx, token) {
  return undefined;
}

function hasOfflineAccess(ctx, source) {
  const grant = ctx?.oidc?.grant;
  return source.aud === undefined && source.scopes.has('offline_access')
    && (!grant || grant.getOIDCScopeFiltered(['offline_access']) === 'offline_access');
}

/** @type {ConfiguredAsyncCallback<Configuration['expiresWithSession']>} */
async function expiresWithSession(ctx, source) {
  return !hasOfflineAccess(ctx, source);
}

/** @type {ConfiguredAsyncCallback<Configuration['issueRefreshToken']>} */
async function issueRefreshToken(ctx, client, source) {
  return (
    client.grantTypeAllowed('refresh_token')
    && hasOfflineAccess(ctx, source)
  );
}

// TODO(10.x): Require PKCE for all authorization code clients by default;
// preserve application policy overrides through pkce.required.
/** @type {ConfiguredCallback<NonNullable<Configuration['pkce']>['required']>} */
function pkceRequired(ctx, client) {
  // All public clients MUST use PKCE as per
  // https://www.rfc-editor.org/info/rfc9700/#section-2.1.1-2.1
  if (client.clientAuthMethod === 'none') {
    return true;
  }

  const fapiProfile = ctx.oidc.isFapi('2.0', '1.0 Final');

  // FAPI 2.0 as per
  // https://openid.net/specs/fapi-security-profile-2_0-final.html#section-5.3.2.2-2.5
  if (fapiProfile === '2.0') {
    return true;
  }

  // FAPI 1.0 Advanced as per
  // https://openid.net/specs/openid-financial-api-part-2-1_0-final.html#authorization-server
  if (fapiProfile === '1.0 Final' && ctx.oidc.route === 'pushed_authorization_request') {
    return true;
  }

  // In all other cases use of PKCE is RECOMMENDED as per
  // https://www.rfc-editor.org/info/rfc9700/#section-2.1.1-2.2
  // but the server doesn't force them to.
  return false;
}

/** @type {ConfiguredAsyncCallback<Configuration['pairwiseIdentifier']>} */
async function pairwiseIdentifier(ctx, accountId, client) {
  mustChange('pairwiseIdentifier', 'provide an implementation for pairwise identifiers');
  throw new Error('pairwiseIdentifier not implemented');
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['AccessToken']>} */
function AccessTokenTTL(ctx, token, client) {
  shouldChange('ttl.AccessToken', 'define the expiration for AccessToken artifacts');
  return token.resourceServer?.accessTokenTTL || 60 * 60; // 1 hour in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['AuthorizationCode']>} */
function AuthorizationCodeTTL(ctx, code, client) {
  return 60; // 1 minute in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['ClientCredentials']>} */
function ClientCredentialsTTL(ctx, token, client) {
  shouldChange('ttl.ClientCredentials', 'define the expiration for ClientCredentials artifacts');
  return token.resourceServer?.accessTokenTTL || 10 * 60; // 10 minutes in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['DeviceCode']>} */
function DeviceCodeTTL(ctx, deviceCode, client) {
  shouldChange('ttl.DeviceCode', 'define the expiration for DeviceCode artifacts');
  return 10 * 60; // 10 minutes in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['BackchannelAuthenticationRequest']>} */
function BackchannelAuthenticationRequestTTL(ctx, request, client) {
  shouldChange('ttl.BackchannelAuthenticationRequest', 'define the expiration for BackchannelAuthenticationRequest artifacts');
  if (ctx?.oidc?.params.requested_expiry) {
    return Math.min(10 * 60, +ctx.oidc.params.requested_expiry); // 10 minutes in seconds or requested_expiry, whichever is shorter
  }

  return 10 * 60; // 10 minutes in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['PreAuthorizedCode']>} */
function PreAuthorizedCodeTTL(ctx, code) {
  shouldChange('ttl.PreAuthorizedCode', 'define the expiration for PreAuthorizedCode artifacts');
  return 10 * 60; // 10 minutes in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['IdToken']>} */
function IdTokenTTL(ctx, token, client) {
  shouldChange('ttl.IdToken', 'define the expiration for IdToken artifacts');
  return 60 * 60; // 1 hour in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['RefreshToken']>} */
function RefreshTokenTTL(ctx, token, client) {
  shouldChange('ttl.RefreshToken', 'define the expiration for RefreshToken artifacts');
  const rotated = ctx?.oidc?.entities.RotatedRefreshToken;
  if (
    rotated
    && (
      (client.applicationType === 'web' && client.clientAuthMethod === 'none')
      || rotated.totalLifetime() >= 365.25 * 24 * 60 * 60
    )
  ) {
    // Preserve browser token expiration and stop extending other chains after one year.
    token.exp = rotated.exp;
    return rotated.remainingTTL;
  }

  return 14 * 24 * 60 * 60; // 14 days in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['Interaction']>} */
function InteractionTTL(ctx, interaction) {
  shouldChange('ttl.Interaction', 'define the expiration for Interaction artifacts');
  return 60 * 60; // 1 hour in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['Session']>} */
function SessionTTL(ctx, session) {
  shouldChange('ttl.Session', 'define the expiration for Session artifacts');
  return 14 * 24 * 60 * 60; // 14 days in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['ttl']>['Grant']>} */
function GrantTTL(ctx, grant) {
  shouldChange('ttl.Grant', 'define the expiration for Grant artifacts');
  return 14 * 24 * 60 * 60; // 14 days in seconds
}

/** @type {ConfiguredCallback<NonNullable<Configuration['extraClientMetadata']>['validator']>} */
function extraClientMetadataValidator(ctx, key, value, metadata) {
  // @param ctx - koa request context (only provided when a client is being constructed during
  //              Client Registration Request or Client Update Request
  // @param key - the client metadata property name
  // @param value - the property value
  // @param metadata - the current accumulated client metadata
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'rpInitiatedLogout'>['postLogoutSuccessSource']>} */
async function postLogoutSuccessSource(ctx) {
  // @param ctx - koa request context
  shouldChange('features.rpInitiatedLogout.postLogoutSuccessSource', 'customize the look of the default post logout success page');
  const display = ctx.oidc.client?.clientName || ctx.oidc.client?.clientId;
  const safeDisplay = display ? `with ${htmlSafe(display)}` : '';
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Sign-out Success</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1,h1+p{font-weight:100;text-align:center}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}h1{font-size:2.3em}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Sign-out Success</h1>
        <p>Your sign-out ${safeDisplay} was successful.</p>
      </div>
    </body>
    </html>`;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'rpInitiatedLogout'>['logoutSource']>} */
async function logoutSource(ctx, form) {
  // @param ctx - koa request context
  // @param form - form source (id="op.logoutForm") to be embedded in the page and submitted by
  //   the End-User
  shouldChange('features.rpInitiatedLogout.logoutSource', 'customize the look of the logout page');
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Logout Request</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);button,h1{text-align:center}h1{font-weight:100;font-size:1.3em}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}button{font-size:14px;font-family:Arial,sans-serif;font-weight:700;height:36px;padding:0 8px;width:100%;display:block;margin-bottom:10px;position:relative;border:0;color:#fff;text-shadow:0 1px rgba(0,0,0,.1);background-color:#4d90fe;cursor:pointer}button:hover{border:0;text-shadow:0 1px rgba(0,0,0,.3);background-color:#357ae8}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Do you want to sign-out from ${htmlSafe(ctx.host)}?</h1>
        ${form}
        <button autofocus type="submit" form="op.logoutForm" value="yes" name="logout">Yes, sign me out</button>
        <button type="submit" form="op.logoutForm">No, stay signed in</button>
      </div>
    </body>
    </html>`;
}

/** @type {ConfiguredAsyncCallback<Configuration['renderError']>} */
async function renderError(ctx, out, error) {
  shouldChange('renderError', 'customize the look of the error page');
  ctx.type = 'html';
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>oops! something went wrong</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1{font-weight:100;text-align:center;font-size:2.3em}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}pre{white-space:pre-wrap;white-space:-moz-pre-wrap;white-space:-pre-wrap;white-space:-o-pre-wrap;word-wrap:break-word;margin:0 0 0 1em;text-indent:-1em}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>oops! something went wrong</h1>
        ${Object.entries(out).map(([key, value]) => `<pre><strong>${key}</strong>: ${htmlSafe(value)}</pre>`).join('')}
      </div>
    </body>
    </html>`;
}

/** @type {ConfiguredAsyncCallback<NonNullable<Configuration['interactions']>['url']>} */
async function interactionsUrl(ctx, interaction) {
  return `/interaction/${interaction.uid}`;
}

/** @type {ConfiguredAsyncCallback<Configuration['findAccount']>} */
async function findAccount(ctx, sub, token) {
  // @param ctx - koa request context
  // @param sub {string} - account identifier (subject)
  // @param token - is a reference to the token used for which a given account is being loaded,
  //   is undefined in scenarios where claims are returned from authorization endpoint
  mustChange('findAccount', 'use your own account model');
  return {
    accountId: sub,
    // @param use {string} - can either be "id_token" or "userinfo", depending on
    //   where the specific claims are intended to be put in
    // @param scope {string} - the intended scope, while oidc-provider will mask
    //   claims depending on the scope automatically you might want to skip
    //   loading some claims from external resources or through db projection etc. based on this
    //   detail or not return them in ID Tokens but only UserInfo and so on
    // @param claims {object} - the part of the claims authorization parameter for either
    //   "id_token" or "userinfo" (depends on the "use" param)
    // @param rejected {Array[String]} - claim names that were rejected by the end-user, you might
    //   want to skip loading some claims from external resources or through db projection
    async claims(use, scope, claims, rejected) {
      return { sub };
    },
  };
}

/** @type {ConfiguredCallback<Configuration['rotateRefreshToken']>} */
function rotateRefreshToken(ctx) {
  const { RefreshToken: refreshToken, Client: client } = ctx.oidc.entities;

  // rotate non sender-constrained public client refresh tokens
  if (
    client.clientAuthMethod === 'none'
    && !refreshToken.isSenderConstrained()
  ) {
    return true;
  }

  // Other refresh token chains stop rotating after one year.
  if (refreshToken.totalLifetime() >= 365.25 * 24 * 60 * 60) {
    return false;
  }

  // rotate if the token is nearing expiration (it's beyond 70% of its lifetime)
  return refreshToken.ttlPercentagePassed() >= 70;
}

/** @type {ConfiguredAsyncCallback<Configuration['loadExistingGrant']>} */
async function loadExistingGrant(ctx) {
  const grantId = ctx.oidc.result?.consent?.grantId
    || ctx.oidc.session.grantIdFor(ctx.oidc.client.clientId);

  if (grantId) {
    return ctx.oidc.provider.Grant.find(grantId);
  }
  return undefined;
}

/** @type {ConfiguredCallback<Configuration['revokeGrantPolicy']>} */
function revokeGrantPolicy(ctx) {
  if (ctx.oidc.route === 'revocation' && ctx.oidc.entities.AccessToken) {
    return false;
  }
  return true;
}

/** @type {ConfiguredCallback<Configuration['sectorIdentifierUriValidate']>} */
function sectorIdentifierUriValidate(client) {
  // @param client - the Client instance
  return true;
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'ciba'>['processLoginHintToken']>} */
async function processLoginHintToken(ctx, loginHintToken) {
  // @param ctx - koa request context
  // @param loginHintToken - string value of the login_hint_token parameter
  mustChange('features.ciba.processLoginHintToken', 'process the login_hint_token parameter and return the accountId value to use for processing the request');
  throw new Error('features.ciba.processLoginHintToken not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'ciba'>['processLoginHint']>} */
async function processLoginHint(ctx, loginHint) {
  // @param ctx - koa request context
  // @param loginHint - string value of the login_hint parameter
  mustChange('features.ciba.processLoginHint', 'process the login_hint parameter and return the accountId value to use for processing the request');
  throw new Error('features.ciba.processLoginHint not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'ciba'>['verifyUserCode']>} */
async function verifyUserCode(ctx, account, userCode) {
  // @param ctx - koa request context
  // @param account -
  // @param userCode - string value of the user_code parameter, when not provided it is undefined
  mustChange('features.ciba.verifyUserCode', 'verify the user_code parameter is present when required and verify its value');
  throw new Error('features.ciba.verifyUserCode not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'ciba'>['validateBindingMessage']>} */
async function validateBindingMessage(ctx, bindingMessage) {
  // @param ctx - koa request context
  // @param bindingMessage - string value of the binding_message parameter, when not provided it is undefined
  shouldChange('features.ciba.validateBindingMessage', 'verify the binding_message parameter is present when required and verify its value');
  if (bindingMessage?.match(/^[a-zA-Z0-9-._+/!?#]{1,20}$/) === null) {
    throw new errors.InvalidBindingMessage(
      'the binding_message value, when provided, needs to be 1 - 20 characters in length and use only a basic set of characters (matching the regex: ^[a-zA-Z0-9-._+/!?#]{1,20}$ )',
    );
  }
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'ciba'>['validateRequestContext']>} */
async function validateRequestContext(ctx, requestContext) {
  // @param ctx - koa request context
  // @param requestContext - string value of the request_context parameter, when not provided it is undefined
  mustChange('features.ciba.validateRequestContext', 'verify the request_context parameter is present when required and verify its value');
  throw new Error('features.ciba.validateRequestContext not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'ciba'>['triggerAuthenticationDevice']>} */
async function triggerAuthenticationDevice(ctx, request, account, client) {
  // @param ctx - koa request context
  // @param request - the BackchannelAuthenticationRequest instance
  // @param account - the account object retrieved by findAccount
  // @param client - the Client instance
  mustChange('features.ciba.triggerAuthenticationDevice', "to trigger the authentication and authorization process on end-user's Authentication Device");
  throw new Error('features.ciba.triggerAuthenticationDevice not implemented');
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'claimsParameter'>['assertClaimsParameter']>} */
async function assertClaimsParameter(ctx, claims, client) {
  // @param ctx - koa request context
  // @param claims - parsed claims parameter
  // @param client - the Client instance

  for (const container of ['userinfo', 'id_token']) {
    if (claims[container] !== undefined) {
      for (const value of Object.values(claims[container])) {
        if (value !== null && !isJsonObject(value)) {
          throw new errors.InvalidRequest(`claims.${container} members must be null or objects`);
        }
      }
    }
  }
}

// TODO(10.x): Default JWT client authentication to the issuer as sole audience;
// preserve application policy overrides through this assertion hook.
/** @type {ConfiguredAsyncCallback<Configuration['assertJwtClientAuthClaimsAndHeader']>} */
async function assertJwtClientAuthClaimsAndHeader(ctx, claims, _header, _client) {
  if (ctx.oidc.isFapi('2.0') && claims.aud !== ctx.oidc.issuer) {
    throw new errors.InvalidClientAuth(
      'audience (aud) must equal the issuer identifier url',
    );
  }
}

/** @type {ConfiguredAsyncCallback<FeatureOptions<'requestObjects'>['assertJwtClaimsAndHeader']>} */
async function assertJwtClaimsAndHeader(ctx, claims, header, client) {
  // @param ctx - koa request context
  // @param claims - parsed Request Object JWT Claims Set as object
  // @param header - parsed Request Object JWT Headers as object
  // @param client - the Client instance

  const requiredClaims = [];
  const fapiProfile = ctx.oidc.isFapi('1.0 Final', '2.0');

  if (fapiProfile) {
    requiredClaims.push('exp', 'aud', 'nbf');
  }

  if (ctx.oidc.route === 'backchannel_authentication') {
    requiredClaims.push('exp', 'iat', 'nbf', 'jti');
  }

  for (const claim of new Set(requiredClaims)) {
    if (claims[claim] === undefined) {
      throw new errors.InvalidRequestObject(
        `Request Object is missing the '${claim}' claim`,
      );
    }
  }

  if (fapiProfile) {
    const diff = claims.exp - claims.nbf;
    if (Math.sign(diff) !== 1 || diff > 3600) {
      throw new errors.InvalidRequestObject(
        "Request Object 'exp' claim too far from 'nbf' claim",
      );
    }
  }
}

/**
 * @typedef {{
 *     acrValues?: ConfigurationOption<"acrValues", readonly string[] | ReadonlySet<string> | undefined>;
 *     adapter?: ConfigurationOption<"adapter", AdapterConstructor | AdapterFactory | undefined>;
 *     claims?: DynamicConfigurationOption<"claims",
 *         | {
 *             [key: string]: null | readonly string[] | Readonly<Record<string, null>>;
 *         }
 *         | undefined>;
 *     clientBasedCORS?: ConfigurationOption<"clientBasedCORS", ((ctx: KoaContextWithOIDC, origin: string, client: Client) => boolean) | undefined>;
 *     clients?: DynamicConfigurationOption<"clients", readonly ClientMetadata[] | undefined>;
 *     formats?:
 *         | {
 *             bitsOfOpaqueRandomness?: ConfigurationOption<"formats.bitsOfOpaqueRandomness", (number | ((ctx: KoaContextWithOIDC, model: BaseModel) => number)) | undefined>;
 *             customizers?: ConfigurationOption<"formats.customizers",
 *                 | ({
 *                     jwt?:
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             token: AccessToken | ClientCredentials,
 *                             parts: JWTStructured,
 *                         ) => CanBePromise<void>)
 *                         | undefined;
 *                 })
 *                 | undefined>;
 *         }
 *         | undefined;
 *     clientDefaults?: DynamicConfigurationOption<"clientDefaults", AllClientMetadata | undefined>;
 *     clockTolerance?: ConfigurationOption<"clockTolerance", number | undefined>;
 *     conformIdTokenClaims?: ConfigurationOption<"conformIdTokenClaims", boolean | undefined>;
 *     cookies?: ConfigurationOption<"cookies",
 *         | {
 *             names?: ConfigurationOption<"cookies.names",
 *                 | {
 *                     session?: string | undefined;
 *                     interaction?: string | undefined;
 *                     resume?: string | undefined;
 *                 }
 *                 | undefined>;
 *             long?: ConfigurationOption<"cookies.long", CookiesSetOptions | undefined>;
 *             short?: ConfigurationOption<"cookies.short", CookiesSetOptions | undefined>;
 *             keys?: ConfigurationOption<"cookies.keys", ReadonlyArray<string | Buffer> | undefined | KeyGrip>;
 *         }
 *         | undefined>;
 *     discovery?: DynamicConfigurationOption<"discovery", UnknownObject | undefined>;
 *     enableHttpPostMethods?: ConfigurationOption<"enableHttpPostMethods", boolean | undefined>;
 *     extraParams?: DynamicConfigurationOption<"extraParams",
 *         | (readonly string[] | ReadonlySet<string> | {
 *             [name: string]:
 *                 | null
 *                 | ((
 *                     ctx: KoaContextWithOIDC,
 *                     value: string | undefined,
 *                     client: Client,
 *                 ) => CanBePromise<void>);
 *         })
 *         | undefined>;
 *     assertJwtClientAuthClaimsAndHeader?: ConfigurationOption<"assertJwtClientAuthClaimsAndHeader",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             claims: Record<string, JsonValue>,
 *             header: Record<string, JsonValue>,
 *             client: Client,
 *         ) => CanBePromise<void>)
 *         | undefined>;
 *     features?: ConfigurationOption<"features",
 *         | {
 *             devInteractions?: ConfigurationOption<"features.devInteractions",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             claimsParameter?: ConfigurationOption<"features.claimsParameter",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     assertClaimsParameter?: ConfigurationOption<"features.claimsParameter.assertClaimsParameter",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             claims: Partial<Record<"userinfo" | "id_token", UnknownObject | undefined>>,
 *                             client: Client,
 *                         ) => CanBePromise<void>)
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             clientIdMetadataDocument?: ConfigurationOption<"features.clientIdMetadataDocument",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     ack?: string | undefined;
 *                     allowFetch?: ConfigurationOption<"features.clientIdMetadataDocument.allowFetch",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             clientId: string,
 *                         ) => CanBePromise<boolean>)
 *                         | undefined>;
 *                     allowClient?: ConfigurationOption<"features.clientIdMetadataDocument.allowClient",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             client: Client,
 *                         ) => CanBePromise<boolean>)
 *                         | undefined>;
 *                     cacheDuration?: ConfigurationOption<"features.clientIdMetadataDocument.cacheDuration",
 *                         | {
 *                             min?: number | undefined;
 *                             max?: number | undefined;
 *                         }
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             clientCredentials?: ConfigurationOption<"features.clientCredentials",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             revocation?: ConfigurationOption<"features.revocation",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     allowedPolicy?: ConfigurationOption<"features.revocation.allowedPolicy",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             client: Client,
 *                             token: AccessToken | ClientCredentials | RefreshToken,
 *                         ) => CanBePromise<boolean>)
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             userinfo?: ConfigurationOption<"features.userinfo",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             jwtUserinfo?: ConfigurationOption<"features.jwtUserinfo",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             encryption?: ConfigurationOption<"features.encryption",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             registration?: ConfigurationOption<"features.registration",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     initialAccessToken?: ConfigurationOption<"features.registration.initialAccessToken", boolean | string | undefined>;
 *                     policies?: DynamicConfigurationOption<"features.registration.policies",
 *                         | ({
 *                             [name: string]: (
 *                                 ctx: KoaContextWithOIDC,
 *                                 metadata: ClientMetadata,
 *                             ) => CanBePromise<undefined | void>;
 *                         })
 *                         | undefined>;
 *                     idFactory?: ConfigurationOption<"features.registration.idFactory", ((ctx: KoaContextWithOIDC) => string) | undefined>;
 *                     secretFactory?: ConfigurationOption<"features.registration.secretFactory", ((ctx: KoaContextWithOIDC) => CanBePromise<string>) | undefined>;
 *                     issueRegistrationAccessToken?: ConfigurationOption<"features.registration.issueRegistrationAccessToken",
 *                         | (
 *                             | boolean
 *                             | ((ctx: KoaContextWithOIDC) => CanBePromise<boolean>)
 *                         )
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             registrationManagement?: ConfigurationOption<"features.registrationManagement",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     rotateRegistrationAccessToken?: ConfigurationOption<"features.registrationManagement.rotateRegistrationAccessToken",
 *                         | (
 *                             | boolean
 *                             | ((ctx: KoaContextWithOIDC) => CanBePromise<boolean>)
 *                         )
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             deviceFlow?: ConfigurationOption<"features.deviceFlow",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     charset?: ConfigurationOption<"features.deviceFlow.charset", "base-20" | "digits" | undefined>;
 *                     mask?: ConfigurationOption<"features.deviceFlow.mask", string | undefined>;
 *                     deviceInfo?: ConfigurationOption<"features.deviceFlow.deviceInfo", ((ctx: KoaContextWithOIDC) => UnknownObject) | undefined>;
 *                     userCodeInputSource?: ConfigurationOption<"features.deviceFlow.userCodeInputSource",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             form: string,
 *                             out?: ErrorOut,
 *                             err?: errors.OIDCProviderError | Error,
 *                         ) => CanBePromise<undefined | void>)
 *                         | undefined>;
 *                     userCodeConfirmSource?: ConfigurationOption<"features.deviceFlow.userCodeConfirmSource",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             form: string,
 *                             client: Client,
 *                             deviceInfo: UnknownObject,
 *                             userCode: string,
 *                         ) => CanBePromise<undefined | void>)
 *                         | undefined>;
 *                     successSource?: ConfigurationOption<"features.deviceFlow.successSource", ((ctx: KoaContextWithOIDC) => CanBePromise<undefined | void>) | undefined>;
 *                 }
 *                 | undefined>;
 *             requestObjects?: ConfigurationOption<"features.requestObjects",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     requireSignedRequestObject?: ConfigurationOption<"features.requestObjects.requireSignedRequestObject", boolean | undefined>;
 *                     assertJwtClaimsAndHeader?: ConfigurationOption<"features.requestObjects.assertJwtClaimsAndHeader",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             claims: Record<string, JsonValue>,
 *                             header: Record<string, JsonValue>,
 *                             client: Client,
 *                         ) => CanBePromise<void>)
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             dPoP?: ConfigurationOption<"features.dPoP",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     nonceSecret?: ConfigurationOption<"features.dPoP.nonceSecret", Buffer | undefined>;
 *                     requireNonce?: ConfigurationOption<"features.dPoP.requireNonce", ((ctx: KoaContextWithOIDC) => boolean) | undefined>;
 *                     allowReplay?: ConfigurationOption<"features.dPoP.allowReplay", boolean>;
 *                 }
 *                 | undefined>;
 *             backchannelLogout?: ConfigurationOption<"features.backchannelLogout",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             fapi?: ConfigurationOption<"features.fapi", FapiConfiguration | undefined>;
 *             ciba?: ConfigurationOption<"features.ciba", CIBAConfiguration | undefined>;
 *             webMessageResponseMode?: ConfigurationOption<"features.webMessageResponseMode",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     ack?: string | undefined;
 *                 }
 *                 | undefined>;
 *             jwtIntrospection?: ConfigurationOption<"features.jwtIntrospection",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             jwtResponseModes?: ConfigurationOption<"features.jwtResponseModes",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             pushedAuthorizationRequests?: ConfigurationOption<"features.pushedAuthorizationRequests",
 *                 | {
 *                     requirePushedAuthorizationRequests?: ConfigurationOption<"features.pushedAuthorizationRequests.requirePushedAuthorizationRequests", boolean | undefined>;
 *                     allowUnregisteredRedirectUris?: ConfigurationOption<"features.pushedAuthorizationRequests.allowUnregisteredRedirectUris", boolean | undefined>;
 *                     enabled?: boolean | undefined;
 *                 }
 *                 | undefined>;
 *             rpInitiatedLogout?: ConfigurationOption<"features.rpInitiatedLogout",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     postLogoutSuccessSource?: ConfigurationOption<"features.rpInitiatedLogout.postLogoutSuccessSource",
 *                         | ((ctx: KoaContextWithOIDC) => CanBePromise<undefined | void>)
 *                         | undefined>;
 *                     logoutSource?: ConfigurationOption<"features.rpInitiatedLogout.logoutSource",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             form: string,
 *                         ) => CanBePromise<undefined | void>)
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             mTLS?: ConfigurationOption<"features.mTLS", MTLSConfiguration | undefined>;
 *             resourceIndicators?: ConfigurationOption<"features.resourceIndicators",
 *                 | {
 *                     enabled?: boolean | undefined;
 *                     getResourceServerInfo?: ConfigurationOption<"features.resourceIndicators.getResourceServerInfo",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             resourceIndicator: string,
 *                             client: Client,
 *                         ) => CanBePromise<ResourceServer>)
 *                         | undefined>;
 *                     defaultResource?: ConfigurationOption<"features.resourceIndicators.defaultResource",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             client: Client,
 *                             oneOf?: readonly string[] | undefined,
 *                         ) => CanBePromise<string | readonly string[] | undefined>)
 *                         | undefined>;
 *                     useGrantedResource?: ConfigurationOption<"features.resourceIndicators.useGrantedResource",
 *                         | ((
 *                             ctx: KoaContextWithOIDC,
 *                             model:
 *                                 | AuthorizationCode
 *                                 | RefreshToken
 *                                 | DeviceCode
 *                                 | BackchannelAuthenticationRequest
 *                                 | PreAuthorizedCode,
 *                         ) => CanBePromise<boolean>)
 *                         | undefined>;
 *                 }
 *                 | undefined>;
 *             rpMetadataChoices?: ConfigurationOption<"features.rpMetadataChoices", {
 *                 enabled?: boolean | undefined;
 *             } | undefined>;
 *             externalSigningSupport?: ConfigurationOption<"features.externalSigningSupport", {
 *                 enabled?: boolean | undefined;
 *                 ack?: string | undefined;
 *             } | undefined>;
 *             attestClientAuth?: ConfigurationOption<"features.attestClientAuth", AttestClientAuthConfiguration | undefined>;
 *         } & ConditionalRichAuthorizationRequestFeatures & ConditionalAttestationFeatures
 *         | undefined>;
 *     extraTokenClaims?: ConfigurationOption<"extraTokenClaims",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             token: AccessToken | ClientCredentials,
 *         ) => CanBePromise<UnknownObject | undefined>)
 *         | undefined>;
 *     fetch?: ConfigurationOption<"fetch",
 *         | ((
 *             input: string | URL | Request,
 *             init?: RequestInit,
 *         ) => Promise<Response>)
 *         | undefined>;
 *     fetchResponseBodyLimits?: DynamicConfigurationOption<"fetchResponseBodyLimits",
 *         | {
 *             ["client_id metadata document"]?: number | undefined;
 *             jwks_uri?: number | undefined;
 *             sector_identifier_uri?: number | undefined;
 *             [purpose: string]: number | undefined;
 *         }
 *         | undefined>;
 *     expiresWithSession?: ConfigurationOption<"expiresWithSession",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             source: AccessToken | AuthorizationCode | DeviceCode,
 *         ) => CanBePromise<boolean>)
 *         | undefined>;
 *     issueRefreshToken?: ConfigurationOption<"issueRefreshToken",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             client: Client,
 *             source: AuthorizationCode | DeviceCode | BackchannelAuthenticationRequest | PreAuthorizedCode,
 *         ) => CanBePromise<boolean>)
 *         | undefined>;
 *     jwks?: ConfigurationOption<"jwks", JWKS | undefined>;
 *     responseTypes?: ConfigurationOption<"responseTypes", readonly ResponseType[] | undefined>;
 *     revokeGrantPolicy?: ConfigurationOption<"revokeGrantPolicy", ((ctx: KoaContextWithOIDC) => CanBePromise<boolean>) | undefined>;
 *     pkce?: ConfigurationOption<"pkce",
 *         | {
 *             required?: ConfigurationOption<"pkce.required", ((ctx: KoaContextWithOIDC, client: Client) => boolean) | undefined>;
 *         }
 *         | undefined>;
 *     routes?: ConfigurationOption<"routes",
 *         | {
 *             authorization?: string | undefined;
 *             code_verification?: string | undefined;
 *             device_authorization?: string | undefined;
 *             challenge?: string | undefined;
 *             credential?: string | undefined;
 *             end_session?: string | undefined;
 *             introspection?: string | undefined;
 *             jwks?: string | undefined;
 *             registration?: string | undefined;
 *             revocation?: string | undefined;
 *             token?: string | undefined;
 *             userinfo?: string | undefined;
 *             backchannel_authentication?: string | undefined;
 *             pushed_authorization_request?: string | undefined;
 *         }
 *         | undefined>;
 *     scopes?: ConfigurationOption<"scopes", readonly string[] | ReadonlySet<string> | undefined>;
 *     subjectTypes?: ConfigurationOption<"subjectTypes", readonly SubjectTypes[] | ReadonlySet<SubjectTypes> | undefined>;
 *     pairwiseIdentifier?: ConfigurationOption<"pairwiseIdentifier",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             accountId: string,
 *             client: Client,
 *         ) => CanBePromise<string>)
 *         | undefined>;
 *     clientAuthMethods?: ConfigurationOption<"clientAuthMethods", readonly ClientAuthMethod[] | ReadonlySet<ClientAuthMethod> | undefined>;
 *     ttl?: DynamicConfigurationOption<"ttl",
 *         | ({
 *             AccessToken?:
 *                 | number
 *                 | ((ctx: KoaContextWithOIDC, token: AccessToken, client: Client) => number)
 *                 | undefined;
 *             AuthorizationCode?:
 *                 | number
 *                 | ((ctx: KoaContextWithOIDC, code: AuthorizationCode, client: Client) => number)
 *                 | undefined;
 *             BackchannelAuthenticationRequest?:
 *                 | number
 *                 | ((ctx: KoaContextWithOIDC, request: BackchannelAuthenticationRequest, client: Client) => number)
 *                 | undefined;
 *             ClientCredentials?:
 *                 | number
 *                 | ((ctx: KoaContextWithOIDC, token: ClientCredentials, client: Client) => number)
 *                 | undefined;
 *             DeviceCode?: number | ((ctx: KoaContextWithOIDC, code: DeviceCode, client: Client) => number) | undefined;
 *             Grant?: number | ((ctx: KoaContextWithOIDC, grant: Grant) => number) | undefined;
 *             IdToken?: number | ((ctx: KoaContextWithOIDC, token: IdToken, client: Client) => number) | undefined;
 *             Interaction?: number | ((ctx: KoaContextWithOIDC, interaction: Interaction) => number) | undefined;
 *             PreAuthorizedCode?: number | ((ctx: KoaContextWithOIDC, code: PreAuthorizedCode) => number) | undefined;
 *             RefreshToken?:
 *                 | number
 *                 | ((ctx: KoaContextWithOIDC, token: RefreshToken, client: Client) => number)
 *                 | undefined;
 *             Session?: number | ((ctx: KoaContextWithOIDC, session: Session) => number) | undefined;
 *             [key: string]: unknown;
 *         })
 *         | undefined>;
 *     loadExistingGrant?: ConfigurationOption<"loadExistingGrant", ((ctx: KoaContextWithOIDC) => CanBePromise<Grant | undefined>) | undefined>;
 *     extraClientMetadata?: ConfigurationOption<"extraClientMetadata",
 *         | {
 *             properties?: ConfigurationOption<"extraClientMetadata.properties", readonly string[] | undefined>;
 *             validator?: ConfigurationOption<"extraClientMetadata.validator",
 *                 | ((
 *                     ctx: KoaContextWithOIDC | undefined,
 *                     key: string,
 *                     value: unknown,
 *                     metadata: ClientMetadata,
 *                 ) => void | undefined)
 *                 | undefined>;
 *         }
 *         | undefined>;
 *     rotateRefreshToken?: ConfigurationOption<"rotateRefreshToken", ((ctx: KoaContextWithOIDC) => CanBePromise<boolean>) | boolean | undefined>;
 *     renderError?: ConfigurationOption<"renderError",
 *         | ((
 *             ctx: KoaContextWithOIDC,
 *             out: ErrorOut,
 *             error: errors.OIDCProviderError | Error,
 *         ) => CanBePromise<void | undefined>)
 *         | undefined>;
 *     allowOmittingSingleRegisteredRedirectUri?: ConfigurationOption<"allowOmittingSingleRegisteredRedirectUri", boolean | undefined>;
 *     acceptQueryParamAccessTokens?: ConfigurationOption<"acceptQueryParamAccessTokens", boolean | undefined>;
 *     interactions?: ConfigurationOption<"interactions",
 *         | {
 *             policy?: ConfigurationOption<"interactions.policy", (readonly interactionPolicy.Prompt[]) | undefined>;
 *             url?: ConfigurationOption<"interactions.url",
 *                 | ((
 *                     ctx: KoaContextWithOIDC,
 *                     interaction: Interaction,
 *                 ) => CanBePromise<string>)
 *                 | undefined>;
 *         }
 *         | undefined>;
 *     findAccount?: ConfigurationOption<"findAccount", FindAccount | undefined>;
 *     sectorIdentifierUriValidate?: ConfigurationOption<"sectorIdentifierUriValidate", ((client: Client) => boolean) | undefined>;
 *     enabledJWA?: ConfigurationOption<"enabledJWA",
 *         | {
 *             authorizationEncryptionAlgValues?: ConfigurationOption<"enabledJWA.authorizationEncryptionAlgValues", readonly EncryptionAlgValues[] | undefined>;
 *             authorizationEncryptionEncValues?: ConfigurationOption<"enabledJWA.authorizationEncryptionEncValues", readonly EncryptionEncValues[] | undefined>;
 *             authorizationSigningAlgValues?: ConfigurationOption<"enabledJWA.authorizationSigningAlgValues", readonly SigningAlgorithm[] | undefined>;
 *             dPoPSigningAlgValues?: ConfigurationOption<"enabledJWA.dPoPSigningAlgValues", readonly AsymmetricSigningAlgorithm[] | undefined>;
 *             attestSigningAlgValues?: ConfigurationOption<"enabledJWA.attestSigningAlgValues", readonly AsymmetricSigningAlgorithm[] | undefined>;
 *             credentialEncryptionAlgValues?: ConfigurationOption<"enabledJWA.credentialEncryptionAlgValues", readonly EncryptionAlgValues[] | undefined>;
 *             credentialEncryptionEncValues?: ConfigurationOption<"enabledJWA.credentialEncryptionEncValues", readonly EncryptionEncValues[] | undefined>;
 *             idTokenEncryptionAlgValues?: ConfigurationOption<"enabledJWA.idTokenEncryptionAlgValues", readonly EncryptionAlgValues[] | undefined>;
 *             idTokenEncryptionEncValues?: ConfigurationOption<"enabledJWA.idTokenEncryptionEncValues", readonly EncryptionEncValues[] | undefined>;
 *             idTokenSigningAlgValues?: ConfigurationOption<"enabledJWA.idTokenSigningAlgValues", readonly SigningAlgorithmWithNone[] | undefined>;
 *             introspectionEncryptionAlgValues?: ConfigurationOption<"enabledJWA.introspectionEncryptionAlgValues", readonly EncryptionAlgValues[] | undefined>;
 *             introspectionEncryptionEncValues?: ConfigurationOption<"enabledJWA.introspectionEncryptionEncValues", readonly EncryptionEncValues[] | undefined>;
 *             introspectionSigningAlgValues?: ConfigurationOption<"enabledJWA.introspectionSigningAlgValues", readonly SigningAlgorithmWithNone[] | undefined>;
 *             requestObjectEncryptionAlgValues?: ConfigurationOption<"enabledJWA.requestObjectEncryptionAlgValues", readonly EncryptionAlgValues[] | undefined>;
 *             requestObjectEncryptionEncValues?: ConfigurationOption<"enabledJWA.requestObjectEncryptionEncValues", readonly EncryptionEncValues[] | undefined>;
 *             requestObjectSigningAlgValues?: ConfigurationOption<"enabledJWA.requestObjectSigningAlgValues", readonly SigningAlgorithmWithNone[] | undefined>;
 *             clientAuthSigningAlgValues?: ConfigurationOption<"enabledJWA.clientAuthSigningAlgValues", readonly SigningAlgorithm[] | undefined>;
 *             userinfoEncryptionAlgValues?: ConfigurationOption<"enabledJWA.userinfoEncryptionAlgValues", readonly EncryptionAlgValues[] | undefined>;
 *             userinfoEncryptionEncValues?: ConfigurationOption<"enabledJWA.userinfoEncryptionEncValues", readonly EncryptionEncValues[] | undefined>;
 *             userinfoSigningAlgValues?: ConfigurationOption<"enabledJWA.userinfoSigningAlgValues", readonly SigningAlgorithmWithNone[] | undefined>;
 *         }
 *         | undefined>;
 * }} ConfigurationShape
 */
function makeDefaults() {
  /** @satisfies {Configuration} */
  const defaults = {
    /*
     * acrValues
     *
     * title: Authentication Context Class References
     *
     * description: An array of strings representing the Authentication Context Class References
     *   that this authorization server supports.
     */
    acrValues: [],

    /*
     * adapter
     *
     * @important
     *
     * title: Storage Adapter
     *
     * description: Specifies the storage adapter implementation for persisting authorization server
     *   state. The default implementation provides a basic in-memory adapter suitable for development
     *   and testing purposes only. When this process is restarted, all stored information will be lost.
     *   Production deployments MUST provide a custom adapter implementation that persists data to
     *   external storage (e.g., database, Redis, etc.).
     *
     * The adapter constructor will be instantiated for each model type when first accessed.
     *
     * To prevent concurrent replay, the `ReplayDetection` adapter's `upsert` SHOULD use an atomic
     * insert-if-absent operation and reject when an unexpired entry already exists.
     *
     * To prevent concurrent reuse, `consume` SHOULD atomically mark the entry as consumed only if it
     * is not already consumed, and reject otherwise. Returning `false` is not sufficient because the
     * provider awaits the operation but ignores its return value.
     *
     * see: [The expected interface](/example/my_adapter.js)
     * see: [Example MongoDB adapter implementation](https://github.com/panva/node-oidc-provider/discussions/1308)
     * see: [Example Redis adapter implementation](https://github.com/panva/node-oidc-provider/discussions/1309)
     * see: [Example Redis w/ JSON Adapter](https://github.com/panva/node-oidc-provider/discussions/1310)
     * see: [Default in-memory adapter implementation](/lib/adapters/memory_adapter.js)
     * see: [Community Contributed Adapter Archive](https://github.com/panva/node-oidc-provider/discussions/1311)
     *
     * @nodefault
     */
    adapter: undefined,

    /*
     * claims
     *
     * @important
     *
     * title: Available Claims
     *
     * description: Describes the claims that this authorization server may be able to supply values for.
     *
     * It is used to achieve two different things related to claims:
     * - which additional claims are available to RPs (configure as `{ claimName: null }`)
     * - which claims fall under what scope (configure `{ scopeName: ['claim', 'another-claim'] }`)
     *
     * see: [Configuring OpenID Connect 1.0 Standard Claims](https://github.com/panva/node-oidc-provider/discussions/1299)
     */
    claims: {
      acr: null,
      sid: null,
      auth_time: null,
      iss: null,
      openid: ['sub'],
    },

    /*
     * clientBasedCORS
     *
     * @important
     *
     * title: Cross-Origin Resource Sharing (CORS)
     *
     * description: Specifies a function that determines whether Cross-Origin Resource Sharing (CORS)
     *   requests shall be permitted based on the requesting client. This function
     *   is invoked for each actual CORS request to evaluate the client's authorization
     *   to access the authorization server from the specified origin.
     *
     * see: [Configuring Client Metadata-based CORS Origin allow list](https://github.com/panva/node-oidc-provider/discussions/1298)
     */
    clientBasedCORS,

    /*
     * clients
     *
     * @important
     *
     * title: Statically Configured Clients
     *
     * description: An array of client metadata objects representing statically configured OAuth 2.0
     *   and OpenID Connect clients. These clients are persistent, do not expire, and remain available
     *   throughout the authorization server's lifetime. For dynamic client resolution, the authorization
     *   server will invoke the adapter's `find` method when encountering unregistered client identifiers.
     *
     * To restrict the authorization server to only statically configured clients and disable dynamic
     *   registration, configure the adapter to return falsy values for client lookup operations
     *   (e.g., `return Promise.resolve()`).
     *
     * Each client's metadata shall be validated according to the specifications in which the respective
     *   properties are defined.
     *
     * example: Available Metadata.
     *
     * application_type, client_id, client_name, client_secret, client_uri, contacts,
     * default_acr_values, default_max_age, grant_types, id_token_signed_response_alg,
     * initiate_login_uri, jwks, jwks_uri, logo_uri, policy_uri,
     * redirect_uris, require_auth_time, response_types, response_modes, scope, sector_identifier_uri,
     * subject_type, token_endpoint_auth_method, tos_uri
     *
     * The following metadata is available but may not be recognized depending on this
     * authorization server's configuration.
     *
     * authorization_details_types, authorization_encrypted_response_alg,
     * authorization_encrypted_response_enc, authorization_signed_response_alg,
     * backchannel_authentication_request_signing_alg, backchannel_client_notification_endpoint,
     * backchannel_logout_session_required, backchannel_logout_uri,
     * backchannel_token_delivery_mode, backchannel_user_code_parameter,
     * dpop_bound_access_tokens, id_token_encrypted_response_alg,
     * id_token_encrypted_response_enc, introspection_encrypted_response_alg,
     * introspection_encrypted_response_enc, introspection_signed_response_alg,
     * post_logout_redirect_uris,
     * request_object_encryption_alg, request_object_encryption_enc, request_object_signing_alg,
     * require_pushed_authorization_requests, require_signed_request_object,
     * tls_client_auth_san_dns, tls_client_auth_san_email, tls_client_auth_san_ip,
     * tls_client_auth_san_uri, tls_client_auth_subject_dn,
     * tls_client_certificate_bound_access_tokens,
     * token_endpoint_auth_signing_alg, use_mtls_endpoint_aliases,
     * userinfo_encrypted_response_alg, userinfo_encrypted_response_enc,
     * userinfo_signed_response_alg
     */
    clients: [],

    /*
     * clientDefaults
     *
     * title: Default Client Metadata
     *
     * description: Specifies default client metadata values that shall be applied when properties
     *   are not explicitly provided during Dynamic Client Registration or for statically configured
     *   clients. This configuration allows override of the authorization server's built-in default
     *   values for any supported client metadata property.
     *
     * example: Changing the default client token_endpoint_auth_method.
     *
     * To change the default client token_endpoint_auth_method, configure `clientDefaults` to be an
     * object like so:
     *
     * ```js
     * {
     *   token_endpoint_auth_method: 'client_secret_post'
     * }
     * ```
     * example: Changing the default client response type to `code id_token`.
     *
     * To change the default client response_types, configure `clientDefaults` to be an
     * object like so:
     *
     * ```js
     * {
     *   response_types: ['code id_token'],
     *   grant_types: ['authorization_code', 'implicit'],
     * }
     * ```
     *
     */
    clientDefaults: {
      grant_types: ['authorization_code'],
      id_token_signed_response_alg: 'RS256',
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_basic',
    },

    /*
     * clockTolerance
     *
     * title: Clock Skew Tolerance
     *
     * description: Specifies the maximum acceptable clock skew tolerance (in seconds) for validating
     *   time-sensitive operations, including JWT validation for Request Objects and
     *   other timestamp-based security mechanisms.
     *
     * recommendation: This value should be kept as small as possible while accommodating expected
     *   clock drift between the authorization server and client systems.
     */
    clockTolerance: 15,

    /*
     * conformIdTokenClaims
     *
     * title: ID Token Claims Conformance
     *
     * description: [`OIDC Core 1.0` - Requesting Claims using Scope Values](https://openid.net/specs/openid-connect-core-1_0-errata2.html#ScopeClaims)
     * defines that claims requested using the `scope` parameter are only returned from the UserInfo
     * Endpoint unless the `response_type` is `id_token`.
     *
     * Despite this configuration, the ID Token always includes claims requested using the `scope`
     * parameter when the userinfo endpoint is disabled, or when issuing an Access Token not applicable
     * for access to the userinfo endpoint.
     *
     */
    conformIdTokenClaims: true,

    /*
     * loadExistingGrant
     *
     * title: Loading Existing Grants
     *
     * description: Helper function invoked to load existing authorization grants that may be used
     *   to resolve an Authorization Request without requiring additional end-user interaction.
     *   The default implementation attempts to load grants based on the interaction result's
     *   `consent.grantId` property, falling back to the existing grantId for the requesting client
     *   in the current session.
     */
    loadExistingGrant,

    /*
     * allowOmittingSingleRegisteredRedirectUri
     *
     * title: Redirect URI Parameter Omission for Single Registered URI
     *
     * description: Specifies whether clients may omit the `redirect_uri` parameter in authorization
     *   requests when only a single redirect URI is registered in their client metadata. When enabled,
     *   the authorization server shall automatically use the sole registered redirect URI for clients
     *   that have exactly one URI configured.
     *
     * When disabled, all authorization requests MUST explicitly include the `redirect_uri` parameter
     *   regardless of the number of registered redirect URIs.
     *
     * At the token endpoint, `redirect_uri` may be omitted after successful S256 PKCE verification,
     *   regardless of this setting. For codes issued without PKCE, this setting controls whether
     *   the sole registered redirect URI is inferred. Any supplied URI must match the one used
     *   in the authorization request.
     */
    allowOmittingSingleRegisteredRedirectUri: true,

    /*
     * acceptQueryParamAccessTokens
     *
     * title: Query Parameter Access Tokens
     *
     * description: Controls whether access tokens may be transmitted via URI query parameters.
     *   When set to false, access tokens in URI query parameters are ignored. Clients must
     *   supply a token using the Authorization header or form-encoded request body instead.
     *
     */
    acceptQueryParamAccessTokens: false,

    /*
     * cookies
     *
     * title: HTTP Cookie Configuration
     *
     * description: Configuration for HTTP cookies used to maintain User-Agent state throughout
     *   the authorization flow. These settings conform to the
     *   [cookies module interface specification](https://github.com/pillarjs/cookies/tree/0.9.1?tab=readme-ov-file#cookiessetname--values--options).
     *   The `maxAge` and `expires` properties are ignored; cookie lifetimes are instead controlled
     *   via the `ttl.Session` and `ttl.Interaction` configuration parameters.
     * @nodefault
     */
    cookies: {
      /*
       * cookies.names
       *
       * description: Specifies the HTTP cookie names used for state management during the
       *   authorization flow.
       */
      names: {
        session: '_session', // used for main session reference
        interaction: '_interaction', // used by the interactions for interaction session reference
        resume: '_interaction_resume', // used when interactions resume authorization for interaction session reference
      },

      /*
       * cookies.long
       *
       * description: Options for long-term cookies.
       */
      long: {
        httpOnly: true, // cookies are not readable by client-side JavaScript
        sameSite: 'lax',
      },

      /*
       * cookies.short
       *
       * description: Options for short-term cookies.
       */
      short: {
        httpOnly: true, // cookies are not readable by client-side JavaScript
        sameSite: 'lax',
      },

      /*
       * cookies.keys
       *
       * description: [Keygrip](https://www.npmjs.com/package/keygrip) signing keys used for cookie
       *   signing to prevent tampering. You may also pass your own KeyGrip instance.
       *
       * recommendation: Rotate regularly (by prepending new keys) with a reasonable interval and keep
       *   a reasonable history of keys to allow for returning user session cookies to still be valid
       *   and re-signed.
       */
      keys: [],
    },

    /*
     * discovery
     *
     * title: Extending the Discovery Document
     *
     * description: Pass additional properties to this object to extend the discovery document.
     *
     * Note: Standard discovery properties derived from the provider's configuration cannot be
     *   overridden through this object.
     */
    discovery: {
      claim_types_supported: ['normal'],
      claims_locales_supported: undefined,
      display_values_supported: undefined,
      op_policy_uri: undefined,
      op_tos_uri: undefined,
      service_documentation: undefined,
      ui_locales_supported: undefined,
    },

    /*
     * extraParams
     *
     * title: Additional Authorization Request Parameters
     *
     * description: Specifies additional parameters that shall be recognized by the authorization,
     *   device authorization, backchannel authentication, and pushed authorization request endpoints.
     *   These extended parameters become available in `ctx.oidc.params` and are passed to interaction
     *   session details for processing.
     *
     * This configuration accepts either an iterable object (array or Set of strings) for simple
     *   parameter registration, or a plain object with string properties representing parameter names
     *   and values being validation functions (synchronous or asynchronous) for the corresponding
     *   parameter values.
     *
     * Parameter validators are executed regardless of the parameter's presence or value, enabling
     *   validation of parameter presence as well as assignment of default values. When the value
     *   is `null` or `undefined`, the parameter is registered without validation constraints.
     *
     * Note: These validators execute during the final phase of the request validation process.
     *   Modifications to other parameters (such as assigning default values) will not trigger
     *   re-validation of the entire request.
     *
     * example: Registering an extra `origin` parameter with its validator.
     *
     * ```js
     * import { errors } from 'oidc-provider';
     *
     * const extraParams = {
     *   async origin(ctx, value, client) {
     *     // @param ctx - koa request context
     *     // @param value - the `origin` parameter value (string or undefined)
     *     // @param client - client making the request
     *
     *     if (hasDefaultOrigin(client)) {
     *       // assign default
     *       ctx.oidc.params.origin ||= value ||= getDefaultOrigin(client);
     *     }
     *
     *     if (!value && requiresOrigin(ctx, client)) {
     *       // reject when missing but required
     *       throw new errors.InvalidRequest('"origin" is required for this request')
     *     }
     *
     *     if (!allowedOrigin(value, client)) {
     *       // reject when not allowed
     *       throw new errors.InvalidRequest('requested "origin" is not allowed for this client')
     *     }
     *   }
     * }
     * ```
     */
    extraParams: [],

    /*
     * features
     *
     * @important
     *
     * title: Feature Configurations
     *
     * description: Specifies the authorization server feature capabilities that shall be enabled
     *   or disabled. This configuration controls the availability of optional OAuth 2.0 and
     *   OpenID Connect extensions, experimental specifications, and proprietary enhancements.
     *
     * Certain features may be designated as experimental implementations. When experimental
     *   features are enabled, the authorization server will emit warnings to indicate that
     *   breaking changes may occur in future releases. These changes will be published as
     *   minor version updates of the oidc-provider module.
     *
     * To suppress experimental feature warnings and ensure configuration validation against
     *   breaking changes, implementations shall acknowledge the specific experimental feature
     *   version using the acknowledgment mechanism demonstrated in the example below. When
     *   an unacknowledged breaking change is detected, the authorization server configuration
     *   will throw an error during instantiation.
     *
     * example: Acknowledging an experimental feature.
     *
     * ```js
     * import * as oidc from 'oidc-provider'
     *
     * new oidc.Provider('http://localhost:3000', {
     *   features: {
     *     webMessageResponseMode: {
     *       enabled: true,
     *     },
     *   },
     * });
     *
     * // The above code produces this NOTICE
     * // NOTICE: The following experimental features are enabled and their implemented version not acknowledged
     * // NOTICE:   - OAuth 2.0 Web Message Response Mode - draft 01 (Acknowledging this feature's implemented version can be done with the value 'individual-draft-01')
     * // NOTICE: Breaking changes between experimental feature updates may occur and these will be published as MINOR semver oidc-provider updates.
     * // NOTICE: You may disable this notice and be warned when breaking updates occur by acknowledging the current experiment's version. See the documentation for more details.
     *
     * new oidc.Provider('http://localhost:3000', {
     *   features: {
     *     webMessageResponseMode: {
     *       enabled: true,
     *       ack: 'individual-draft-01',
     *     },
     *   },
     * });
     * // No more NOTICE, at this point if the experimental was updated and contained no breaking
     * // changes, you're good to go, still no NOTICE, your code is safe to run.
     *
     * // Now let's assume you upgrade oidc-provider version and it includes a breaking change in
     * // this experimental feature
     * new oidc.Provider('http://localhost:3000', {
     *   features: {
     *     webMessageResponseMode: {
     *       enabled: true,
     *       ack: 'individual-draft-01',
     *     },
     *   },
     * });
     * // Thrown:
     * // Error: An unacknowledged version of an experimental feature is included in this oidc-provider version.
     * ```
     * @nodefault
     */
    features: {
      /*
       * features.devInteractions
       *
       * @important
       *
       * title: Development-only Interaction Views
       *
       * description: Enables development-only interaction views that provide pre-built user
       *   interface components for rapid prototyping and testing of authorization flows. These
       *   views accept any username (used as the subject claim value) and any password for
       *   authentication, bypassing production-grade security controls.
       *
       * Production deployments MUST disable this feature and implement proper end-user
       *   authentication and authorization mechanisms. These development views MUST NOT
       *   be used in production environments as they provide no security guarantees and
       *   accept arbitrary credentials.
       */
      devInteractions: { enabled: true },

      /*
       * features.dPoP
       *
       * title: [RFC9449](https://www.rfc-editor.org/info/rfc9449/) - OAuth 2.0 Demonstration of Proof-of-Possession at the Application Layer (DPoP)
       *
       * description: Specifies whether sender-constraining of OAuth 2.0 tokens through application-level
       *   proof-of-possession mechanisms shall be enabled.
       */
      dPoP: {
        enabled: true,

        /*
         * features.dPoP.nonceSecret
         *
         * description: Specifies the cryptographic secret value used for generating server-provided
         *   DPoP nonces. When provided, this value MUST be a 32-byte
         *   Buffer instance to ensure sufficient entropy for secure nonce generation.
         *   This value is required when `features.attestClientAuth` and `features.dPoP`
         *   are both enabled.
         *   Nonces are derived from this secret rather than stored; the same value MUST be
         *   configured on all instances of a deployment and kept stable across restarts.
         * @nodefault
         */
        nonceSecret: undefined,
        /*
         * features.dPoP.requireNonce
         *
         * description: Specifies a function that determines whether a DPoP nonce shall be required
         *   for proof-of-possession validation in the current request context. This function is
         *   invoked during DPoP proof validation to enforce nonce requirements based on
         *   authorization server policy. Combined Client Attestation mode always requires
         *   a nonce, regardless of this callback's result.
         */
        requireNonce,
        /*
         * features.dPoP.allowReplay
         *
         * description: Specifies whether DPoP Proof replay shall be permitted by the
         *   authorization server. When set to false, the server enforces strict replay protection
         *   by rejecting previously used DPoP proofs, enhancing security against replay attacks.
         */
        allowReplay: false,
      },

      /*
       * features.backchannelLogout
       *
       * title: [OIDC Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0-final.html)
       *
       * description: Specifies whether Back-Channel Logout capabilities shall be enabled. When
       *   enabled, the authorization server shall support propagating end-user logout events
       *   to clients that were involved throughout the lifetime of the
       *   terminated session.
       */
      backchannelLogout: { enabled: false },

      /*
       * features.ciba
       *
       * title: [OIDC Client Initiated Backchannel Authentication Flow (CIBA)](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0-final.html)
       *
       * description: Specifies whether Core `CIBA` Flow shall be enabled. When combined with `features.fapi` and
       *   `features.requestObjects` this also enables
       *   [Financial-grade API: Client Initiated Backchannel Authentication Profile - Implementers Draft 01](https://openid.net/specs/openid-financial-api-ciba-ID1.html)
       *   as well.
       *
       */
      ciba: {
        enabled: false,

        /*
         * features.ciba.deliveryModes
         *
         * description: Specifies the token delivery modes supported by this authorization server.
         *   The following delivery modes are defined:
         *   - `poll` - Client polls the token endpoint for completion
         *   - `ping` - Authorization server notifies client of completion via HTTP callback
         *
         */
        deliveryModes: ['poll'],

        /*
         * features.ciba.triggerAuthenticationDevice
         *
         * description: Specifies a helper function that shall be invoked to initiate authentication
         *   and authorization processes on the end-user's Authentication Device as defined in the
         *   CIBA specification. This function is executed after accepting the backchannel
         *   authentication request but before transmitting the response to the requesting client.
         *
         * Upon successful end-user authentication, implementations shall use `provider.backchannelResult()`
         *   to complete the Consumption Device login process.
         *
         * example: `provider.backchannelResult()` method.
         *
         * `backchannelResult` is a method on the Provider prototype, it returns a `Promise` with no fulfillment value.
         *
         * ```js
         * import * as oidc from 'oidc-provider';
         * const provider = new oidc.Provider(...);
         * await provider.backchannelResult(...);
         * ```
         *
         * `backchannelResult(request, result[, options]);`
         * - `request` BackchannelAuthenticationRequest - BackchannelAuthenticationRequest instance.
         * - `result` Grant | OIDCProviderError - instance of a persisted Grant model or an OIDCProviderError (all exported by errors).
         * - `options.acr?`: string - Authentication Context Class Reference value that identifies the Authentication Context Class that the authentication performed satisfied.
         * - `options.amr?`: string[] - Identifiers for authentication methods used in the authentication.
         * - `options.authTime?`: number - Time when the end-user authentication occurred.
         *
         */
        triggerAuthenticationDevice,

        /*
         * features.ciba.validateBindingMessage
         *
         * description: Specifies a helper function that shall be invoked to validate the
         *   `binding_message` parameter according to authorization server policy. This function
         *   MUST reject invalid binding messages by throwing appropriate error instances.
         *
         * recommendation: Use `throw new errors.InvalidBindingMessage('validation error message')`
         *   when the binding_message violates authorization server policy.
         * recommendation: Use `return undefined` when a binding_message is not required by policy
         *   and was not provided in the request.
         *
         */
        validateBindingMessage,

        /*
         * features.ciba.validateRequestContext
         *
         * description: Specifies a helper function that shall be invoked to validate the
         *   `request_context` parameter according to authorization server policy. This function
         *   MUST enforce policy requirements for request context validation and reject
         *   non-compliant requests.
         *
         * recommendation: Use `throw new errors.InvalidRequest('validation error message')`
         *   when the request_context is required by policy but missing or invalid.
         * recommendation: Use `return undefined` when a request_context is not required by policy
         *   and was not provided in the request.
         *
         */
        validateRequestContext,

        /*
         * features.ciba.processLoginHintToken
         *
         * description: Specifies a helper function that shall be invoked to process the
         *   `login_hint_token` parameter and extract the corresponding accountId value for
         *   request processing. This function MUST validate token expiration and format
         *   according to authorization server policy. Returning `undefined` causes the request to
         *   fail because no end-user could be identified.
         *
         * recommendation: Use `throw new errors.ExpiredLoginHintToken('validation error message')`
         *   when the login_hint_token has expired.
         * recommendation: Use `throw new errors.InvalidRequest('validation error message')`
         *   when the login_hint_token format or content is invalid.
         * recommendation: Use `return undefined` when the accountId cannot be determined
         *   from the provided login_hint_token.
         *
         */
        processLoginHintToken,

        /*
         * features.ciba.processLoginHint
         *
         * description: Specifies a helper function that shall be invoked to process the
         *   `login_hint` parameter and extract the corresponding accountId value for
         *   request processing. This function MUST validate the hint format and content
         *   according to authorization server policy. Returning `undefined` causes the request to
         *   fail because no end-user could be identified.
         *
         * recommendation: Use `throw new errors.InvalidRequest('validation error message')`
         *   when the login_hint format or content is invalid.
         * recommendation: Use `return undefined` when the accountId cannot be determined
         *   from the provided login_hint.
         *
         */
        processLoginHint,

        /*
         * features.ciba.verifyUserCode
         *
         * description: Specifies a helper function that shall be invoked to verify the presence
         *   and validity of the `user_code` parameter when required by authorization server policy.
         *
         * recommendation: Use `throw new errors.MissingUserCode('validation error message')`
         *   when user_code is required by policy but was not provided.
         * recommendation: Use `throw new errors.InvalidUserCode('validation error message')`
         *   when the provided user_code value is invalid or does not meet policy requirements.
         * recommendation: Use `return undefined` when no user_code was provided and it is not
         *   required by authorization server policy.
         *
         */
        verifyUserCode,
      },

      /*
       * features.mTLS
       *
       * title: [RFC8705](https://www.rfc-editor.org/info/rfc8705/) - OAuth 2.0 Mutual TLS Client Authentication and Certificate Bound Access Tokens (MTLS)
       *
       * description: Specifies whether Mutual TLS capabilities shall be enabled.
       * The authorization server supports three distinct capabilities that require separate configuration
       * settings within this feature's configuration object. Implementations MUST provide
       * deployment-specific helper functions for certificate validation and processing operations.
       *
       */
      mTLS: {
        enabled: false,

        /*
         * features.mTLS.certificateBoundAccessTokens
         *
         * description: Specifies whether Certificate-Bound Access Tokens shall be enabled as
         *   defined in RFC 8705 sections 3 and 4. When enabled, the authorization server shall
         *   expose the client's `tls_client_certificate_bound_access_tokens` metadata property
         *   for mutual TLS certificate binding functionality.
         */
        certificateBoundAccessTokens: false,

        /*
         * features.mTLS.selfSignedTlsClientAuth
         *
         * description: Specifies whether Self-Signed Certificate Mutual TLS client authentication
         *   shall be enabled as defined in RFC 8705 section 2.2. When enabled, the authorization
         *   server shall support the `self_signed_tls_client_auth` authentication method within
         *   the server's `clientAuthMethods` configuration.
         */
        selfSignedTlsClientAuth: false,

        /*
         * features.mTLS.tlsClientAuth
         *
         * description: Specifies whether PKI Mutual TLS client authentication shall be enabled
         *   as defined in RFC 8705 section 2.1. When enabled, the authorization server shall
         *   support the `tls_client_auth` authentication method within the server's
         *   `clientAuthMethods` configuration.
         */
        tlsClientAuth: false,

        /*
         * features.mTLS.getCertificate
         *
         * description: Specifies a helper function that shall be invoked to retrieve the client
         *   certificate used in the current request. Returning `undefined` causes authentication
         *   to fail wherever a certificate is required.
         */
        getCertificate,

        /*
         * features.mTLS.certificateAuthorized
         *
         * description: Specifies a helper function that shall be invoked to determine whether
         *   the client certificate used in the request is verified and originates from a trusted
         *   Certificate Authority for the requesting client. This validation is exclusively used
         *   for the `tls_client_auth` client authentication method.
         *
         *   `true` accepts the certificate trust result; `false` rejects client authentication.
         */
        certificateAuthorized,

        /*
         * features.mTLS.certificateSubjectMatches
         *
         * description: Specifies a helper function that shall be invoked to determine whether
         *   the client certificate subject used in the request matches the registered client
         *   property according to authorization server policy. This validation is exclusively used
         *   for the `tls_client_auth` client authentication method.
         *
         *   `property` is the registered `tls_client_auth_*` metadata name and `expected` is its
         *   registered value. `true` accepts the subject match; `false` rejects client
         *   authentication.
         */
        certificateSubjectMatches,
      },

      /*
       * features.attestClientAuth
       *
       * title: [draft-ietf-oauth-attestation-based-client-auth-12](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-12.html) - OAuth 2.0 Attestation-Based Client Authentication
       *
       * description: Specifies whether Attestation-Based Client Authentication capabilities
       *   shall be enabled. When enabled, the
       *   authorization server shall support the `attest_jwt_client_auth` authentication
       *   method within the server's `clientAuthMethods` configuration. This mechanism
       *   enables Client Instances to authenticate using a Client Attestation JWT issued
       *   by a trusted Client Attester and a corresponding Client Attestation Proof-of-Possession
       *   JWT generated by the Client Instance. It can also enable Client Attestation as
       *   an additional security signal alongside existing Client Authentication methods
       *   using the `attestation_pop_jwt` Proof-of-Possession method. When `features.dPoP`
       *   is enabled, the server also supports the `attest_jwt_client_auth_dpop` authentication
       *   method and the `dpop_combined` Proof-of-Possession method. In combined mode, the
       *   DPoP proof demonstrates possession of the Client Instance Key and always requires
       *   a DPoP nonce, regardless of `features.dPoP.requireNonce`. Enabling both features
       *   requires configuring `features.dPoP.nonceSecret`.
       *
       */
      attestClientAuth: {
        ack: undefined,
        enabled: false,

        /*
         * features.attestClientAuth.additionalSecuritySignal
         *
         * description: Specifies whether Client Attestation shall be accepted or required
         *   as an additional security signal alongside regular client authentication. Use
         *   `optional` to validate the signal when it is present, or `required` to require
         *   the OAuth-Client-Attestation header and a proof of possession after the client
         *   is identified. The proof uses the `attestation_pop_jwt` method, or `dpop_combined`
         *   when `features.dPoP` is enabled. When both proof headers are present, the Client
         *   Attestation PoP JWT is validated and the DPoP proof is handled independently.
         */
        additionalSecuritySignal: false,

        /*
         * features.attestClientAuth.challengeSecret
         *
         * description: Specifies the cryptographic secret value used for generating server-provided
         *   challenges. This value MUST be a 32-byte
         *   Buffer instance to ensure sufficient entropy for secure challenge generation.
         *   Challenges are derived from this secret rather than stored; the same value MUST be
         *   configured on all instances of a deployment and kept stable across restarts.
         * @nodefault
         */
        challengeSecret: undefined,

        /*
         * features.attestClientAuth.getAttestationSignaturePublicKey
         *
         * description: Specifies a helper function that shall be invoked to retrieve the public
         *   key used for Client Attestation JWT signature verification. At the point of this
         *   function's invocation, only the JWT format has been validated; no cryptographic or
         *   claims verification has occurred.
         *
         *   The authorization server uses the resolved key to verify the Client Attestation JWT
         *   signature. An unsupported or invalid key rejects client authentication.
         *
         * example: Fetching attester public keys from the attester's hosted JWKS
         *
         * ```js
         * import * as jose from 'jose';
         *
         * const attesters = new Map(Object.entries({
         *   ['https://attester.example.com']: jose.createRemoteJWKSet(new URL('https://attester.example.com/jwks')),
         * }));
         *
         * function getAttestationSignaturePublicKey(ctx, header, payload, client) {
         *   if (typeof header.jku === 'string' && attesters.has(header.jku)) return attesters.get(header.jku)(header);
         *   throw new Error('unsupported oauth-client-attestation attester');
         * }
         * ```
         */
        getAttestationSignaturePublicKey,

        /*
         * features.attestClientAuth.assertAttestationJwtAndPop
         *
         * description: Specifies a helper function that shall be invoked to perform additional
         *   validation of the Client Attestation JWT and its proof of possession beyond the
         *   specification requirements. This enables enforcement of extension
         *   profiles, deployment-specific policies, or additional security constraints.
         *
         *   The `pop` argument is the verified Client Attestation PoP JWT, or the verified DPoP
         *   proof in combined mode. Both expose `protectedHeader`, `payload`, and `key`.
         *
         * At the point of invocation, both JWTs have undergone signature verification and
         *   standard validity claim validation. The function may throw errors to reject
         *   non-compliant attestations
         *   or return successfully to indicate acceptance of the client authentication attempt
         *   or additional security signal.
         */
        assertAttestationJwtAndPop,
      },

      /*
       * features.clientIdMetadataDocument
       *
       * title: [draft-ietf-oauth-client-id-metadata-document-03](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html) - OAuth Client ID Metadata Document (CIMD)
       *
       * description: Specifies whether the authorization server shall support resolving client
       *   metadata from Client Identifier URLs used as `client_id` values. When enabled, if a
       *   `client_id` is an HTTPS URL conforming to the specification's requirements, the
       *   authorization server shall fetch the Client ID Metadata Document from that URL and use
       *   it as the client's
       *   registration data, without requiring prior client registration.
       *
       * The `token_endpoint_auth_methods_supported` client metadata property is processed even
       *   when `features.rpMetadataChoices` is disabled. When `private_key_jwt` is advertised and
       *   supported by the server, it is selected regardless of the client's array order or
       *   singular authentication method preference. When neither authentication property is
       *   provided, the client's authentication method is `none`.
       *
       * When displaying a client's `logo_uri`, applications must prefetch and validate the image
       *   and serve it from a trusted server.
       *   Applications should display the hostname of the Client Identifier URL to help users
       *   identify the client and apply their own trust policies to client-provided metadata.
       *
       */
      clientIdMetadataDocument: {
        ack: undefined,
        enabled: false,

        /**
         * features.clientIdMetadataDocument.allowFetch
         *
         * description: Specifies a helper function that shall be invoked before fetching a Client
         *   ID Metadata Document from a Client Identifier URL. This function enables enforcement of
         *   domain allowlisting, rate limiting, or other security policies.
         *   Return `true` to allow the fetch, or `false` to reject the `client_id`.
         *   Reject identifiers of trusted authorization servers and resource servers to avoid
         *   identity confusion. The provider's own issuer identifier is rejected automatically.
         */
        async allowFetch(ctx, clientId) {
          return true;
        },

        /**
         * features.clientIdMetadataDocument.allowClient
         *
         * description: Specifies a helper function that shall be invoked every time a client
         *   resolved from a Client ID Metadata Document is about to be used, including when served from
         *   cache. This function enables per-request evaluation of trust and authorization
         *   policies for metadata-document-resolved clients. Return `true` to allow the client,
         *   or `false` to reject it.
         */
        async allowClient(ctx, client) {
          return true;
        },

        /**
         * features.clientIdMetadataDocument.cacheDuration
         *
         * description: Specifies the minimum and maximum cache duration bounds (in seconds)
         *   applied to HTTP cache headers when caching fetched Client ID Metadata Documents.
         *   Cache-Control and Expires response headers are respected within these bounds.
         */
        cacheDuration: { min: 30, max: 86400 },

      },

      /*
       * features.claimsParameter
       *
       * title: [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0-errata2.html#ClaimsParameter) - Requesting Claims using the "claims" Request Parameter
       *
       * description: Specifies whether the `claims` request parameter shall be enabled for
       *   authorization requests.
       *   When enabled, the authorization server shall accept and process
       *   the `claims` parameter to enable fine-grained control over which claims are
       *   returned in ID Tokens and from the UserInfo Endpoint.
       *
       */
      claimsParameter: {
        enabled: false,

        /*
         * features.claimsParameter.assertClaimsParameter
         *
         * description: Specifies a helper function that validates individual claim requests
         *   in the parsed `claims` parameter. The default implementation requires each member
         *   of `userinfo` and `id_token` to be null or a JSON object, as defined by OIDC Core.
         *   A custom implementation may accept extension syntax or enforce deployment-specific
         *   policies. JSON parsing and validation of the top-level object and its `userinfo`
         *   and `id_token` containers are always performed before this function is invoked.
         *
         * The function may throw errors to reject non-compliant claims requests or return
         *   successfully to indicate acceptance of the claims parameter content.
         *   Accepting extension syntax does not add support for its consent, claim selection,
         *   or response processing requirements.
         */
        assertClaimsParameter,
      },

      /*
       * features.clientCredentials
       *
       * title: [RFC6749](https://www.rfc-editor.org/info/rfc6749/#section-1.3.4) - Client Credentials
       *
       * description: Specifies whether the Client Credentials grant type shall be enabled.
       *   When enabled, the authorization server
       *   shall accept `grant_type=client_credentials` requests at the token endpoint,
       *   allowing clients to obtain access tokens.
       */
      clientCredentials: { enabled: false },

      /*
       * features.deviceFlow
       *
       * title: [RFC8628](https://www.rfc-editor.org/info/rfc8628/) - OAuth 2.0 Device Authorization Grant (Device Flow)
       *
       * description: Specifies whether the OAuth 2.0 Device Authorization Grant shall be enabled.
       *   When enabled, the authorization server shall support the device
       *   authorization flow, enabling OAuth clients on input-constrained devices to obtain
       *   user authorization by directing the user to perform the authorization flow on a
       *   secondary device with richer input and display capabilities.
       */
      deviceFlow: {
        enabled: false,

        /*
         * features.deviceFlow.charset
         *
         * description: Specifies the character set used for generating user codes in the device
         *   authorization flow. This configuration determines the alphabet from which user codes
         *   are constructed. Supported values include:
         *   - `base-20` - Uses characters BCDFGHJKLMNPQRSTVWXZ (excludes easily confused characters)
         *   - `digits` - Uses characters 0123456789 (numeric only)
         */
        charset: 'base-20',

        /*
         * features.deviceFlow.mask
         *
         * description: Specifies the template pattern used for generating user codes in the device
         *   authorization flow. The authorization server shall replace `*` characters with random
         *   characters from the configured charset, while `-` (dash) and ` ` (space) characters
         *   may be included for enhanced readability. Refer to RFC 8628
         *   for guidance on minimal recommended entropy requirements for user code generation.
         */
        mask: '****-****',

        /*
         * features.deviceFlow.deviceInfo
         *
         * description: Specifies a helper function that shall be invoked to extract device-specific
         *   information from device authorization endpoint requests. The extracted information
         *   becomes available during the end-user confirmation screen to assist users in verifying
         *   that the authorization request originated from a device in their possession. This
         *   enhances security by enabling users to confirm device identity before granting authorization.
         */
        deviceInfo,
        /*
         * features.deviceFlow.userCodeInputSource
         *
         * description: Specifies the HTML source that shall be rendered when the device flow
         *   feature displays a user code input prompt to the User-Agent. This template is
         *   presented during the device authorization flow when the authorization server
         *   requires the end-user to enter a device-generated user code for verification.
         */
        userCodeInputSource,

        /*
         * features.deviceFlow.userCodeConfirmSource
         *
         * description: Specifies the HTML source that shall be rendered when the device flow
         *   feature displays a confirmation prompt to the User-Agent. This template is
         *   presented after successful user code validation to confirm the authorization
         *   request before proceeding with the device authorization flow.
         */
        userCodeConfirmSource,

        /*
         * features.deviceFlow.successSource
         *
         * description: Specifies the HTML source that shall be rendered when the device flow
         *   feature displays a success page to the User-Agent. This template is presented
         *   upon successful completion of the device authorization flow to inform the
         *   end-user that authorization has been granted to the requesting device.
         */
        successSource,
      },

      /*
       * features.encryption
       *
       * title: JWE Encryption
       *
       * description: Specifies whether encryption capabilities shall be enabled.
       *   When enabled, the authorization server shall support accepting and issuing encrypted
       *   tokens involved in its other enabled capabilities.
       */
      encryption: { enabled: false },

      /*
       * features.fapi
       *
       * title: FAPI Security Profiles
       *
       * description: Specifies whether FAPI Security Profile capabilities shall be
       *   enabled. When enabled, the authorization server shall implement additional security
       *   behaviors defined in FAPI specifications that cannot be achieved through other
       *   configuration options.
       */
      fapi: {
        enabled: false,
        /*
         * features.fapi.profile
         *
         * description: Specifies the FAPI profile version that shall be applied for security
         *   policy enforcement. The authorization server shall implement the behaviors defined
         *   in the selected profile specification. Supported values include:
         *
         * - '2.0' - The authorization server shall implement behaviors from [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
         * - '1.0 Final' - The authorization server shall implement behaviors from [FAPI 1.0 Security Profile - Part 2: Advanced](https://openid.net/specs/openid-financial-api-part-2-1_0-final.html)
         * - Function - A function that shall be invoked with arguments `(ctx, client)` to determine
         *   the profile contextually. The function shall return one of the supported profile values
         *   or undefined when FAPI behaviors should be ignored for the current request context.
         * @nodefault
         */
        profile: undefined,
      },

      /*
       * features.rpInitiatedLogout
       *
       * title: [OIDC RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0-final.html)
       *
       * description: Specifies whether RP-Initiated Logout capabilities shall be enabled. When
       *   enabled, the authorization server shall support logout requests initiated by relying
       *   parties, allowing clients to request termination of end-user sessions.
       */
      rpInitiatedLogout: {
        enabled: true,

        /*
         * features.rpInitiatedLogout.postLogoutSuccessSource
         *
         * description: Specifies the HTML source that shall be rendered when an RP-Initiated
         *   Logout request concludes successfully but no `post_logout_redirect_uri` was provided
         *   by the requesting client. This template shall be presented to inform the end-user
         *   that the logout operation has completed successfully and provide appropriate
         *   post-logout guidance.
         */
        postLogoutSuccessSource,

        /*
         * features.rpInitiatedLogout.logoutSource
         *
         * description: Specifies the HTML source that shall be rendered when RP-Initiated Logout
         *   displays a confirmation prompt to the User-Agent. This template shall be presented
         *   to request explicit end-user confirmation before proceeding with the logout operation,
         *   ensuring user awareness and consent for session termination.
         */
        logoutSource,
      },

      /*
       * features.introspection
       *
       * title: [RFC7662](https://www.rfc-editor.org/info/rfc7662/) - OAuth 2.0 Token Introspection
       *
       * description: Specifies whether OAuth 2.0 Token Introspection capabilities shall be enabled.
       *   When enabled, the authorization server shall expose a token introspection endpoint that
       *   allows authorized clients and resource servers to query the metadata and status of
       *   the following token types:
       *   - Opaque access tokens
       *   - Refresh tokens
       *
       */
      introspection: {
        enabled: false,

        /*
         * features.introspection.allowedPolicy
         *
         * description: Specifies a helper function that shall be invoked to determine whether
         *   the requesting client or resource server is authorized to introspect the specified
         *   token. This function enables enforcement of fine-grained access control policies
         *   for token introspection operations according to authorization server security requirements.
         *
         *   `true` includes the token's active response; `false` returns the normal inactive
         *   response without revealing whether the token exists. The default permits confidential
         *   clients and only permits public clients to introspect their own tokens.
         */
        allowedPolicy: introspectionAllowedPolicy,

        /*
         * features.introspection.resolveResourceIndicator
         *
         * description: Optional callback to identify the original resource indicator of a
         *   resource-bound opaque Access Token when its scopes overlap a grant's rejected resource
         *   scopes. The callback receives the introspection context, the Access Token, and the
         *   client that received it.
         *   It must return the original resource indicator as a non-empty string, or `undefined`
         *   when that indicator is unknown. An unknown indicator results in an inactive response.
         *   When the callback is omitted, introspection reports the issued scopes for resource
         *   tokens.
         * @nodefault
         */
        resolveResourceIndicator: undefined,
      },

      /*
       * features.jwtIntrospection
       *
       * title: [RFC9701](https://www.rfc-editor.org/info/rfc9701/) - JWT Response for OAuth Token Introspection
       *
       * description: Specifies whether JWT-formatted token introspection responses shall be enabled.
       *   When enabled, the authorization server shall support issuing introspection responses
       *   as JSON Web Tokens, providing enhanced security and integrity protection for token
       *   metadata transmission between authorized parties.
       */
      jwtIntrospection: { enabled: false },

      /*
       * features.jwtResponseModes
       *
       * title: [JWT Secured Authorization Response Mode (JARM)](https://openid.net/specs/oauth-v2-jarm-errata1.html)
       *
       * description: Specifies whether JWT Secured Authorization Response Mode capabilities shall
       *   be enabled. When enabled, the authorization server shall support encoding authorization
       *   responses as JSON Web Tokens, providing cryptographic protection and integrity
       *   assurance for authorization response parameters.
       */
      jwtResponseModes: { enabled: false },

      /*
       * features.pushedAuthorizationRequests
       *
       * title: [RFC9126](https://www.rfc-editor.org/info/rfc9126/) - OAuth 2.0 Pushed Authorization Requests (PAR)
       *
       * description: Specifies whether Pushed Authorization Request capabilities shall be enabled.
       *   When enabled, the authorization server shall expose a pushed authorization request endpoint
       *   that allows clients to lodge authorization request parameters at the authorization
       *   server prior to redirecting end-users to the authorization endpoint,
       *   enhancing security by removing the need to transmit parameters via query string parameters.
       */
      pushedAuthorizationRequests: {
        enabled: true,

        /*
         * features.pushedAuthorizationRequests.requirePushedAuthorizationRequests
         *
         * description: Specifies whether PAR usage shall be mandatory for all authorization
         *   requests as an authorization server security policy. When enabled, the authorization
         *   server shall reject authorization endpoint requests that do not utilize the pushed
         *   authorization request mechanism.
         */
        requirePushedAuthorizationRequests: false,

        /*
         * features.pushedAuthorizationRequests.allowUnregisteredRedirectUris
         *
         * description: Specifies whether unregistered redirect_uri values shall be permitted
         *   for authenticated clients using PAR that do not utilize a sector_identifier_uri.
         *   This configuration enables dynamic redirect URI specification within the security
         *   constraints of the pushed authorization request mechanism.
         */
        allowUnregisteredRedirectUris: false,
      },

      /*
       * features.registration
       *
       * title: [OIDC Dynamic Client Registration 1.0](https://openid.net/specs/openid-connect-registration-1_0-errata2.html) and [RFC7591](https://www.rfc-editor.org/info/rfc7591/) - OAuth 2.0 Dynamic Client Registration Protocol
       *
       * description: Specifies whether Dynamic Client Registration capabilities shall be enabled.
       *   When enabled, the authorization server shall expose a client registration endpoint
       *   that allows clients to dynamically register themselves with the authorization server
       *   at runtime, enabling automated client onboarding and configuration management.
       */
      registration: {
        enabled: false,

        /*
         * features.registration.initialAccessToken
         *
         * description: Specifies whether the registration endpoint shall require an initial
         *   access token as authorization for client registration requests. This configuration
         *   controls access to the dynamic registration functionality. Supported values include:
         *   - `string` - The authorization server shall validate the provided bearer token
         *     against this static initial access token value
         *   - `boolean` - When true, the authorization server shall require adapter-backed
         *     initial access tokens; when false, registration requests are processed without
         *     initial access tokens.
         *
         * example: To add an adapter backed initial access token and retrieve its value.
         *
         * ```js
         * new (provider.InitialAccessToken)({}).save().then(console.log);
         * ```
         */
        initialAccessToken: false,

        /*
         * features.registration.policies
         *
         * description: Specifies registration and registration management policies that shall be
         *   applied to client metadata properties during dynamic registration operations. Policies
         *   are synchronous or asynchronous functions assigned to Initial Access Tokens that
         *   execute before standard client property validations. Multiple policies may be assigned
         *   to an Initial Access Token, and by default, the same policies shall transfer to the
         *   Registration Access Token. Policy functions may throw errors to reject registration
         *   requests or modify the client properties object before validation.
         *
         * example: To define registration and registration management policies.
         *
         * To define policy functions configure `features.registration` to be an object like so:
         *
         * ```js
         * {
         *   enabled: true,
         *   initialAccessToken: true, // to enable adapter-backed initial access tokens
         *   policies: {
         *     ['my-policy']: function (ctx, properties) {
         *       // @param ctx - koa request context
         *       // @param properties - the client properties which are about to be validated
         *
         *       // example of setting a default
         *       if (!('client_name' in properties)) {
         *         properties.client_name = generateRandomClientName();
         *       }
         *
         *       // example of forcing a value
         *       properties.userinfo_signed_response_alg = 'RS256';
         *
         *       // example of throwing a validation error
         *       if (someCondition(ctx, properties)) {
         *         throw new errors.InvalidClientMetadata('validation error message');
         *       }
         *     },
         *     ['my-policy-2']: async function (ctx, properties) {},
         *   },
         * }
         * ```
         *
         * An Initial Access Token with those policies being executed (one by one in that order) is
         * created like so
         * ```js
         * new (provider.InitialAccessToken)({ policies: ['my-policy', 'my-policy-2'] }).save().then(console.log);
         * ```
         *
         * recommendation: Referenced policies MUST always be present when encountered on a token; an AssertionError
         * will be thrown inside the request context if a policy is not found, resulting in a 500 Server Error.
         *
         * recommendation: The same policies will be assigned to the Registration Access Token after a successful
         * validation. If you wish to assign different policies to the Registration Access Token:
         * ```js
         * // inside your final ran policy
         * ctx.oidc.entities.RegistrationAccessToken.policies = ['update-policy'];
         * ```
         * @nodefault
         */
        policies: undefined,

        /*
         * features.registration.idFactory
         *
         * description: Specifies a helper function that shall be invoked to generate random
         *   client identifiers during dynamic client registration operations. This function
         *   enables customization of client identifier generation according to authorization
         *   server requirements and conventions.
         */
        idFactory,

        /*
         * features.registration.secretFactory
         *
         * description: Specifies a helper function that shall be invoked to generate random
         *   client secrets during dynamic client registration operations. This function
         *   enables customization of client secret generation according to authorization
         *   server security requirements and entropy specifications.
         */
        secretFactory,

        /*
         * features.registration.issueRegistrationAccessToken
         *
         * description: Specifies whether a registration access token shall be issued upon
         *   successful client registration. This configuration determines if clients receive
         *   tokens for subsequent registration management operations. Supported values include:
         *   - `true` - Registration access tokens shall be issued for all successful registrations
         *   - `false` - Registration access tokens shall not be issued
         *   - Function - A function that shall be invoked to dynamically determine token issuance
         *     based on request context and authorization server policy
         *
         * example: To determine if a registration access token should be issued dynamically.
         *
         * ```js
         * // @param ctx - koa request context
         * async issueRegistrationAccessToken(ctx) {
         *   return policyImplementation(ctx)
         * }
         * ```
         */
        issueRegistrationAccessToken: true,
      },

      /*
       * features.registrationManagement
       *
       * title: [RFC7592](https://www.rfc-editor.org/info/rfc7592/) - OAuth 2.0 Dynamic Client Registration Management Protocol
       *
       * description: Specifies whether Dynamic Client Registration Management capabilities shall be enabled.
       *   When enabled, the authorization server shall expose Update and Delete operations as defined in RFC 7592,
       *   allowing clients to modify or remove their registration entries using Registration Access Tokens
       *   for client lifecycle management operations.
       */
      registrationManagement: {
        enabled: false,

        /*
         * features.registrationManagement.rotateRegistrationAccessToken
         *
         * description: Specifies whether registration access token rotation shall be enabled as a security
         *   policy for client registration management operations. When token rotation is active, the
         *   authorization server shall discard the current Registration Access Token upon successful
         *   update operations and issue a new token, returning it to the client with the Registration
         *   Update Response.
         *
         *   Supported values include:
         *   - `false` - Registration access tokens shall not be rotated and remain valid after use
         *   - `true` - Registration access tokens shall be rotated when used for management operations
         *   - Function - A function that shall be invoked to dynamically determine whether rotation
         *     should occur based on request context and authorization server policy
         *
         * example: Dynamic token rotation policy implementation.
         *
         * ```js
         * {
         *   features: {
         *     registrationManagement: {
         *       enabled: true,
         *       async rotateRegistrationAccessToken(ctx) {
         *         // return tokenRecentlyRotated(ctx.oidc.entities.RegistrationAccessToken);
         *         // or
         *         // return customClientBasedPolicy(ctx.oidc.entities.Client);
         *       }
         *     }
         *   }
         * }
         * ```
         */
        rotateRegistrationAccessToken: true,
      },

      /*
       * features.richAuthorizationRequests
       *
       * title: [RFC9396](https://www.rfc-editor.org/info/rfc9396/) - OAuth 2.0 Rich Authorization Requests
       *
       * description: Specifies whether Rich Authorization Request capabilities shall be enabled.
       *   When enabled, the authorization server shall support the `authorization_details` parameter
       *   at the authorization and token endpoints to enable issuing Access Tokens with fine-grained
       *   authorization data and enhanced authorization scope control.
       *
       *   This provider profile requires `features.resourceIndicators` and supports authorization
       *   requests whose response type contains `code` but not `token`. Deployments handling sensitive
       *   authorization details SHOULD use JAR or PAR, sanitize all consent presentation, compare
       *   string values exactly without Unicode normalization, and disclose details to clients and
       *   Resource Servers only as required by policy.
       */
      richAuthorizationRequests: {
        enabled: false,
        /*
         * features.richAuthorizationRequests.types
         *
         * description: Specifies the authorization details type identifiers that shall be supported
         *   by the authorization server. Each type identifier MUST have an associated validation
         *   function that defines the required structure and constraints for authorization details
         *   of that specific type according to authorization server policy. The validation function
         *   is responsible for rejecting unknown fields as well as missing or invalid type-specific
         *   fields with `errors.InvalidAuthorizationDetails`.
         *
         * example: Authorization details type validation for tax data access.
         *
         * ```js
         * import { z } from 'zod'
         *
         * const TaxData = z
         *   .object({
         *     duration_of_access: z.number().int().positive(),
         *     locations: z
         *       .array(
         *         z.literal('https://taxservice.govehub.no.example.com'),
         *       )
         *       .length(1),
         *     actions: z
         *       .array(z.literal('read_tax_declaration'))
         *       .length(1),
         *     periods: z
         *       .array(
         *         z.coerce
         *           .number()
         *           .max(new Date().getFullYear() - 1)
         *           .min(1997),
         *       )
         *       .min(1),
         *     tax_payer_id: z.string().min(1),
         *   })
         *   .strict()
         *
         * const configuration = {
         *   features: {
         *     richAuthorizationRequests: {
         *       enabled: true,
         *       // ...
         *       types: {
         *         tax_data: {
         *           validate(ctx, detail, client) {
         *             const { success: valid, error } =
         *               TaxData.safeParse(detail)
         *             if (!valid) {
         *               throw new InvalidAuthorizationDetails()
         *             }
         *           },
         *         },
         *       },
         *     },
         *   },
         * }
         * ```
         */
        types: {},
        /*
         * features.richAuthorizationRequests.authorizationDetailsForGrantSource
         *
         * description: Specifies a helper function that shall be invoked before an AuthorizationCode
         *   or DeviceCode grant source is persisted when Rich Authorization Request details were
         *   requested or granted. The function shall apply authorization server policy to the
         *   requested and granted details and return the authorization details to store in the grant
         *   source, or undefined. An empty array is treated as undefined.
         */
        authorizationDetailsForGrantSource(ctx, source) {
          // decision points:
          // - ctx.oidc.client
          // - ctx.oidc.resourceServers
          // - ctx.oidc.params.authorization_details (unparsed authorization_details from the request)
          // - ctx.oidc.grant.rar (authorization_details granted during the interaction)
          // - source (the AuthorizationCode or DeviceCode about to be persisted)
          mustChange('features.richAuthorizationRequests.authorizationDetailsForGrantSource', 'apply authorization server policy to RAR details stored in grant sources');
          throw new Error(
            'features.richAuthorizationRequests.authorizationDetailsForGrantSource not implemented',
          );
        },
        /*
         * features.richAuthorizationRequests.authorizationDetailsForAccessToken
         *
         * description: Specifies a helper function that shall be invoked before an AccessToken or
         *   ClientCredentials token is persisted whenever Rich Authorization Request details were
         *   requested or inherited from the grant source. The function shall perform type-specific
         *   grant comparison, client policy enforcement, resource-specific filtering, and any
         *   response enrichment. It shall return the exact authorization details assigned to the
         *   access token and returned from the token endpoint, or undefined. An empty array is treated
         *   as undefined. `source` is the exchanged grant source, or undefined for client credentials;
         *   `grantType` is the exact token request `grant_type` value, including full URN values. To
         *   reject client-provided authorization details, throw `errors.InvalidAuthorizationDetails`.
         */
        authorizationDetailsForAccessToken(ctx, token, source, grantType) {
          // decision points:
          // - ctx.oidc.client
          // - token (the AccessToken or ClientCredentials instance about to be persisted)
          // - token.resourceServer
          // - source (the exchanged grant source, or undefined for client_credentials)
          // - grantType (the exact grant_type parameter value)
          // - ctx.oidc.params.authorization_details (unparsed authorization_details from the token request)
          // - ctx.oidc.grant.rar (authorization_details granted)
          mustChange('features.richAuthorizationRequests.authorizationDetailsForAccessToken', 'apply authorization server policy to RAR details assigned to access tokens');
          throw new Error(
            'features.richAuthorizationRequests.authorizationDetailsForAccessToken not implemented',
          );
        },
        /*
         * features.richAuthorizationRequests.authorizationDetailsForIntrospection
         *
         * description: Specifies a helper function that shall be invoked when a token containing
         *   Rich Authorization Request details is introspected. It shall apply authorization server
         *   policy for the requesting party and return the authorization details to include as the
         *   top-level `authorization_details` introspection response member, or undefined. An empty
         *   array is treated as undefined.
         */
        authorizationDetailsForIntrospection(ctx, token) {
          // decision points:
          // - ctx.oidc.client
          // - token.kind
          // - token.rar
          mustChange('features.richAuthorizationRequests.authorizationDetailsForIntrospection', 'apply authorization server policy to RAR details returned from introspection');
          throw new Error(
            'features.richAuthorizationRequests.authorizationDetailsForIntrospection not implemented',
          );
        },
      },

      /*
       * features.resourceIndicators
       *
       * @important
       *
       * title: [RFC8707](https://www.rfc-editor.org/info/rfc8707/) - Resource Indicators for OAuth 2.0
       *
       * description: Specifies whether Resource Indicator capabilities shall be enabled. When
       *   enabled, the authorization server shall support the `resource` parameter at the
       *   authorization and token endpoints to enable issuing Access Tokens for specific
       *   Resource Servers (APIs) with enhanced audience control and scope management.
       *
       * The authorization server implements the following resource indicator processing rules:
       * - Multiple resource parameters may be present during Authorization Code Flow,
       * Device Authorization Grant, and Backchannel Authentication Requests,
       * but only a single audience for an Access Token is permitted.
       * - Authorization and Authentication Requests that result in an Access Token being issued by the
       * Authorization Endpoint MUST only contain a single resource (or one MUST be resolved using the
       * `defaultResource` helper).
       * - Client Credentials grant MUST only contain a single resource parameter.
       * - During Authorization Code / Refresh Token / Device Code / Backchannel Authentication Request
       * exchanges, if the exchanged code/token does not include the `'openid'` scope and only has a single
       * resource then the resource parameter may be omitted - an Access Token for the single resource is
       * returned.
       * - During Authorization Code / Refresh Token / Device Code / Backchannel Authentication Request
       * exchanges, if the exchanged code/token does not include the `'openid'` scope and has multiple
       * resources then the resource parameter MUST be provided (or one MUST be resolved using the
       * `defaultResource` helper).
       * An Access Token for the provided/resolved resource is returned.
       * - (with userinfo endpoint enabled and useGrantedResource helper returning falsy)
       * During Authorization Code / Refresh Token / Device Code
       * exchanges, if the exchanged code/token includes the `'openid'` scope and no resource
       * parameter is present - an Access Token for the UserInfo Endpoint is returned.
       * - (with userinfo endpoint enabled and useGrantedResource helper returning truthy)
       * During Authorization Code / Refresh Token / Device Code
       * exchanges, even if the exchanged code/token includes the `'openid'` scope and only has a single
       * resource then the resource parameter may be omitted - an Access Token for the single resource
       * is returned.
       * - (with userinfo endpoint disabled) During Authorization Code / Refresh Token / Device Code
       * exchanges, if the exchanged code/token includes the `'openid'` scope and only has a single
       * resource then the resource parameter may be omitted - an Access Token for the single resource
       * is returned.
       * - Issued Access Tokens shall always only contain scopes that are defined on the respective Resource
       * Server (returned from `features.resourceIndicators.getResourceServerInfo`).
       */
      resourceIndicators: {
        enabled: true,

        /*
         * features.resourceIndicators.defaultResource
         *
         * description: Specifies a helper function that shall be invoked to determine the default
         *   resource indicator for a request when none is provided by the client during the
         *   authorization request or when multiple resources are provided/resolved and only a
         *   single one is required during an Access Token Request. This function enables
         *   authorization server policy-based resource selection according to deployment requirements.
         *
         *   `oneOf`, when present, contains the candidate resource indicators. Leaving that array
         *   unresolved causes a request that requires one target to fail with `invalid_target`.
         */
        defaultResource,

        /*
         * features.resourceIndicators.useGrantedResource
         *
         * description: Specifies a helper function that shall be invoked to determine whether
         *   an already granted resource indicator should be used without being explicitly
         *   requested by the client during the Token Endpoint request. This function enables
         *   flexible resource selection policies for token issuance operations.
         *
         *   `true` permits the already granted resource to be selected when the request omits
         *   `resource`; `false` does not.
         *
         * recommendation: Use `return true` when it's allowed for a client to skip providing the "resource"
         *                 parameter at the Token Endpoint.
         * recommendation: Use `return false` (default) when it's required for a client to explicitly
         *                 provide a "resource" parameter at the Token Endpoint or when other indication
         *                 dictates an Access Token for the UserInfo Endpoint should be returned.
         */
        useGrantedResource,

        /*
         * features.resourceIndicators.getResourceServerInfo
         *
         * description: Specifies a helper function that shall be invoked to load information about
         *   a Resource Server (API) and determine whether the client is authorized to request
         *   scopes for that particular resource. This function enables resource-specific scope
         *   validation and Access Token configuration according to authorization server policy.
         *
         *   A returned `accessTokenTTL` must be a positive safe integer number of seconds.
         *   Fractional, non-finite, non-positive, and unsafe integer values are rejected.
         *
         *   Reject unauthorized resource indicators with `errors.InvalidTarget`.
         *
         * recommendation: Only allow client's pre-registered resource values. To pre-register these
         *   you shall use the `extraClientMetadata` configuration option to define a custom metadata
         *   and use that to implement your policy using this function.
         *
         * example: Resource Server Definition.
         *
         * ```js
         * {
         *   // REQUIRED
         *   // available scope values (space-delimited string)
         *   scope: string,
         *
         *   // OPTIONAL
         *   // "aud" (Audience) value to use
         *   // Default is the resource indicator value will be used as token audience
         *   audience?: string,
         *
         *   // OPTIONAL
         *   // Issued Token TTL as a positive safe integer number of seconds
         *   // Default is - see `ttl` configuration
         *   accessTokenTTL?: number,
         *
         *   // Issued Token Format
         *   // Default is - opaque
         *   accessTokenFormat?: 'opaque' | 'jwt',
         *
         *   // JWT Access Token Format (when accessTokenFormat is 'jwt')
         *   // Default is `{ sign: { alg: 'RS256' }, encrypt: false }`
         *   // Tokens may be signed, signed and then encrypted, or just encrypted JWTs.
         *   jwt?: {
         *     // Tokens will be signed
         *     sign?:
         *      | {
         *          alg?: string, // 'PS256' | 'PS384' | 'PS512' | 'ES256' | 'ES384' | 'ES512' | 'Ed25519' | 'RS256' | 'RS384' | 'RS512' | 'EdDSA' | 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87'
         *          kid?: string, // OPTIONAL `kid` to aid in signing key selection
         *        }
         *      | {
         *          alg: string, // 'HS256' | 'HS384' | 'HS512'
         *          key: CryptoKey | KeyObject | Buffer, // shared symmetric secret to sign the JWT token with
         *          kid?: string, // OPTIONAL `kid` JOSE Header Parameter to put in the token's JWS Header
         *        },
         *     // Tokens will be encrypted
         *     encrypt?: {
         *       alg: string, // 'dir' | 'RSA-OAEP' | 'RSA-OAEP-256' | 'RSA-OAEP-384' | 'RSA-OAEP-512' | 'ECDH-ES' | 'ECDH-ES+A128KW' | 'ECDH-ES+A192KW' | 'ECDH-ES+A256KW' | 'A128KW' | 'A192KW' | 'A256KW' | 'A128GCMKW' | 'A192GCMKW' | 'A256GCMKW'
         *       enc: string, // 'A128CBC-HS256' | 'A128GCM' | 'A192CBC-HS384' | 'A192GCM' | 'A256CBC-HS512' | 'A256GCM'
         *       key: CryptoKey | KeyObject | Buffer, // public key or shared symmetric secret to encrypt the JWT token with
         *       kid?: string, // OPTIONAL `kid` JOSE Header Parameter to put in the token's JWE Header
         *     }
         *   }
         * }
         * ```
         *
         * example: Resource Server (API) with two scopes, an expected audience value, an Access Token TTL and a JWT Access Token Format.
         *
         * ```js
         * {
         *   scope: 'api:read api:write',
         *   audience: 'resource-server-audience-value',
         *   accessTokenTTL: 2 * 60 * 60, // 2 hours
         *   accessTokenFormat: 'jwt',
         *   jwt: {
         *     sign: { alg: 'ES256' },
         *   },
         * }
         * ```
         *
         * example: Resource Server (API) with two scopes and a symmetrically encrypted JWT Access Token Format.
         *
         * ```js
         * {
         *   scope: 'api:read api:write',
         *   accessTokenFormat: 'jwt',
         *   jwt: {
         *     sign: false,
         *     encrypt: {
         *       alg: 'dir',
         *       enc: 'A128CBC-HS256',
         *       key: Buffer.from('f40dd9591646bebcb9c32aed02f5e610c2d15e1d38cde0c1fe14a55cf6bfe2d9', 'hex')
         *     },
         *   }
         * }
         * ```
         */
        getResourceServerInfo,
      },

      /*
       * features.requestObjects
       *
       * title: [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0-errata2.html#RequestObject) and [RFC9101](https://www.rfc-editor.org/info/rfc9101/#name-passing-a-request-object-by) - Passing a Request Object by Value (JAR)
       *
       * description: Specifies whether Request Object capabilities shall be enabled. When enabled,
       *   the authorization server shall support the use and validation of the `request` parameter
       *   for conveying authorization request parameters as JSON Web Tokens, providing enhanced
       *   security and integrity protection for authorization requests.
       */
      requestObjects: {
        enabled: false,

        /*
         * features.requestObjects.requireSignedRequestObject
         *
         * description: Specifies whether the use of signed request objects shall be mandatory for
         *   all authorization requests as an authorization server security policy. When enabled,
         *   the authorization server shall reject authorization requests that do not include a
         *   signed Request Object JWT.
         */
        requireSignedRequestObject: false,

        /*
         * features.requestObjects.assertJwtClaimsAndHeader
         *
         * description: Specifies a helper function that shall be invoked to perform additional
         *   validation of the Request Object JWT Claims Set and Header beyond the standard
         *   JAR specification requirements. This function enables enforcement of deployment-specific
         *   policies, security constraints, or extended validation logic according to authorization
         *   server requirements.
         */
        assertJwtClaimsAndHeader,
      },

      /*
       * features.rpMetadataChoices
       *
       * title: [OIDC Relying Party Metadata Choices 1.0](https://openid.net/specs/openid-connect-rp-metadata-choices-1_0-final.html)
       *
       * description: Specifies whether Relying Party Metadata Choices capabilities shall be enabled.
       *   When enabled, the authorization server shall support the following multi-valued input
       *   parameters metadata from the Relying Party Metadata Choices draft, provided that their
       *   underlying feature is also enabled:
       *
       * - subject_types_supported
       * - id_token_signing_alg_values_supported
       * - id_token_encryption_alg_values_supported
       * - id_token_encryption_enc_values_supported
       * - userinfo_signing_alg_values_supported
       * - userinfo_encryption_alg_values_supported
       * - userinfo_encryption_enc_values_supported
       * - request_object_signing_alg_values_supported
       * - request_object_encryption_alg_values_supported
       * - request_object_encryption_enc_values_supported
       * - token_endpoint_auth_methods_supported
       * - token_endpoint_auth_signing_alg_values_supported
       * - introspection_signing_alg_values_supported
       * - introspection_encryption_alg_values_supported
       * - introspection_encryption_enc_values_supported
       * - authorization_signing_alg_values_supported
       * - authorization_encryption_alg_values_supported
       * - authorization_encryption_enc_values_supported
       * - backchannel_authentication_request_signing_alg_values_supported
       */
      rpMetadataChoices: { enabled: false },

      /*
       * features.revocation
       *
       * title: [RFC7009](https://www.rfc-editor.org/info/rfc7009/) - OAuth 2.0 Token Revocation
       *
       * description: Specifies whether Token Revocation capabilities shall be enabled. When enabled,
       *   the authorization server shall expose a token revocation endpoint that allows authorized
       *   clients to notify the authorization server that a particular token
       *   is no longer needed. This feature supports revocation of the following token types:
       *   - Opaque access tokens
       *   - Refresh tokens
       *
       */
      revocation: {
        enabled: false,

        /*
         * features.revocation.allowedPolicy
         *
         * description: Specifies a helper function that shall be invoked to determine whether
         *   the requesting client or resource server is authorized to revoke the specified token.
         *   This function enables enforcement of fine-grained access control policies for token
         *   revocation operations according to authorization server security requirements.
         *
         *   `true` permits revocation; `false` leaves the token unchanged and returns the normal
         *   revocation response. By default, a client may revoke its own tokens; a mismatched
         *   public client is denied without an error and a mismatched confidential client is
         *   rejected.
         */
        allowedPolicy: revocationAllowedPolicy,
      },

      /*
       * features.userinfo
       *
       * title: [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0-errata2.html#UserInfo) - UserInfo Endpoint
       *
       * description: Specifies whether the UserInfo Endpoint shall be enabled. When enabled,
       *   the authorization server shall expose a UserInfo endpoint that returns claims about
       *   the authenticated end-user. Access to this endpoint requires an opaque Access Token
       *   with at least `openid` scope that does not have a Resource Server audience.
       */
      userinfo: { enabled: true },

      /*
       * features.jwtUserinfo
       *
       * title: [OIDC Core 1.0](https://openid.net/specs/openid-connect-core-1_0-errata2.html#UserInfo) - JWT UserInfo Endpoint Responses
       *
       * description: Specifies whether JWT-formatted UserInfo endpoint responses shall be enabled.
       *   When enabled, the authorization server shall support returning UserInfo responses as
       *   signed and/or encrypted JSON Web Tokens, providing enhanced security and integrity
       *   protection for end-user claims transmission. This feature shall also enable the
       *   relevant client metadata parameters for configuring JWT signing and/or encryption
       *   algorithms according to client requirements.
       */
      jwtUserinfo: { enabled: false },

      /*
       * features.webMessageResponseMode
       *
       * title: [draft-sakimura-oauth-wmrm-01](https://tools.ietf.org/html/draft-sakimura-oauth-wmrm-01) - OAuth 2.0 Web Message Response Mode
       *
       * description: Specifies whether Web Message Response Mode capabilities shall be enabled.
       *   When enabled, the authorization server shall support the `web_message` response mode
       *   for returning authorization responses via HTML5 Web Messaging. The implementation
       *   shall support only Simple Mode operation; authorization requests containing Relay Mode
       *   parameters will be rejected.
       *
       * recommendation: Although a general advice to use a `helmet` (e.g. for [express](https://www.npmjs.com/package/helmet),
       * [koa](https://www.npmjs.com/package/koa-helmet)) it is especially advised for your interaction
       * views routes if Web Message Response Mode is enabled in your deployment. You will have to experiment
       * with removal of the Cross-Origin-Embedder-Policy and Cross-Origin-Opener-Policy headers at various
       * endpoints throughout the authorization request end-user journey to finalize this feature.
       */
      webMessageResponseMode: { enabled: false, ack: undefined },

      /*
       * features.externalSigningSupport
       *
       * title: External Signing Support
       *
       * description: Specifies whether external signing capabilities shall be enabled. When enabled,
       *   the authorization server shall support the use of `ExternalSigningKey` class instances
       *   in place of private JWK entries within the `jwks.keys` configuration array. This feature
       *   enables Digital Signature Algorithm operations (such as PS256, ES256, or other supported
       *   algorithms) to be performed by external cryptographic services, including Key Management
       *   Services (KMS) and Hardware Security Modules (HSM), providing enhanced security for
       *   private key material through externalized signing operations.
       *
       * see: [KMS integration with AWS Key Management Service](https://github.com/panva/node-oidc-provider/discussions/1316)
       */
      externalSigningSupport: { enabled: false, ack: undefined },

      /*
       * features.openid4vci
       *
       * title: [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html)
       *
       * description: Specifies whether OpenID4VCI core capabilities shall be enabled. When enabled,
       *   the authorization server shall expose the Credential Issuer Metadata, Credential
       *   Endpoint, and Nonce Endpoint routes, and perform protocol validation for issuance
       *   requests. Supported proof types are `jwt` and `attestation`.
       *   The `attestation` proof type relies on Key Attestation JWTs
       *   signed by a Wallet Provider; use `getKeyAttestationSignaturePublicKey`
       *   to resolve the attester's public key.
       *
       *   Credential Offer is an application-level concern outside the scope of the
       *   framework. The Issuer constructs the Credential Offer JSON object (containing
       *   `credential_issuer`, `credential_configuration_ids`, and `grants`) and delivers it to
       *   the Wallet via a custom URL scheme redirect (same-device) or QR code (cross-device).
       *   The `issuer_state` authorization parameter, included in the offer's
       *   `grants.authorization_code` object and sent back by the Wallet in the authorization
       *   request, should be registered via `extraParams` with a validator callback. Once
       *   registered, it becomes available in `ctx.oidc.params` and is included in the
       *   interaction session details automatically. The Wallet's `credential_offer_endpoint`
       *   client metadata can be supported via `extraClientMetadata` if needed.
       *   The `metadata` configuration property below can be used to add any additional
       *   Credential Issuer Metadata members.
       *
       *   Access to the Credential Endpoint requires an Access Token issued through a
       *   user-facing authorization grant (e.g. Authorization Code). The token MUST use the
       *   `opaque` format and its audience MUST equal the value returned by the
       *   `credentialEndpointExpectedAudience` helper. Deployments shall use the
       *   `features.resourceIndicators` mechanism to configure that same value as a resource
       *   indicator. Use the `defaultResource` helper to detect credential-requesting
       *   authorization requests and return it as the resource so that the client needs not to
       *   use the `resource` parameter. Use the `useGrantedResource` helper to return `true` so
       *   that the issued Access Token targets the Credential Endpoint rather than the UserInfo
       *   Endpoint.
       *
       * example: Configuring resourceIndicators for the Credential Endpoint.
       *
       * ```js
       * {
       *   features: {
       *     resourceIndicators: {
       *       defaultResource(ctx) {
       *         // detect a credential-requesting authorization request
       *         // and return the credential endpoint URL as the default resource
       *         return ctx.oidc.urlFor('credential');
       *       },
       *       useGrantedResource() {
       *         // skip issuing an Access Token for the UserInfo Endpoint,
       *         // use the granted resource instead
       *         return true;
       *       },
       *       getResourceServerInfo(ctx, resourceIndicator) {
       *         if (resourceIndicator === ctx.oidc.urlFor('credential')) {
       *           return {
       *             scope: 'credential_scope',
       *             // accessTokenFormat is 'opaque' by default
       *           };
       *         }
       *
       *         throw new errors.InvalidTarget();
       *       },
       *     },
       *   },
       * }
       * ```
       */
      openid4vci: {
        enabled: false,
        ack: undefined,

        /**
         * features.openid4vci.nonceSecret
         *
         * description: Specifies the cryptographic secret used to generate and validate
         *   OpenID4VCI `c_nonce` challenges exposed by the nonce endpoint.
         *   This value MUST be a 32-byte Buffer instance.
         *   `c_nonce` values are derived from this secret rather than stored; the same value MUST be
         *   configured on all instances of a deployment and kept stable across restarts.
         * @nodefault
         */
        nonceSecret: undefined,

        /*
         * features.openid4vci.preAuthorizedCodeGrant
         *
         * description: Specifies whether the OpenID4VCI Pre-Authorized Code Flow shall be
         *   enabled. When enabled, the authorization server shall accept
         *   `urn:ietf:params:oauth:grant-type:pre-authorized_code` grant type exchanges at
         *   the token endpoint. Clients using this grant type must have it registered in
         *   their `grant_types` client metadata.
         *
         *   Pre-authorized codes represent issuance authorization obtained through means
         *   outside of the protocol exchanges defined by this framework. Creating them,
         *   together with their underlying Grant, is an application-level concern, as is
         *   delivering them to the Wallet inside a Credential Offer.
         *
         *   Pre-authorized codes are single-use. An optional Transaction Code (`txCode`
         *   property, a string) may be attached to a pre-authorized code, in which case the
         *   Wallet-provided `tx_code` parameter presence is validated before the code is
         *   consumed and its value is then compared in constant time, a failed comparison
         *   revokes the pre-authorized code and its underlying Grant.
         *
         *   No ID Token is issued as part of this grant type's token exchange.
         *
         * example: Minting a pre-authorized code.
         *
         * ```js
         * const grant = new provider.Grant({
         *   accountId,
         *   clientId,
         * });
         * grant.addResourceScope(resource, 'credential_scope');
         * const grantId = await grant.save();
         *
         * const code = new provider.PreAuthorizedCode({
         *   accountId,
         *   clientId,
         *   grantId,
         *   resource,
         *   scope: 'credential_scope',
         *   txCode: '493536', // optional
         * });
         *
         * // deliver as grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code']
         * // in a Credential Offer
         * const preAuthorizedCode = await code.save();
         * ```
         */
        preAuthorizedCodeGrant: false,

        /*
         * features.openid4vci.credentialRequestEncryption
         *
         * description: Configures [Credential Request encryption](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-12.2.4).
         *   Requires `features.encryption.enabled`. Set to `true` to support optional encryption,
         *   `{ required: true }` to require encryption, or `false` to disable it. Algorithms are
         *   configured through `enabledJWA.credentialEncryptionAlgValues` and
         *   `enabledJWA.credentialEncryptionEncValues`. Public keys are derived from the
         *   provider's `jwks` entries with an explicit enabled `alg`.
         *
         * example: Requiring encrypted Credential Requests.
         *
         * ```js
         * {
         *   required: true,
         * }
         * ```
         */
        credentialRequestEncryption: false,

        /*
         * features.openid4vci.credentialResponseEncryption
         *
         * description: Configures [Credential Response encryption](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0-final.html#section-12.2.4).
         *   Requires `features.encryption.enabled` and
         *   `credentialRequestEncryption`. Set to `true` to support optional encryption,
         *   `{ required: true }` to require encryption, or `false` to disable it.
         *   Algorithms are configured through `enabledJWA.credentialEncryptionAlgValues` and
         *   `enabledJWA.credentialEncryptionEncValues`. Requests asking for response encryption
         *   must themselves be encrypted.
         *
         * example: Requiring encrypted Credential Responses.
         *
         * ```js
         * {
         *   required: true,
         * }
         * ```
         */
        credentialResponseEncryption: false,

        /*
         * features.openid4vci.metadata
         *
         * description: Free-form object with additional top-level members to be merged
         *   into the Credential Issuer Metadata response.
         */
        metadata: {},

        /*
         * features.openid4vci.credentialConfigurationsSupported
         *
         * description: Specifies static Credential Issuer metadata values for
         *   `credential_configurations_supported`.
         *
         * example: Defining credential configurations.
         *
         * ```js
         * {
         *   credentialConfigurationsSupported: {
         *     ['org.iso.18013.5.1.mDL']: {
         *       format: 'mso_mdoc',
         *       doctype: 'org.iso.18013.5.1.mDL',
         *       scope: 'mdl_scope',
         *       cryptographic_binding_methods_supported: ['jwk'],
         *       proof_types_supported: {
         *         jwt: {
         *           proof_signing_alg_values_supported: ['ES256'],
         *           key_attestations_required: {
         *             key_storage: ['iso_18045_high', 'iso_18045_moderate'],
         *             user_authentication: ['iso_18045_moderate'],
         *           },
         *         },
         *       },
         *     },
         *     ['org.iso.18013.5.1.mDL.attestation']: {
         *       format: 'mso_mdoc',
         *       doctype: 'org.iso.18013.5.1.mDL',
         *       scope: 'mdl_scope',
         *       cryptographic_binding_methods_supported: ['jwk'],
         *       proof_types_supported: {
         *         attestation: {
         *           proof_signing_alg_values_supported: ['ES256'],
         *           key_attestations_required: {
         *             key_storage: ['iso_18045_high', 'iso_18045_moderate'],
         *             user_authentication: ['iso_18045_moderate'],
         *           },
         *         },
         *       },
         *     },
         *     SD_JWT_VC_example_in_OpenID4VCI: {
         *       format: 'dc+sd-jwt',
         *       vct: 'SD_JWT_VC_example_in_OpenID4VCI',
         *       scope: 'mdl_scope',
         *     },
         *   },
         * }
         * ```
         */
        credentialConfigurationsSupported: {},

        /*
         * features.openid4vci.credentialEndpointExpectedAudience
         *
         * description: Specifies a helper function that shall be invoked to resolve the value
         *   the Access Token's `aud` claim must equal in order to access the Credential
         *   Endpoint. It shall return a non-empty string.
         *
         *   The default derives the Credential Endpoint URL from the incoming request, which
         *   only resolves consistently when the Credential Endpoint and the Token Endpoint are
         *   served on the same host. Deployments serving the Credential Endpoint on another
         *   host, such as a mutual-TLS host, shall return a fixed absolute URL from this helper.
         *
         *   Whatever this helper returns MUST equal the resource indicator the Access Token was
         *   issued for; this helper and the `features.resourceIndicators` configuration are two
         *   halves of the same contract. Note that OpenID4VCI recommends the Credential Issuer
         *   Identifier (`ctx.oidc.issuer`) as the `resource` parameter value, which is another
         *   value that does not vary with the host serving the request.
         */
        credentialEndpointExpectedAudience: openid4vciCredentialEndpointExpectedAudience,

        /*
         * features.openid4vci.credentialConfigurationPolicy
         *
         * description: Specifies a helper function that shall be invoked at runtime to
         *   decide whether a specific credential configuration is currently issuable for
         *   the current request context.
         *
         * example: Allowing issuance only for a specific client and granted scope.
         *
         * ```js
         * {
         *   async credentialConfigurationPolicy(ctx, {
         *     credentialConfigurationId,
         *     credentialConfiguration,
         *     client,
         *     account,
         *     grant,
         *     accessToken,
         *   }) {
         *     return client.clientId === 'wallet-app'
         *       && accessToken.scopes.has('mdl_scope');
         *   },
         * }
         * ```
         */
        credentialConfigurationPolicy: openid4vciCredentialConfigurationPolicy,

        /*
         * features.openid4vci.issueCredential
         *
         * description: Specifies a helper function that shall be invoked to perform actual
         *   credential issuance and return credential response payloads. By the time this
         *   function is called all proof signatures, algorithms, types, required claims
         *   (`iat`, `nonce`, `aud`), and `c_nonce` challenges have already been validated.
         *
         *   The returned object MUST contain a non-empty `credentials` array. The provider emits
         *   that array and the optional string `notification_id`; a missing or empty credentials
         *   array is a contract error.
         *
         *   When `proofs` is present, its contents depend on the proof type.
         *
         *   - `jwt` The value is the original array of compact JWS strings. If any JWT carries
         *     a `key_attestation` header, `proofs.key_attestations[i]` holds the verified
         *     attestation for `proofs.jwt[i]`, or `undefined` if that JWT omitted the header.
         *     When exactly one distinct attestation is present, `proofs.key_attestation` also
         *     holds that attestation. Each verified attestation contains the following fields.
         *     - `jwt` {string} The Key Attestation JWT compact serialization.
         *     - `attestedKeys` {Object[]} The `attested_keys` claim (array of JWK objects).
         *     - `payload` {Object} The full Key Attestation JWT payload, including optional
         *       claims such as `key_storage`, `user_authentication`, and `certification`.
         *
         *   - `attestation` The value is a pre-parsed object with:
         *     - `jwt` {string} The original Key Attestation JWT compact serialization.
         *     - `attestedKeys` {Object[]} The `attested_keys` claim (array of JWK objects).
         *     - `payload` {Object} The full Key Attestation JWT payload, including optional
         *       claims such as `key_storage`, `user_authentication`, and `certification`
         *       when present. If `key_attestations_required` is configured for the credential
         *       configuration, the required claims have been validated to contain at least one
         *       matching value before this function is called.
         *
         * example: Returning one credential in the response.
         *
         * ```js
         * {
         *   async issueCredential(ctx, {
         *     credentialConfigurationId,
         *     credentialConfiguration,
         *     body,
         *     proofs,
         *     client,
         *     account,
         *     grant,
         *     accessToken,
         *   }) {
         *     return {
         *       credentials: [
         *         { credential: '...serialized-credential...' },
         *       ],
         *     };
         *   },
         * }
         * ```
         */
        issueCredential: openid4vciIssueCredential,

        /**
         * features.openid4vci.getKeyAttestationSignaturePublicKey
         *
         * description: Specifies a helper function used to resolve the public key for verifying
         *   Key Attestation JWT (typ `key-attestation+jwt`) signatures in the `jwt` proof type's
         *   `key_attestation` header or the `attestation` proof type. At the point of invocation
         *   the JWT format and the type of the
         *   optional `iss` claim have been validated; no cryptographic or further claims
         *   verification has occurred yet. The `iss` argument is undefined when the attestation
         *   omits that claim; deployments can use the JOSE header's certificate or key identifier
         *   to resolve a trusted verification key instead.
         *
         *   An unsupported or invalid key causes the credential endpoint to respond with
         *   `invalid_proof`.
         *
         * example: Fetching attester public keys from the attester's hosted JWKS
         *
         * ```js
         * import * as jose from 'jose';
         *
         * const attesters = new Map(Object.entries({
         *   ['https://attester.example.com']: jose.createRemoteJWKSet(new URL('https://attester.example.com/jwks')),
         * }));
         *
         * function getKeyAttestationSignaturePublicKey(ctx, iss, header, client) {
         *   if (attesters.has(iss)) return attesters.get(iss)(header);
         *   throw new Error('unsupported key attestation issuer');
         * }
         * ```
         */
        getKeyAttestationSignaturePublicKey: openid4vciGetKeyAttestationSignaturePublicKey,
      },
    },

    /*
     * extraTokenClaims
     *
     * title: Additional Access Token Claims
     *
     * description: Specifies a helper function that shall be invoked to add additional claims
     *   to Access Tokens during the token issuance process. For opaque Access Tokens, the
     *   returned claims shall be stored in the authorization server storage under the `extra`
     *   property and shall be returned by the introspection endpoint as top-level claims.
     *   For JWT-formatted Access Tokens, the returned claims shall be included as top-level
     *   claims within the JWT payload. Claims returned by this function will not overwrite
     *   pre-existing top-level claims in the token.
     *
     * example: To add an arbitrary claim to an Access Token.
     *
     * ```js
     * {
     *   async extraTokenClaims(ctx, token) {
     *     return {
     *       ['urn:idp:example:foo']: 'bar',
     *     };
     *   }
     * }
     * ```
     */
    extraTokenClaims,

    formats: {
      /*
       * formats.bitsOfOpaqueRandomness
       *
       * description: Specifies the entropy configuration for opaque token generation. The value
       *   shall be an integer (or a function returning an integer) that determines the
       *   cryptographic strength of generated opaque tokens. The resulting opaque token length
       *   shall be calculated as `Math.ceil(i / Math.log2(n))` where `i` is the specified
       *   bit count and `n` is the number of symbols in the encoding alphabet (64 characters
       *   in the base64url character set used by this implementation).
       *
       * example: To have e.g. Refresh Tokens values longer than Access Tokens.
       *
       * ```js
       * function bitsOfOpaqueRandomness(ctx, token) {
       *   if (token.kind === 'RefreshToken') {
       *     return 384;
       *   }
       *
       *   return 256;
       * }
       * ```
       */
      bitsOfOpaqueRandomness: 256,

      /*
       * formats.customizers
       *
       * description: Specifies customizer functions that shall be invoked immediately before
       *   issuing structured Access Tokens to enable modification of token headers and payload
       *   claims according to authorization server policy. These functions shall be called
       *   during the token formatting process to apply deployment-specific customizations
       *   to the token structure before signing. Customize the supplied `jwt.header` and
       *   `jwt.payload` objects in place; a customizer's return value is ignored.
       *
       * example: To add additional headers and payload claims to a `jwt` format Access Token.
       *
       * ```js
       * {
       *   customizers: {
       *     async jwt(ctx, token, jwt) {
       *       jwt.header = { foo: 'bar' };
       *       jwt.payload.foo = 'bar';
       *     }
       *   }
       * }
       * ```
       */
      customizers: {
        jwt: undefined,
      },
    },

    /*
     * expiresWithSession
     *
     * title: Session-Bound Token Expiration
     *
     * description: Specifies a helper function that shall be invoked to determine whether
     *   authorization codes, device codes, or authorization-endpoint-returned opaque access
     *   tokens shall be bound to the end-user session. When session binding is enabled, this
     *   policy shall be applied to all opaque tokens issued from the authorization code, device
     *   code, or subsequent refresh token exchanges. When artifacts are session-bound, their
     *   originating session will be loaded by its unique identifier every time the artifacts
     *   are encountered. Session-bound artifacts shall be effectively revoked when the end-user
     *   logs out, providing automatic cleanup of token state upon session termination.
     *
     *   `true` binds the artifact to the current session; `false` leaves it usable after logout and
     *   marks the client authorization as persisting logout. The default returns `false` only when
     *   the source includes the `offline_access` scope.
     */
    expiresWithSession,

    /*
     * issueRefreshToken
     *
     * title: Refresh Token Issuance Policy
     *
     * description: Specifies a helper function that shall be invoked to determine whether
     *   a refresh token shall be issued during token endpoint operations. This function
     *   enables policy-based control over refresh token issuance according to authorization
     *   server requirements, client capabilities, and granted scope values.
     *
     *   `true` issues a refresh token and `false` does not. The default requires both the
     *   `refresh_token` grant type and the `offline_access` scope.
     *
     * example: To always issue a refresh token (cont.)
     *
     * (cont.) if a client has the grant allowed and scope includes offline_access or the client is a
     * public web client doing code flow. Configure `issueRefreshToken` like so
     *
     * ```js
     * async issueRefreshToken(ctx, client, code) {
     *   if (!client.grantTypeAllowed('refresh_token')) {
     *     return false;
     *   }
     *
     *   return code.scopes.has('offline_access') || (client.applicationType === 'web' && client.clientAuthMethod === 'none');
     * }
     * ```
     */
    issueRefreshToken,

    /*
     * jwks
     *
     * @important
     *
     * title: JSON Web Key Set (JWKS)
     *
     * description: Specifies the JSON Web Key Set that shall be used by the authorization server
     *   for cryptographic signing and decryption operations. The key set MUST be provided in
     *   [JWK Set format](https://www.rfc-editor.org/info/rfc7517/#section-5) as defined in
     *   RFC 7517. All keys within the set MUST be private keys. The `key_ops` member is
     *   not supported and must be omitted.
     *
     * Supported key types include:
     *
     * - RSA
     * - OKP (Ed25519 and X25519 subtypes)
     * - EC (P-256, P-384, and P-521 curves)
     *
     * recommendation: Be sure to follow best practices for distributing private keying material and secrets
     * for your respective target deployment environment.
     *
     * recommendation: The following action order is recommended when rotating signing keys on a distributed
     * deployment with rolling reloads in place.
     *
     * 1. push new keys at the very end of the "keys" array in your JWKS, this means the keys will become
     *    available for verification should they be encountered but not yet used for signing
     * 2. reload all your processes
     * 3. move your new key to the very front of the "keys" array in your JWKS, this means the key will be
     *    used for signing after reload
     * 4. reload all your processes
     *
     * @nodefault
     *
     */
    jwks: undefined,

    /*
     * responseTypes
     *
     * title: Supported response_type Values
     *
     * description: Specifies the response_type values supported by this authorization server.
     *   In accordance with RFC 9700 (OAuth 2.0 Security Best Current Practice), the default
     *   configuration excludes response types that result in access tokens being issued directly
     *   by the authorization endpoint.
     *
     * example: Supported values list.
     *
     * These are values defined in [`OIDC Core 1.0`](https://openid.net/specs/openid-connect-core-1_0-errata2.html#Authentication)
     * and [OAuth 2.0 Multiple Response Type Encoding Practices](https://openid.net/specs/oauth-v2-multiple-response-types-1_0-final.html)
     * ```js
     * [
     *   'code',
     *   'id_token', 'id_token token',
     *   'code id_token', 'code token', 'code id_token token',
     *   'none',
     * ]
     * ```
     */
    responseTypes: ['code id_token', 'code', 'id_token', 'none'],

    /*
     * pkce
     *
     * @important
     *
     * title: [RFC7636](https://www.rfc-editor.org/info/rfc7636/) - Proof Key for Code Exchange (PKCE)
     *
     * description: Specifies the PKCE configuration, such as a policy check on the required use of PKCE.
     *
     * @nodefault
     */
    pkce: {
      /*
       * pkce.required
       *
       * description: Configures if and when the authorization server requires clients to use
       * `PKCE`. This helper is called whenever an authorization request lacks the code_challenge
       * parameter. `false` allows the request to continue without PKCE, while `true` rejects it.
       */
      required: pkceRequired,
    },

    /*
     * routes
     *
     * title: Endpoint URL Paths
     *
     * description: Defines the URL path mappings for authorization server endpoints.
     *   All route values are relative and shall begin with a forward slash ("/") character.
     */
    routes: {
      authorization: '/auth',
      backchannel_authentication: '/backchannel',
      code_verification: '/device',
      challenge: '/challenge',
      device_authorization: '/device/auth',
      end_session: '/session/end',
      introspection: '/token/introspection',
      jwks: '/jwks',
      pushed_authorization_request: '/request',
      registration: '/reg',
      revocation: '/token/revocation',
      token: '/token',
      userinfo: '/me',
      credential: '/credential',
    },

    /*
     * scopes
     *
     * title: Supported OAuth 2.0 Scope Values
     *
     * description: Specifies additional OAuth 2.0 scope values that this authorization server
     *   shall support and advertise in its discovery document. Resource Server-specific
     *   scopes shall be configured via the `features.resourceIndicators` mechanism.
     */
    scopes: ['openid', 'offline_access'],

    /*
     * subjectTypes
     *
     * title: Subject Identifier Types
     *
     * description: Specifies the array of Subject Identifier types that this authorization server
     *   shall support for end-user identification purposes. When only `pairwise` is supported,
     *   it shall become the default `subject_type` client metadata value. Supported identifier
     *   types shall include:
     *   - `public` - provides the same subject identifier value to all clients
     *   - `pairwise` - provides a unique subject identifier value per client to enhance privacy
     */
    subjectTypes: ['public'],

    /*
     * pairwiseIdentifier
     *
     * title: Pairwise Subject Identifier Generation
     *
     * description: Specifies a helper function that shall be invoked to generate pairwise subject
     *   identifier values for ID Tokens and UserInfo responses, as specified in OpenID Connect
     *   Core 1.0. This function enables privacy-preserving subject identifier generation that
     *   provides unique identifiers per client while maintaining consistent identification for
     *   the same end-user across requests to the same client.
     *
     *   The returned identifier MUST be a non-empty string that is stable for the same account and
     *   sector identifier while remaining unlinkable across sectors.
     *
     * recommendation: Implementations should employ memoization or caching mechanisms when
     *   this function may be invoked multiple times with identical arguments within a single request.
     */
    pairwiseIdentifier,

    /*
     * clientAuthMethods
     *
     * title: Supported Client Authentication Methods
     *
     * description: Specifies the client authentication methods that this authorization server
     *   shall support for authenticating clients at the token endpoint and other authenticated
     *   endpoints.
     *
     * example: Supported values list.
     *
     * ```js
     * [
     *   'none',
     *   'client_secret_basic', 'client_secret_post',
     *   'client_secret_jwt', 'private_key_jwt',
     *   'tls_client_auth', 'self_signed_tls_client_auth', // these methods are only available when features.mTLS is configured
     * ]
     * ```
     */
    clientAuthMethods: [
      'client_secret_basic',
      'client_secret_jwt',
      'client_secret_post',
      'private_key_jwt',
      'none',
    ],

    /*
     * ttl
     *
     * @important
     *
     * title: Artifact Expirations (TTL)
     *
     * description: Specifies the Time-To-Live (TTL) values that shall be applied to various
     *   artifacts within the authorization server. Every static value and every synchronous
     *   callback result MUST be a positive safe integer number of seconds
     *   (`Number.isSafeInteger(value) && value > 0`). Zero, negative, fractional, `NaN`,
     *   infinite, and unsafe integer values are rejected. TypeScript represents this contract
     *   as `number`, so these constraints are enforced when the Provider is constructed for
     *   static values and whenever a configured callback is evaluated for dynamic values.
     *
     * recommendation: Token TTL values should be set to the minimum duration necessary for
     *   the intended use case to minimize security exposure.
     *
     * recommendation: For refresh tokens requiring extended lifetimes, consider utilizing the
     *   `rotateRefreshToken` configuration option, which extends effective token lifetime through
     *   rotation rather than extended initial TTL values.
     *
     * example: To resolve a ttl on runtime for each new token.
     *
     * Configure `ttl` for a given token type with a function like so, this must return a value, not a
     * Promise.
     *
     * ```js
     * {
     *   ttl: {
     *     AccessToken(ctx, token, client) {
     *       // Return a positive safe integer number of seconds for the given token (second
     *       // argument). The associated client is passed as a third argument.
     *       // Tip: if the values are entirely client based memoize the results
     *       return resolveTTLfor(token, client);
     *     },
     *   },
     * }
     * ```
     */
    ttl: {
      AccessToken: AccessTokenTTL,
      AuthorizationCode: AuthorizationCodeTTL,
      BackchannelAuthenticationRequest: BackchannelAuthenticationRequestTTL,
      ClientCredentials: ClientCredentialsTTL,
      DeviceCode: DeviceCodeTTL,
      Grant: GrantTTL,
      IdToken: IdTokenTTL,
      Interaction: InteractionTTL,
      PreAuthorizedCode: PreAuthorizedCodeTTL,
      RefreshToken: RefreshTokenTTL,
      Session: SessionTTL,
    },

    /*
     * extraClientMetadata
     *
     * title: Custom Client Metadata Properties
     *
     * description: Specifies the configuration for custom client metadata properties that shall
     *   be supported by the authorization server for client registration and metadata validation purposes.
     *   This configuration enables extension of standard OAuth 2.0 and OpenID Connect client
     *   metadata with deployment-specific properties. Existing standards-defined properties are snakeCased on
     *   a Client instance (e.g. `client.redirectUris`), while new properties defined by this
     *   configuration shall be available with their names verbatim (e.g.
     *   `client['urn:example:client:my-property']`).
     * @nodefault
     */
    extraClientMetadata: {
      /*
       * extraClientMetadata.properties
       *
       * description: Specifies an array of property names that clients shall be allowed to have
       *   defined within their client metadata during registration and management operations.
       *   Each property name listed here extends the standard client metadata schema according
       *   to authorization server policy.
       */
      properties: [],
      /*
       * extraClientMetadata.validator
       *
       * description: Specifies a validator function that shall be executed in order once for every
       *   property defined in `extraClientMetadata.properties`, regardless of its value or presence
       *   in the client metadata passed during registration or update operations. The function MUST
       *   be synchronous; async validators and any returned thenable are rejected during
       *   runtime. To modify the current client metadata values (for the current key or any other)
       *   simply modify the passed in `metadata` argument within the validator function. `ctx` is
       *   provided for registration and update requests and is `undefined` for other Client
       *   construction paths.
       */
      validator: extraClientMetadataValidator,
    },

    /*
     * renderError
     *
     * title: Error Response Rendering
     *
     * description: Specifies a function that shall be invoked to present error responses to the
     *   User-Agent during authorization server operations. This function enables customization
     *   of error presentation according to deployment-specific user interface requirements.
     */
    renderError,

    /*
     * revokeGrantPolicy
     *
     * title: Grant Revocation Policy
     *
     * description: Specifies a helper function that shall be invoked to determine whether an
     *   underlying Grant entry shall be revoked in addition to the specific token or code being
     *   processed. This function enables enforcement of grant revocation policies according to
     *   authorization server security requirements. The function is invoked in the following
     *   contexts:
     * - RP-Initiated Logout
     * - Opaque Access Token Revocation
     * - Refresh Token Revocation
     * - Authorization Code re-use
     * - Device Code re-use
     * - Backchannel Authentication Request re-use
     * - Rotated Refresh Token re-use
     *
     *   The current route and token models are available from `ctx.oidc`. `true` destroys the
     *   underlying Grant after its related token artifacts are revoked and emits `grant.revoked`;
     *   `false` preserves the Grant. The default preserves the Grant only when revoking an
     *   AccessToken at the revocation endpoint.
     */
    revokeGrantPolicy,

    /*
     * sectorIdentifierUriValidate
     *
     * title: Sector Identifier URI Validation
     *
     * description: Specifies a function that shall be invoked to determine whether the
     *   sectorIdentifierUri of a client being loaded, registered, or updated should be fetched
     *   and its contents validated against the client metadata.
     */
    sectorIdentifierUriValidate,

    /*
     * interactions
     *
     * @important
     *
     * title: End-User Interaction Policy
     *
     * description: Specifies the configuration for interaction policy and end-user redirection
     *   that shall be applied to determine when user interaction
     *   is required during the authorization process. This configuration enables customization
     *   of authentication and consent flows according to deployment-specific requirements.
     *
     * @nodefault
     */
    interactions: {
      /*
       * interactions.policy
       *
       * description: Specifies the structure of Prompts and their associated checks that shall
       *   be applied during authorization request processing. The policy is formed by Prompt
       *   and Check class instances that define the conditions under which user interaction
       *   is required. The default policy implementation provides a fresh instance that can
       *   be customized, and the relevant classes are exported for configuration purposes.
       *   All checks belonging to a Prompt are evaluated concurrently. Checks within the same
       *   Prompt MUST NOT depend on evaluation order or on mutations performed by another check.
       *
       * example: default interaction policy description.
       *
       * The default interaction policy consists of two available prompts, login and consent
       *
       * - `login` does the following checks:
       *   - no_session - checks that there's an established session, an authenticated end-user
       *   - max_age - processes the max_age parameter (when the session's auth_time is too old it requires login)
       *   - id_token_hint - processes the id_token_hint parameter (when the end-user sub differs it requires login)
       *   - claims_id_token_sub_value - processes the claims parameter `sub` (when the `claims` parameter requested sub differs it requires login)
       *   - essential_acrs - processes the claims parameter `acr` (when the current acr is not amongst the `claims` parameter essential `acr.values` it requires login)
       *   - essential_acr - processes the claims parameter `acr` (when the current acr is not equal to the `claims` parameter essential `acr.value` it requires login)
       *
       * - `consent` does the following checks:
       *   - native_client_prompt - native clients always require re-consent
       *   - op_scopes_missing - requires consent when the requested scope includes scope values previously not requested
       *   - op_claims_missing - requires consent when the requested claims parameter includes claims previously not requested
       *   - rs_scopes_missing - requires consent when the requested resource indicated scope values include scopes previously not requested
       *
       * These checks are the best practice for various privacy and security reasons.
       *
       * example: disabling default consent checks.
       *
       * You may be required to skip (silently accept) some of the consent checks, while it is
       * discouraged there are valid reasons to do that, for instance in some first-party scenarios or
       * going with pre-existing, previously granted, consents. To simply silently "accept"
       * first-party/resource indicated scopes or pre-agreed-upon claims use the `loadExistingGrant`
       * configuration helper function, in there you may just instantiate (and save!) a grant for the
       * current clientId and accountId values.
       *
       * example: modifying the default interaction policy.
       *
       * ```js
       * import { interactionPolicy } from 'oidc-provider';
       * const { Prompt, Check, base } = interactionPolicy;
       *
       * const basePolicy = base()
       *
       * // basePolicy.get(name) => returns a Prompt instance by its name
       * // basePolicy.remove(name) => removes a Prompt by name; a missing name is a no-op
       * // basePolicy.clear() => removes all Prompts
       * // basePolicy.add(prompt, index) => adds a Prompt instance to a specific index, default is add the prompt as the last one
       *
       * // prompt.checks.get(reason) => returns a Check instance by its reason
       * // prompt.checks.remove(reason) => removes a Check by reason; a missing reason is a no-op
       * // prompt.checks.clear() => removes all Checks
       * // prompt.checks.add(check, index) => adds a Check instance to a specific index, default is add the check as the last one
       * ```
       */
      policy: defaultPolicy(),

      /*
       * interactions.url
       *
       * description: Specifies a function that shall be invoked to determine the destination URL
       *   for redirecting the User-Agent when user interaction is required during authorization
       *   processing. This function enables customization of the interaction endpoint location
       *   and may return both absolute and relative URLs according to deployment requirements.
       */
      url: interactionsUrl,
    },

    /*
     * findAccount
     *
     * @important
     *
     * title: Account Loading and Claims Resolution
     *
     * description: Specifies a function that shall be invoked to load an account and retrieve
     *   its available claims during authorization server operations. This function enables
     *   the authorization server to resolve end-user account information based on the provided
     *   account identifier. The returned Account contains an `accountId` property and a
     *   `claims()` method that returns the claims supported by the issuer; `claims()` may also be
     *   asynchronous. Return `undefined` when the account cannot be loaded.
     */
    findAccount,

    /*
     * rotateRefreshToken
     *
     * title: Refresh Token Rotation Policy
     *
     * description: Specifies the refresh token rotation policy that shall be applied by the
     *   authorization server when refresh tokens are used.
     *   This configuration determines whether and under what conditions refresh tokens shall
     *   be rotated. Supported values
     *   include:
     *   - `false` - refresh tokens shall not be rotated and their initial expiration date is final
     *   - `true` - refresh tokens shall be rotated when used, with the current token marked as
     *     consumed and a new one issued with new TTL; when a consumed refresh token is
     *     encountered an error shall be returned and the whole token chain (grant) is revoked
     *   - `function` - a function returning true/false that shall be invoked to determine
     *     whether rotation should occur based on request context and authorization server policy
     *
     * The default configuration value implements a sensible refresh token rotation policy that:
     *   - always rotates public client tokens that are not sender-constrained
     *   - otherwise stops rotating once the original token chain is one year old
     *   - otherwise only rotates tokens if they're being used close to their expiration (>= 70% TTL passed)
     *
     * The default `ttl.RefreshToken` preserves the previous token's expiration for public web
     *   clients and, after one year, for every rotated token.
     *
     * The RefreshToken and Client are available as `ctx.oidc.entities.RefreshToken` and
     * `ctx.oidc.entities.Client`. `true` consumes the presented token and issues a rotated refresh
     * token; `false` continues without rotation. A configured literal Boolean applies that
     * decision without invoking a function.
     */
    rotateRefreshToken,

    /*
     * enabledJWA
     *
     * title: Supported JSON Web Algorithms (JWA)
     *
     * description: Specifies the JSON Web Algorithm (JWA) values supported by this authorization
     *   server for various cryptographic operations, as defined in RFC 7518 and related specifications.
     * @nodefault
     */
    enabledJWA: {
      /*
       * enabledJWA.clientAuthSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports for signed JWT Client Authentication
       * (`private_key_jwt` and `client_secret_jwt`)
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       *   'HS256', 'HS384', 'HS512',
       * ]
       * ```
       */
      clientAuthSigningAlgValues: [
        'HS256',
        'RS256',
        'PS256',
        'ES256',
        'Ed25519',
        'EdDSA',
      ],

      /*
       * enabledJWA.idTokenSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to sign ID Tokens with.
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       *   'HS256', 'HS384', 'HS512',
       * ]
       * ```
       */
      idTokenSigningAlgValues: ['RS256', 'PS256', 'ES256', 'Ed25519', 'EdDSA'],

      /*
       * enabledJWA.requestObjectSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to receive signed Request Objects (`JAR`) with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       *   'HS256', 'HS384', 'HS512',
       * ]
       * ```
       */
      requestObjectSigningAlgValues: [
        'HS256',
        'RS256',
        'PS256',
        'ES256',
        'Ed25519',
        'EdDSA',
      ],

      /*
       * enabledJWA.userinfoSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to sign UserInfo responses with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       *   'HS256', 'HS384', 'HS512',
       * ]
       * ```
       */
      userinfoSigningAlgValues: ['RS256', 'PS256', 'ES256', 'Ed25519', 'EdDSA'],

      /*
       * enabledJWA.introspectionSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to sign JWT Introspection responses with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       *   'HS256', 'HS384', 'HS512',
       * ]
       * ```
       */
      introspectionSigningAlgValues: [
        'RS256',
        'PS256',
        'ES256',
        'Ed25519',
        'EdDSA',
      ],

      /*
       * enabledJWA.authorizationSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to sign JWT Authorization Responses (`JARM`) with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       *   'HS256', 'HS384', 'HS512',
       * ]
       * ```
       */
      authorizationSigningAlgValues: [
        'RS256',
        'PS256',
        'ES256',
        'Ed25519',
        'EdDSA',
      ],

      /*
       * enabledJWA.idTokenEncryptionAlgValues
       *
       * description: JWE "alg" Algorithm values the authorization server supports for ID Token encryption
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   // asymmetric RSAES based
       *   'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512',
       *   // asymmetric ECDH-ES based
       *   'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
       *   // symmetric AES key wrapping
       *   'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW',
       *   // direct encryption
       *   'dir',
       * ]
       * ```
       */
      idTokenEncryptionAlgValues: [
        'A128KW',
        'A256KW',
        'ECDH-ES',
        'RSA-OAEP',
        'RSA-OAEP-256',
        'dir',
      ],

      /*
       * enabledJWA.requestObjectEncryptionAlgValues
       *
       * description: JWE "alg" Algorithm values the authorization server supports to receive encrypted Request Objects (`JAR`) with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   // asymmetric RSAES based
       *   'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512',
       *   // asymmetric ECDH-ES based
       *   'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
       *   // symmetric AES key wrapping
       *   'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW',
       *   // direct encryption
       *   'dir',
       * ]
       * ```
       */
      requestObjectEncryptionAlgValues: [
        'A128KW',
        'A256KW',
        'ECDH-ES',
        'RSA-OAEP',
        'RSA-OAEP-256',
        'dir',
      ],

      /*
       * enabledJWA.credentialEncryptionAlgValues
       *
       * description: JWE "alg" Algorithm values the authorization server supports for OpenID4VCI
       *   Credential Request and Credential Response encryption
       */
      credentialEncryptionAlgValues: [...JWA.credentialEncryptionAlgValues],

      /*
       * enabledJWA.userinfoEncryptionAlgValues
       *
       * description: JWE "alg" Algorithm values the authorization server supports for UserInfo Response encryption
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   // asymmetric RSAES based
       *   'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512',
       *   // asymmetric ECDH-ES based
       *   'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
       *   // symmetric AES key wrapping
       *   'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW',
       *   // direct encryption
       *   'dir',
       * ]
       * ```
       */
      userinfoEncryptionAlgValues: [
        'A128KW',
        'A256KW',
        'ECDH-ES',
        'RSA-OAEP',
        'RSA-OAEP-256',
        'dir',
      ],

      /*
       * enabledJWA.introspectionEncryptionAlgValues
       *
       * description: JWE "alg" Algorithm values the authorization server supports for JWT Introspection response
       * encryption
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   // asymmetric RSAES based
       *   'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512',
       *   // asymmetric ECDH-ES based
       *   'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
       *   // symmetric AES key wrapping
       *   'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW',
       *   // direct encryption
       *   'dir',
       * ]
       * ```
       */
      introspectionEncryptionAlgValues: [
        'A128KW',
        'A256KW',
        'ECDH-ES',
        'RSA-OAEP',
        'RSA-OAEP-256',
        'dir',
      ],

      /*
       * enabledJWA.authorizationEncryptionAlgValues
       *
       * description: JWE "alg" Algorithm values the authorization server supports for JWT Authorization response (`JARM`)
       * encryption
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   // asymmetric RSAES based
       *   'RSA-OAEP', 'RSA-OAEP-256', 'RSA-OAEP-384', 'RSA-OAEP-512',
       *   // asymmetric ECDH-ES based
       *   'ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW',
       *   // symmetric AES key wrapping
       *   'A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW',
       *   // direct encryption
       *   'dir',
       * ]
       * ```
       */
      authorizationEncryptionAlgValues: [
        'A128KW',
        'A256KW',
        'ECDH-ES',
        'RSA-OAEP',
        'RSA-OAEP-256',
        'dir',
      ],

      /*
       * enabledJWA.idTokenEncryptionEncValues
       *
       * description: JWE "enc" Content Encryption Algorithm values the authorization server supports to encrypt ID Tokens with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM',
       * ]
       * ```
       */
      idTokenEncryptionEncValues: [
        'A128CBC-HS256',
        'A128GCM',
        'A256CBC-HS512',
        'A256GCM',
      ],

      /*
       * enabledJWA.requestObjectEncryptionEncValues
       *
       * description: JWE "enc" Content Encryption Algorithm values the authorization server supports to decrypt Request Objects (`JAR`) with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM',
       * ]
       * ```
       */
      requestObjectEncryptionEncValues: [
        'A128CBC-HS256',
        'A128GCM',
        'A256CBC-HS512',
        'A256GCM',
      ],

      /*
       * enabledJWA.credentialEncryptionEncValues
       *
       * description: JWE "enc" Content Encryption Algorithm values the authorization server supports
       *   for OpenID4VCI Credential Request and Credential Response encryption
       */
      credentialEncryptionEncValues: [...JWA.credentialEncryptionEncValues],

      /*
       * enabledJWA.userinfoEncryptionEncValues
       *
       * description: JWE "enc" Content Encryption Algorithm values the authorization server supports to encrypt UserInfo responses with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM',
       * ]
       * ```
       */
      userinfoEncryptionEncValues: [
        'A128CBC-HS256',
        'A128GCM',
        'A256CBC-HS512',
        'A256GCM',
      ],

      /*
       * enabledJWA.introspectionEncryptionEncValues
       *
       * description: JWE "enc" Content Encryption Algorithm values the authorization server supports to encrypt JWT Introspection responses with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM',
       * ]
       * ```
       */
      introspectionEncryptionEncValues: [
        'A128CBC-HS256',
        'A128GCM',
        'A256CBC-HS512',
        'A256GCM',
      ],

      /*
       * enabledJWA.authorizationEncryptionEncValues
       *
       * description: JWE "enc" Content Encryption Algorithm values the authorization server supports to encrypt JWT Authorization Responses (`JARM`) with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM',
       * ]
       * ```
       */
      authorizationEncryptionEncValues: [
        'A128CBC-HS256',
        'A128GCM',
        'A256CBC-HS512',
        'A256GCM',
      ],

      /*
       * enabledJWA.dPoPSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to verify signed DPoP proof JWTs with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       * ]
       * ```
       */
      dPoPSigningAlgValues: ['ES256', 'Ed25519', 'EdDSA'],

      /*
       * enabledJWA.attestSigningAlgValues
       *
       * description: JWS "alg" Algorithm values the authorization server supports to verify signed Client Attestation and Client Attestation PoP JWTs with
       *
       * example: Supported values list.
       *
       * ```js
       * [
       *   'RS256', 'RS384', 'RS512',
       *   'PS256', 'PS384', 'PS512',
       *   'ES256', 'ES384', 'ES512',
       *   'Ed25519', 'EdDSA',
       *   'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', // available in Node.js >= 24.7.0
       * ]
       * ```
       */
      attestSigningAlgValues: ['ES256', 'Ed25519', 'EdDSA'],
    },

    /*
     * assertJwtClientAuthClaimsAndHeader
     *
     * title: JWT Client Authentication Assertion Validation
     *
     * description: Specifies a helper function that shall be invoked to perform additional
     *   validation of JWT Client Authentication assertion Claims Set and Header beyond the
     *   requirements mandated by the specification. This function enables enforcement of
     *   deployment-specific security policies and extended validation logic for `private_key_jwt`
     *   and `client_secret_jwt` client authentication methods according to authorization
     *   server requirements.
     *
     *   `claims` and `header` are structured clones of the verified assertion Claims Set and JOSE
     *   Header, so mutating them does not alter the verified assertion. Throw an appropriate error
     *   to fail authentication. The default additionally requires an exact issuer identifier
     *   audience when the FAPI 2.0 profile applies.
     */
    assertJwtClientAuthClaimsAndHeader,

    /*
     * fetch
     *
     * title: Fetching External Resources
     *
     * description: Specifies a function that shall be invoked whenever the authorization server
     *   needs to make calls to external HTTPS resources. The interface and expected return
     *   value shall conform to the [Fetch API specification](https://fetch.spec.whatwg.org/)
     *   [`fetch()`](https://developer.mozilla.org/en-US/docs/Web/API/Window/fetch) standard.
     *
     *   Before each invocation the authorization server sets the following fetch options:
     *   - `signal` to `AbortSignal.timeout(2500)`
     *   - `headers` to a new `Headers` instance with the `user-agent` header set to an empty
     *     string in order to remove the default one
     *   - `dispatcher` to a custom `undici.Agent` that rejects connections to private,
     *     loopback, and other non-globally-routable IP addresses, preventing Server-Side
     *     Request Forgery (SSRF)
     */
    /** @type {ConfiguredCallback<Configuration['fetch']>} */
    fetch: (url, options) => globalThis.fetch(url, options),

    /*
     * fetchResponseBodyLimits
     *
     * title: Fetch Response Body Size Limits
     *
     * description: Specifies per-purpose maximum response body size limits (in bytes) for
     *   external HTTPS resource fetches. When a limit is defined for a given purpose, the
     *   authorization server will bail out early on `Content-Length` header values exceeding
     *   the limit and will also abort reading the response body when the accumulated size
     *   exceeds the limit. Purposes with a limit of `Infinity` will not enforce
     *   any size restriction.
     */
    fetchResponseBodyLimits: {
      'client_id metadata document': 5 * 1024,
      // TODO: introduce default limits in v10.x
      jwks_uri: Infinity,
      // TODO: introduce default limits in v10.x
      sector_identifier_uri: Infinity,
    },

    /*
     * enableHttpPostMethods
     *
     * title: HTTP POST Method Support
     *
     * description: Specifies whether HTTP POST method support shall be enabled at the
     *   Authorization Endpoint and the Logout Endpoint (if enabled). When enabled, the
     *   authorization server shall accept POST requests at these endpoints in addition
     *   to the standard GET requests. This configuration may only be used when the
     *   `cookies.long.sameSite` configuration value is `none`.
     */
    enableHttpPostMethods: false,
  };

  return defaults;
}

export default makeDefaults;
export const defaults = makeDefaults();
