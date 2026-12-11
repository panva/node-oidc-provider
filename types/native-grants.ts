import type {
    AuthorizationDetailsSource as NativeDetailsSource,
    ResourceGrantSource as NativeResourceSource,
} from "../lib/helpers/grant_authorization.js";
import type {
    TokenResponse as NativeTokenResponse,
    TokenResponseInput as NativeTokenResponseInput,
} from "../lib/helpers/grant_response.js";
import type {
    ClientBoundGrantSource as NativeClientBoundSource,
    ConsumableGrantSource as NativeConsumableSource,
    GrantSourceModel as NativeSourceModel,
} from "../lib/helpers/grant_source.js";
import type { DPoPValidationResult as NativeDPoPValidationResult } from "../lib/helpers/validate_dpop.js";

export * from "../lib/helpers/grants.js";
export type { ReservedTokenResponseParameter } from "../lib/helpers/grant_response.js";
export type { OIDCProviderErrorConstructor } from "../lib/helpers/sender_constraints.js";

/** @experimental Not covered by semantic versioning conventions. */
export interface AuthorizationDetailsSource extends NativeDetailsSource {}
/** @experimental Not covered by semantic versioning conventions. */
export interface ClientBoundGrantSource extends NativeClientBoundSource {}
/** @experimental Not covered by semantic versioning conventions. */
export interface ConsumableGrantSource extends NativeConsumableSource {}
/** @experimental Not covered by semantic versioning conventions. */
export interface DPoPValidationResult extends NativeDPoPValidationResult {}
/** @experimental Not covered by semantic versioning conventions. */
export interface GrantSourceModel<Source extends ClientBoundGrantSource> extends NativeSourceModel<Source> {}
/** @experimental Not covered by semantic versioning conventions. */
export interface ResourceGrantSource extends NativeResourceSource {}
/** @experimental Not covered by semantic versioning conventions. */
export interface TokenResponse extends NativeTokenResponse {}
/** @experimental Not covered by semantic versioning conventions. */
export interface TokenResponseInput<Parameters extends object = Record<never, never>>
    extends NativeTokenResponseInput<Parameters>
{}
