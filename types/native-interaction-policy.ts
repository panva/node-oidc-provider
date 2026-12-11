import type { DefaultPolicy as NativePolicy } from "../lib/helpers/interaction_policy/index.js";
import type { default as PromptImplementation, PromptConstructor } from "../lib/helpers/interaction_policy/prompt.js";

export { Check, base } from "../lib/helpers/interaction_policy/index.js";

export interface DefaultPolicy extends NativePolicy {}

export type Prompt = PromptImplementation;
export declare const Prompt: PromptConstructor;
