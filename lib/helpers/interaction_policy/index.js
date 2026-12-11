import Check from './check.js';
import Prompt from './prompt.js';
import login from './prompts/login.js';
import consent from './prompts/consent.js';

/** @import { DefaultPolicy as PublicDefaultPolicy } from '../../../types/native-interaction-policy.js' */

/**
 * @typedef {Array<Prompt> & {
 *   get(name: string): Prompt | undefined;
 *   remove(name: string): void;
 *   clear(): void;
 *   add(prompt: Prompt, index?: number): void;
 * }} DefaultPolicy
 */

/** @returns {PublicDefaultPolicy} */
const base = () => {
  /** @type {Prompt[]} */
  const prompts = [];
  const DEFAULT = /** @type {PublicDefaultPolicy} */ (prompts);

  /** @this {PublicDefaultPolicy} */
  DEFAULT.get = function getPrompt(name) {
    if (typeof name !== 'string') {
      throw new TypeError('name must be a string');
    }
    return this.find((p) => p.name === name);
  };

  /** @this {PublicDefaultPolicy} */
  DEFAULT.remove = function removePrompt(name) {
    if (typeof name !== 'string') {
      throw new TypeError('name must be a string');
    }
    const i = this.findIndex((p) => p.name === name);
    if (i !== -1) {
      this.splice(i, 1);
    }
  };

  /** @this {PublicDefaultPolicy} */
  DEFAULT.clear = function clearAll() {
    while (this.length) {
      this.splice(0, 1);
    }
  };

  /** @this {PublicDefaultPolicy} */
  DEFAULT.add = function addPrompt(prompt, i = undefined) {
    const index = i === undefined ? this.length : i;
    if (!(prompt instanceof Prompt)) {
      throw new TypeError('argument must be an instance of Prompt');
    }
    this.splice(index, 0, prompt);
  };

  DEFAULT.add(login());
  DEFAULT.add(consent());

  return DEFAULT;
};

export { Check, Prompt, base };
