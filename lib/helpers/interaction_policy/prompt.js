import Check from './check.js';

/** @typedef {import('./check.js').PolicyDetails} PolicyDetails */

/**
 * @typedef {Array<Check> & {
 *   get(reason: string): Check | undefined;
 *   remove(reason: string): void;
 *   clear(): void;
 *   add(check: Check, index?: number): void;
 * }} Checks
 */

/**
 * @typedef {{
 *   new(info: {name: string; requestable?: boolean | undefined}, ...checks: Check[]): Prompt;
 *   new(info: {name: string; requestable?: boolean | undefined}, details: PolicyDetails, ...checks: Check[]): Prompt;
 * }} PromptConstructor
 */

/** @template {PromptConstructor} Constructor @typedef {Constructor} PublicPromptConstructor */
/** @typedef {PublicPromptConstructor<typeof Prompt>} VerifiedPromptConstructor */

class Prompt {
  /**
   * @param {{name: string; requestable?: boolean | undefined}} [info]
   * @param {Check | PolicyDetails} [details]
   * @param {Check[]} checks
   */
  constructor({ name, requestable = false } = /** @type {{name: string}} */ ({}), details, ...checks) {
    if (typeof requestable !== 'boolean') {
      throw new Error('requestable argument must be provided as Boolean');
    }

    if (details instanceof Check) {
      checks.unshift(details);
      details = () => undefined;
    }

    if (typeof details === 'undefined') {
      details = () => undefined;
    }

    let error;
    switch (name) {
      case 'none':
        throw new Error('prompt none is special, cannot be registered like this');
      case 'login':
      case 'consent':
        error = `${name}_required`;
        break;
      case 'select_account':
        error = 'account_selection_required';
        break;
      default:
        error = 'interaction_required';
    }

    checks.forEach((check) => {
      if (check.error === undefined) {
        check.error = error;
      }
    });

    if (requestable) {
      checks.unshift(new Check(`${name}_prompt`, `${name} prompt was not resolved`, error, (ctx) => {
        const { oidc } = ctx;
        if (oidc.prompts.has(name) && oidc.promptPending(name)) {
          return true;
        }

        return false;
      }));
    }

    /** @type {string} */
    this.name = name;
    /** @type {boolean} */
    this.requestable = requestable;
    /** @type {PolicyDetails} */
    this.details = details;
    /** @type {Checks} */
    this.checks = /** @type {Checks} */ (checks);

    Object.defineProperties(this.checks, {
      get: {
        /** @this {Checks} @param {string} reason */
        value(reason) {
          if (typeof reason !== 'string') {
            throw new TypeError('reason must be a string');
          }
          return this.find((p) => p.reason === reason);
        },
      },
      remove: {
        /** @this {Checks} @param {string} reason */
        value(reason) {
          if (typeof reason !== 'string') {
            throw new TypeError('reason must be a string');
          }
          const i = this.findIndex((p) => p.reason === reason);
          if (i !== -1) {
            this.splice(i, 1);
          }
        },
      },
      clear: {
        /** @this {Checks} */
        value() {
          while (this.length) {
            this.splice(0, 1);
          }
        },
      },
      add: {
        /** @this {Checks} @param {Check} check @param {number} [i] */
        value(check, i = undefined) {
          const index = i === undefined ? this.length : i;
          if (!(check instanceof Check)) {
            throw new TypeError('argument must be an instance of Check');
          }
          this.splice(index, 0, check);
        },
      },
    });
  }
}

export default Prompt;
