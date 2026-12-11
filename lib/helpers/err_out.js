/** @import { ErrorOut } from '../../types/index.js' */
/**
 * @typedef {{
 *     error: string;
 *     error_description?: string | undefined;
 *     scope?: string | undefined;
 *     state?: string | undefined;
 * }} ErrorOutShape
 */

/**
 * @param {{ expose?: boolean, message: string, error_description?: string, scope?: string }} error
 * @param {string} [state]
 * @returns {ErrorOut}
 */
export default ({
  expose, message, error_description: description, scope,
}, state) => {
  if (expose) {
    return {
      error: message,
      ...(description !== undefined ? { error_description: description } : undefined),
      ...(scope !== undefined ? { scope } : undefined),
      ...(state !== undefined ? { state } : undefined),
    };
  }
  return {
    error: 'server_error',
    error_description: 'oops! something went wrong',
    ...(state ? { state } : undefined),
  };
};
