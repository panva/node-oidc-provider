import type { ExternalSigningKey as Implementation } from '../lib/helpers/keystore.js';

// The runtime backing fields are private. The public subclassing contract is structural.
export declare class ExternalSigningKey {
  get kid(): Implementation['kid'];
  get alg(): Implementation['alg'];
  get use(): Implementation['use'];
  get kty(): Implementation['kty'];
  get pub(): Implementation['pub'];
  get e(): Implementation['e'];
  get n(): Implementation['n'];
  get x(): Implementation['x'];
  get y(): Implementation['y'];
  get crv(): Implementation['crv'];
  get x5c(): Implementation['x5c'];
  keyObject(): ReturnType<Implementation['keyObject']>;
  sign(...args: Parameters<Implementation['sign']>): ReturnType<Implementation['sign']>;
}
