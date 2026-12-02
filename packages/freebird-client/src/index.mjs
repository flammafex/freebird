// The browser client uses Privacy Pass tokens from a Freebird Issuer to access a protected Origin.
// Install `@cloudflare/privacypass-ts` at version `0.9.0` so that the browser bundle can resolve
// the peer dependency.
import { exchangeAuthorization } from './token.mjs';
import { obtainCredential as obtainCredit, fetchWithCredits as fetchCredits } from './credit.mjs';

export {
  fetchWithToken, fetchWithReverse, fetchToken, obtainToken, obtainTokens, authorizationHeader,
} from './token.mjs';
export { admissionFromPow, admissionFromPuzzle } from './admission.mjs';
export { CreditWallet, collectRefunds } from './credit.mjs';
export { FreebirdError } from './errors.mjs';
export { MemoryTokenStore, IndexedDBTokenStore, saveWallet, loadWallet } from './token-store.mjs';

// Keep the credit-only module and the store independent of the type-2 peer.
export function obtainCredential(options) {
  return obtainCredit(options, exchangeAuthorization);
}

export function fetchWithCredits(url, options) {
  return fetchCredits(url, options, exchangeAuthorization);
}
