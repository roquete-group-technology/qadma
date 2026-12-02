import { createIntegratedPairing } from './integrated-pairing.mjs';

// Only for a deployment rehearsal. No configuration or provider is loaded.
const rehearsal = createIntegratedPairing({
  env: Object.freeze({}),
  getServerOidc() { throw Error('rehearsal_no_identity'); },
  retainWork() { throw Error('rehearsal_no_background_work'); },
});
export default rehearsal.handler;
