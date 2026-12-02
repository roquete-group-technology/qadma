// Read only the configured sender identifier, not credentials.
const raw = typeof process !== 'undefined' ? process.env.QADMA_DEMO_WHATSAPP_ACCOUNT :
  typeof Deno !== 'undefined' ? Deno.env.get('QADMA_DEMO_WHATSAPP_ACCOUNT') : undefined;
export const DEMO_WHATSAPP_ACCOUNT = /^wa:[1-9][0-9]{7,14}$/.test(raw ?? '') ? raw : null;
export const DEMO_WHATSAPP_JID = DEMO_WHATSAPP_ACCOUNT ? DEMO_WHATSAPP_ACCOUNT.slice(3) + '@s.whatsapp.net' : null;
