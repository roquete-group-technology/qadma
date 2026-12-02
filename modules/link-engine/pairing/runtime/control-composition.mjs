import {controlAuthority} from './control-authority.mjs';
import {createEdge,verifyControlAuthorization} from './control-handler.mjs';
import {dbStageAdapter} from './db-durable.mjs';
import {continuedSnapshotConfirmation} from './continued-snapshot.mjs';
import {closedRetryControl} from './closed-retry.mjs';
import {loadLinkedAuthVerifier as defaultLinkedAuthVerifier} from './provider-auth.mjs';
// No local disk. Trusted operator evidence input, never browser args. Accepted
// revocation evidence persists in the SQL immutable tombstone.
export async function composeControl({enabled=false,loadProtectedConfig,transport,loadVerifiedRevocation,loadLinkedAuthVerifier=defaultLinkedAuthVerifier}){
 if(!enabled)return {handler:createEdge({enabled:false})};
 const c=await loadProtectedConfig(),b=c.binding;
 const authority=controlAuthority({...c,phase:c.stagePhase??1,transport});
 const retry=c.closedRetry?closedRetryControl({...c,transport}):undefined;
 const stage=(claims,verifyLinkedAuth)=>dbStageAdapter({binding:b,claims,qrKey:c.qrKey,stageKey:c.stageKey,successorKey:c.successorKey,codec:c.codec,verifyLinkedAuth,transport,phase:c.stagePhase??1});
 return Object.freeze({handler:createEdge({enabled:true,binding:{...b,org:b.organization},qrKey:c.qrKey,legacyKeySha:c.legacyKeySha,publicKeys:c.publicKeys,transport,closedRetryControl:retry,serverOwnerReport:c.serverOwnerReport===true,confirmContinuedSnapshot:c.continuation?continuedSnapshotConfirmation({binding:b,qrKey:c.qrKey,transport,continuation:c.continuation}):undefined,loadVerifiedRevocation:loadVerifiedRevocation??authority.revocation,loadStageWrite:async args=>stage(args.claims,await loadLinkedAuthVerifier()).loadStageWrite(args)}),
 // Internal server API, not an HTTP route. Reserve BEFORE lazy socket creation.
 stageForAuthenticatedActor:authorization=>stage(verifyControlAuthorization(authorization,c.publicKeys))});
}
