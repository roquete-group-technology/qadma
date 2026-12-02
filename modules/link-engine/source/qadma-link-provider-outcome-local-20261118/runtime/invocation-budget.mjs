// Official invocation context only. Missing container support remains a gate;
// neither a browser header nor a fresh local clock proves platform time left.
export async function platformDeadline(){
 try{const {getDeadline}=await import('@vercel/functions');const value=getDeadline();return value instanceof Date&&Number.isSafeInteger(value.getTime())?value.getTime():null;}catch{return null;}
}
export const INVOCATION_BUDGET=Object.freeze({preparationMs:15000,executionMs:45000,drainMs:15000,marginMs:1000,maxPlatformMs:300000});
export function dispatchBudget(deadline,now=Date.now()){
 const b=INVOCATION_BUDGET;if(!Number.isSafeInteger(deadline)||!Number.isSafeInteger(now)||deadline-now<b.executionMs+b.drainMs+b.marginMs||deadline-now>b.maxPlatformMs)throw Error('invocation_budget_unverified');return b.executionMs;
}
export function preparationBudget(deadline,now=Date.now()){dispatchBudget(deadline,now);const b=INVOCATION_BUDGET;const end=Math.min(now+b.preparationMs,deadline-b.executionMs-b.drainMs-b.marginMs);if(end<=now)throw Error('preparation_budget_unavailable');return end;}
