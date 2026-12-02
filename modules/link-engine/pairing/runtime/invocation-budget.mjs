// Official invocation context only. Missing container support remains a gate;
// neither a browser header nor a fresh local clock proves platform time left.
export async function platformDeadline(){
 try{const {getDeadline}=await import('@vercel/functions');const value=getDeadline();return value instanceof Date&&Number.isSafeInteger(value.getTime())?value.getTime():null;}catch{return null;}
}
export function dispatchBudget(deadline,now=Date.now()){
 if(!Number.isSafeInteger(deadline)||!Number.isSafeInteger(now)||deadline-now<55000||deadline-now>300000)throw Error('invocation_budget_unverified');
 return 45000; // 45s work + at least 10s cleanup/platform margin.
}
