// Reserve drain and response margin inside the authoritative invocation deadline.
// A client header, HTTP end or expired timer cannot prove provider closure.
export function qrBudget(deadline, drainMs=15000, now=Date.now(), receivedAt=now) {
 if(!Number.isSafeInteger(deadline)||!Number.isSafeInteger(now)||!Number.isSafeInteger(receivedAt)||receivedAt>now||!Number.isSafeInteger(drainMs)||drainMs<1||drainMs>20000||deadline-now>300000)throw Error('invocation_budget_unverified');
 // Bridge total is 125s; keep 115s including drain. The margin is not proof
 // of latency or platform availability. receivedAt is local, never a header.
 const responseDeadline=Math.min(deadline,receivedAt+115000);
 const workDeadline=responseDeadline-drainMs-2000;
 if(workDeadline-now<20000)throw Error('invocation_budget_unverified');
 return Object.freeze({workDeadline,responseDeadline,lifetimeMs:Math.min(120000,workDeadline-now)});
}
