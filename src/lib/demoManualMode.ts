// The live Caxias Demo intentionally has no passive presence/chat refresh.
export const demoManualMode = () => typeof window !== "undefined" && window.location.hostname === "demo.qadma.online";
