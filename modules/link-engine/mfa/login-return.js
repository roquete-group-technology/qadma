(() => {
  if (location.origin !== "https://demo.qadma.online") return;
  const target = "/admin/motor/mfa";
  const key = "qadma-demo-mfa-return-until";
  const exactLogin = location.pathname === "/login" && new URLSearchParams(location.search).get("returnTo") === target;
  const oauthReturn = location.pathname === "/admin" && new URLSearchParams(location.search).get("entry") === "1";
  if (exactLogin) {
    try { sessionStorage.setItem(key, String(Date.now() + 600000)); } catch {}
    const current = history.state || {};
    history.replaceState({...current, idx: current.idx ?? 0,
      usr: {...current.usr, from: {pathname: target, search: "", hash: ""}}}, "", location.href);
    for (const method of ["pushState", "replaceState"]) {
      const original = history[method];
      history[method] = function(state, unused, url) {
        if (url && location.pathname === "/login") {
          const next = new URL(url, location.href);
          if (next.origin === location.origin && next.pathname === target && !next.search && !next.hash) {
            try { sessionStorage.removeItem(key); } catch {}
            location.replace(target);
            return;
          }
        }
        return original.apply(this, arguments);
      };
    }
  }
  if (oauthReturn) {
    try {
      if (!(Number(sessionStorage.getItem(key)) > Date.now()) || typeof BroadcastChannel !== "function") return;
      const bc = new BroadcastChannel("sb-qkiiwopkbcslquyfhdec-auth-token");
      const close = () => bc.close();
      bc.onmessage = event => {
        if (event.data?.event !== "SIGNED_IN" || !event.data?.session) return;
        sessionStorage.removeItem(key);
        close();
        location.replace(target);
      };
      window.addEventListener("pagehide", close, {once:true});
    } catch {}
  }
})();
