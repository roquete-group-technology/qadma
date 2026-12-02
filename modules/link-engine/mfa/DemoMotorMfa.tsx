import { useState, type FormEvent } from "react";
import { environment } from "@/config/environment";
import { supabase } from "@/integrations/supabase/client";

const demoHost = "demo.qadma.online";
const demoProject = "qkiiwopkbcslquyfhdec";

export default function DemoMotorMfa() {
  const [code, setCode] = useState("");
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [verified, setVerified] = useState(false);
  const isDemo = window.location.hostname === demoHost && environment.supabaseProjectRef === demoProject;
  async function verify(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!isDemo || busy || !/^[0-9]{6}$/.test(code)) return;
    setBusy(true);
    setStatus("");
    try {
      const current = await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
      if (current.error || !current.data) throw new Error("Sessão indisponível. Entre novamente na Demo.");
      if (current.data.currentLevel !== "aal2") {
        const factors = await supabase.auth.mfa.listFactors();
        if (factors.error || !factors.data) throw new Error("Não foi possível consultar o autenticador.");
        const valid = factors.data.totp.filter((factor) => factor.status === "verified");
        if (valid.length !== 1) throw new Error("Use uma conta com um autenticador TOTP cadastrado e verificado.");
        const result = await supabase.auth.mfa.challengeAndVerify({ factorId: valid[0].id, code });
        if (result.error) throw new Error("Código não confirmado. Verifique o autenticador e tente novamente.");
      }
      const check = await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
      if (check.error || check.data?.currentLevel !== "aal2") throw new Error("O Supabase não confirmou a verificação da sessão.");
      setVerified(true);
      setStatus("Sessão confirmada. O pareamento do WhatsApp é uma etapa separada.");
    } catch (err) {
      setStatus(err instanceof Error ? err.message : "Falha na verificação.");
    } finally {
      setCode("");
      setBusy(false);
    }
  }
  if (!isDemo) return <main>Esta tela só está disponível na Demo do QADMA.</main>;
  return (
    <main className="mx-auto max-w-md space-y-4 p-6">
      <h1 className="text-xl font-semibold">Confirme sua sessão</h1>
      <p>Digite o código de seis dígitos do seu aplicativo autenticador para validar esta sessão.</p>
      {!verified && <form className="space-y-3" onSubmit={verify}>
        <label htmlFor="demo-motor-totp" className="block">Código do autenticador</label>
        <input id="demo-motor-totp" value={code} required minLength={6} maxLength={6} disabled={busy}
          inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}"
          onChange={e => setCode(e.target.value.replace(/[^0-9]/g, "").slice(0, 6))}
          className="block rounded border p-2" />
        <button type="submit" disabled={busy} className="rounded border px-3 py-2">Validar sessão</button>
      </form>}
      {status && <p role="status">{status}</p>}
    </main>
  );
}
