import { useEffect, useRef, useState, type FormEvent } from "react";
import { environment, supabase } from "./client";

const mfaPath = "/admin/motor/mfa";
const login = "/login?returnTo=" + encodeURIComponent(mfaPath);
const missingSession = (e: unknown) => {
  const err = e as {name?:string;code?:string}|null;
  return err?.name === "AuthSessionMissingError" || ["session_not_found","session_expired","refresh_token_not_found","refresh_token_already_used","bad_jwt"].includes(err?.code ?? "");
};
function technical(stage: string, error: unknown) {
  const err = error as { message?: string; name?: string; code?: string; status?: number } | null;
  const code = [err?.code ?? err?.name, err?.status].filter(Boolean).join(" / ");
  const message = (err?.message || "Resposta sem detalhes." ).replace(/Bearer\s+\S+|eyJ[A-Za-z\d_-]+\.[A-Za-z\d_-]+\.[A-Za-z\d_-]+|sb_(?:secret|publishable)_[A-Za-z\d_-]+/gi,"[oculto]").slice(0,420);
  return stage + (code ? " (" + code + ")" : "") + ": " + message;
}
export default function DemoMotorMfa() {
  const [code,setCode]=useState("");
  const [status,setStatus]=useState("");
  const [ready,setReady]=useState(false);
  const [verified,setVerified]=useState(false);
  const [busy,setBusy]=useState(false);
  const submit=useRef(false);
  const isDemo=window.location.hostname==="demo.qadma.online" && environment.supabaseProjectRef==="qkiiwopkbcslquyfhdec";

  useEffect(()=>{
    if(!isDemo)return;
    let disposed=false;
    void (async()=>{
      const {data,error}=await supabase.auth.getSession();
      if(disposed)return;
      if(missingSession(error) || (!error && !data.session)){window.location.replace(login);return;}
      if(error){setStatus(technical("Supabase getSession",error));return;}
      setReady(true);
    })().catch(error=>{if(!disposed)setStatus(technical("Supabase getSession",error));});
    return ()=>{disposed=true;};
  },[isDemo]);

  async function verify(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if(!isDemo || !ready || submit.current || !/^[0-9]{6}$/.test(code))return;
    submit.current=true;setBusy(true);setStatus("");
    let stage="getUser";
    try{
      const {data:user,error:userError}=await supabase.auth.getUser();
      if(missingSession(userError) || (!userError && !user.user)){window.location.replace(login);return;}
      if(userError)throw userError;
      stage="mfa.getAuthenticatorAssuranceLevel";
      const current=await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
      if(current.error)throw current.error;
      if(current.data.currentLevel!=="aal2"){
        stage="mfa.listFactors";
        const f=await supabase.auth.mfa.listFactors();
        if(f.error)throw f.error;
        const valid=f.data.totp.filter(x=>x.status==="verified");
        if(valid.length!==1)throw new Error(valid.length===0?"Esta conta não tem autenticador TOTP verificado.":"Esta conta tem mais de um autenticador TOTP; não foi escolhido um automaticamente.");
        stage="mfa.challengeAndVerify";
        const result=await supabase.auth.mfa.challengeAndVerify({factorId:valid[0].id,code});
        if(result.error)throw result.error;
      }
      stage="mfa.getAuthenticatorAssuranceLevel";
      const check=await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
      if(check.error)throw check.error;
      if(check.data.currentLevel!=="aal2")throw new Error("O Supabase não confirmou o nível aal2.");
      setVerified(true);setStatus("Sessão confirmada. O pareamento do WhatsApp é uma etapa separada.");
    }catch(error){if(missingSession(error)){window.location.replace(login);return;}setStatus(technical("Supabase "+stage,error));}
    finally{setCode("");setBusy(false);submit.current=false;}
  }
  if(!isDemo)return <main>Esta tela só está disponível na Demo do QADMA.</main>;
  return <main>
    <h1>Confirme sua sessão</h1>
    {!ready&&!status&&<p role="status">Verificando a sessão da Demo…</p>}
    {ready&&!verified&&<form onSubmit={verify}>
      <label htmlFor="demo-motor-totp">Código do autenticador</label>{" "}
      <input id="demo-motor-totp" value={code} required minLength={6} maxLength={6} disabled={busy}
        inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}"
        onChange={e=>setCode(e.target.value.replace(/[^0-9]/g,"").slice(0,6))}/>{" "}
      <button type="submit" disabled={busy}>Validar sessão</button>
    </form>}
    {status&&<p role="status">{status}</p>}
  </main>;
}
