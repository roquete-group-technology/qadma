import {createClient} from '@supabase/supabase-js';
declare const QADMA_DEMO_PUBLIC_KEY: string;
export const environment={supabaseProjectRef:'qkiiwopkbcslquyfhdec'};
export const supabase=createClient('https://qkiiwopkbcslquyfhdec.supabase.co',QADMA_DEMO_PUBLIC_KEY,{
  auth:{storageKey:'sb-qkiiwopkbcslquyfhdec-auth-token',persistSession:true,autoRefreshToken:false,detectSessionInUrl:false}
});
