import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const url = Deno.env.get("SUPABASE_URL")!;
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
const SITE_URL = "https://tarulmurugan48.github.io/TC-NOVA/";
const allowedOrigin = "https://tarulmurugan48.github.io";
const corsHeaders = {
  "Access-Control-Allow-Origin": allowedOrigin,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin"
};

async function hashEmail(email: string) {
  const bytes = new TextEncoder().encode(email.trim().toLowerCase());
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest)).map(x => x.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return new Response(JSON.stringify({ error: "Method not allowed" }), { status: 405, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  const origin = req.headers.get("origin");
  if (origin && origin !== allowedOrigin) return new Response(JSON.stringify({ error: "Origin not allowed" }), { status: 403, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  try {
    const body = await req.json();
    const email = String(body.email || "").trim().toLowerCase();
    const action = String(body.action || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return new Response(JSON.stringify({ error: "Enter a valid email address." }), { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }
    const email_hash = await hashEmail(email);
    const now = new Date();
    const windowStart = new Date(now.getTime() - 24 * 60 * 60 * 1000).toISOString();

    if (action === "record_signup") {
      const { data: row } = await admin.from("tc_auth_email_limits").select("sent_count,window_started_at").eq("email_hash", email_hash).eq("flow", "signup").maybeSingle();
      if (!row || row.window_started_at < windowStart) {
        const { error } = await admin.from("tc_auth_email_limits").upsert({ email_hash, flow: "signup", sent_count: 1, window_started_at: now.toISOString(), updated_at: now.toISOString() });
        if (error) throw error;
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    if (action === "status_signup") {
      const { data: row, error: readError } = await admin.from("tc_auth_email_limits").select("sent_count,window_started_at").eq("email_hash", email_hash).eq("flow", "signup").maybeSingle();
      if (readError) throw readError;
      const count = row && row.window_started_at >= windowStart ? row.sent_count : 0;
      return new Response(JSON.stringify({ sent_count: count, remaining: Math.max(0, 4 - count) }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    if (action === "resend_signup") {
      const { data: row, error: readError } = await admin.from("tc_auth_email_limits").select("sent_count,window_started_at").eq("email_hash", email_hash).eq("flow", "signup").maybeSingle();
      if (readError) throw readError;
      if (row && row.window_started_at >= windowStart && row.sent_count >= 4) {
        return new Response(JSON.stringify({ error: "You have used all 4 confirmation emails for today. Please try again after 24 hours.", remaining: 0 }), { status: 429, headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }
      const { error: sendError } = await admin.auth.resend({ type: "signup", email, options: { emailRedirectTo: SITE_URL } });
      if (sendError) throw sendError;
      const count = row && row.window_started_at >= windowStart ? row.sent_count + 1 : 1;
      const { error: writeError } = await admin.from("tc_auth_email_limits").upsert({ email_hash, flow: "signup", sent_count: count, window_started_at: row && row.window_started_at >= windowStart ? row.window_started_at : now.toISOString(), updated_at: now.toISOString() });
      if (writeError) throw writeError;
      return new Response(JSON.stringify({ ok: true, sent_count: count, remaining: Math.max(0, 4 - count) }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    if (action === "password_reset") {
      const { data: row, error: readError } = await admin.from("tc_auth_email_limits").select("sent_count,window_started_at").eq("email_hash", email_hash).eq("flow", "recovery").maybeSingle();
      if (readError) throw readError;
      if (row && row.window_started_at >= windowStart && row.sent_count >= 1) {
        return new Response(JSON.stringify({ error: "Password reset email is limited to once every 24 hours. Please try again later." }), { status: 429, headers: { ...corsHeaders, "Content-Type": "application/json" } });
      }
      const { error: sendError } = await admin.auth.resetPasswordForEmail(email, { redirectTo: SITE_URL });
      if (sendError) throw sendError;
      const { error: writeError } = await admin.from("tc_auth_email_limits").upsert({ email_hash, flow: "recovery", sent_count: 1, window_started_at: now.toISOString(), updated_at: now.toISOString() });
      if (writeError) throw writeError;
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    }

    return new Response(JSON.stringify({ error: "Unsupported action." }), { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  } catch (error) {
    const message = error instanceof Error ? error.message : "Request failed";
    return new Response(JSON.stringify({ error: message }), { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } });
  }
});
