// Sudan Jobs — Secure CV proxy + FCM push notifications (Cloudflare Worker)
// Secret also required for push: FCM_SERVICE_ACCOUNT_JSON
//
// Secrets / variables (set in Cloudflare, NEVER in this file or in the browser):
//   Secret:   GITHUB_TOKEN   fine-grained token, ONLY the private CV repo,
//                            permission: Contents = Read and write
//   Vars:     GITHUB_OWNER   e.g. akowdnet-beep
//             GITHUB_REPO    private CV repository name
//             GITHUB_BRANCH  e.g. main
//   Optional: ALLOW_ADMIN_DOWNLOAD = "true"  (checks Firestore admins/{uid})
//
// Endpoints:
//   POST /upload                 multipart/form-data, field "file" (PDF, max 5 MB)
//                                Header: Authorization: Bearer <Firebase ID token>
//                                Returns: { ok, id, path, size }  (no public URL)
//   GET  /download?path=<path>   Header: Authorization: Bearer <Firebase ID token>
//                                Owner only (path must be cvs/{uid}/...),
//                                or admin if ALLOW_ADMIN_DOWNLOAD=true.

const FIREBASE_PROJECT_ID = "sudan-jobs-akowd";
const ALLOWED_ORIGIN = "https://akowdnet-beep.github.io";
const MAX_PDF_BYTES = 5 * 1024 * 1024;
const JWKS_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

let jwksCache = null;
let jwksCacheAt = 0;

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...corsHeaders() },
  });
}

function base64UrlToBytes(s) {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function base64UrlToJson(s) {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(s)));
}

async function getJwks() {
  const now = Date.now();
  if (jwksCache && now - jwksCacheAt < 60 * 60 * 1000) return jwksCache;
  const res = await fetch(JWKS_URL);
  if (!res.ok) throw new Error("jwks_fetch_failed");
  jwksCache = await res.json();
  jwksCacheAt = now;
  return jwksCache;
}

// Verify a Firebase ID token (RS256) for project sudan-jobs-akowd.
// Returns decoded claims, or throws.
async function verifyFirebaseIdToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("bad_token");
  const header = base64UrlToJson(parts[0]);
  const payload = base64UrlToJson(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("bad_token_header");

  const now = Math.floor(Date.now() / 1000);
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new Error("bad_audience");
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`)
    throw new Error("bad_issuer");
  if (!payload.sub || typeof payload.sub !== "string") throw new Error("bad_subject");
  if (typeof payload.exp !== "number" || payload.exp <= now) throw new Error("token_expired");
  if (typeof payload.iat !== "number" || payload.iat > now + 300) throw new Error("bad_iat");
  if (payload.auth_time && payload.auth_time > now + 300) throw new Error("bad_auth_time");

  const jwks = await getJwks();
  const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
  if (!jwk) throw new Error("unknown_kid");

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"]
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64UrlToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );
  if (!valid) throw new Error("bad_signature");
  return payload; // payload.sub = Firebase uid
}

async function requireAuth(request) {
  const auth = request.headers.get("Authorization") || "";
  const m = auth.match(/^Bearer\s+(.+)$/i);
  if (!m) throw new Error("missing_token");
  return verifyFirebaseIdToken(m[1].trim());
}

function sanitizeFileName(name) {
  const base = String(name || "cv.pdf").split(/[\\/]/).pop();
  const noExt = base.replace(/\.pdf$/i, "");
  const clean = noExt
    .normalize("NFKD")
    .replace(/[^\w\- ]+/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .slice(0, 60);
  return `${clean || "cv"}.pdf`;
}

function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function githubHeaders(env, accept = "application/vnd.github+json") {
  return {
    Authorization: `Bearer ${env.GITHUB_TOKEN}`,
    Accept: accept,
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "sudan-jobs-cv-worker",
  };
}

function contentsUrl(env, path) {
  const encodedPath = path.split("/").map(encodeURIComponent).join("/");
  return `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(
    env.GITHUB_REPO
  )}/contents/${encodedPath}`;
}

async function handleUpload(request, env, claims) {
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > MAX_PDF_BYTES + 1024 * 1024) {
    return json({ ok: false, error: "file_too_large", maxBytes: MAX_PDF_BYTES }, 413);
  }

  let file = null;
  const contentType = request.headers.get("Content-Type") || "";
  if (contentType.includes("multipart/form-data")) {
    const form = await request.formData();
    file = form.get("file");
    if (!file || typeof file.arrayBuffer !== "function") {
      return json({ ok: false, error: "missing_file_field" }, 400);
    }
  } else if (contentType.includes("application/pdf")) {
    file = await request.blob();
  } else {
    return json({ ok: false, error: "expected_multipart_or_pdf" }, 415);
  }

  if (file.size === 0) return json({ ok: false, error: "empty_file" }, 400);
  if (file.size > MAX_PDF_BYTES) {
    return json({ ok: false, error: "file_too_large", maxBytes: MAX_PDF_BYTES }, 413);
  }

  const bytes = new Uint8Array(await file.arrayBuffer());
  // PDF magic bytes: %PDF-
  if (
    bytes.length < 5 ||
    bytes[0] !== 0x25 || bytes[1] !== 0x50 || bytes[2] !== 0x44 ||
    bytes[3] !== 0x46 || bytes[4] !== 0x2d
  ) {
    return json({ ok: false, error: "not_a_pdf" }, 415);
  }

  const uid = claims.sub;
  const safeName = sanitizeFileName(file.name || "cv.pdf");
  const path = `cvs/${uid}/${Date.now()}-${safeName}`;

  const res = await fetch(contentsUrl(env, path), {
    method: "PUT",
    headers: { ...githubHeaders(env), "Content-Type": "application/json" },
    body: JSON.stringify({
      message: `Add CV for user ${uid}`,
      content: bytesToBase64(bytes),
      branch: env.GITHUB_BRANCH || "main",
    }),
  });

  if (!res.ok) {
    // Do not leak GitHub response details (may contain repo info) to clients.
    return json({ ok: false, error: "storage_failed", status: res.status }, 502);
  }

  const data = await res.json().catch(() => ({}));
  return json({
    ok: true,
    id: (data.content && data.content.sha) || path,
    path,
    size: bytes.length,
    // Intentionally NO public URL. Download only via GET /download with auth.
  });
}

async function isAdmin(env, claims, idToken) {
  if (String(env.ALLOW_ADMIN_DOWNLOAD || "").toLowerCase() !== "true") return false;
  // Firestore REST: succeeds (200) only if admins/{uid} exists AND rules
  // allow this user to read it (admin-read-own / isAdmin rules). A 404/403
  // means "not an admin". Verify your Firestore rules match this assumption.
  const url =
    `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}` +
    `/databases/(default)/documents/admins/${encodeURIComponent(claims.sub)}`;
  const res = await fetch(url, { headers: { Authorization: `Bearer ${idToken}` } });
  return res.ok;
}

async function handleDownload(request, env, claims, idToken) {
  const url = new URL(request.url);
  const path = url.searchParams.get("path") || "";

  // Strict shape: cvs/{uid}/{file}.pdf — no traversal, no other folders.
  const m = path.match(/^cvs\/([A-Za-z0-9_-]+)\/([A-Za-z0-9._-]+\.pdf)$/);
  if (!m) return json({ ok: false, error: "bad_path" }, 400);
  const ownerUid = m[1];
  const fileName = m[2];

  if (ownerUid !== claims.sub && !(await isAdmin(env, claims, idToken))) {
    return json({ ok: false, error: "forbidden" }, 403);
  }

  const branch = encodeURIComponent(env.GITHUB_BRANCH || "main");
  const res = await fetch(`${contentsUrl(env, path)}?ref=${branch}`, {
    headers: githubHeaders(env, "application/vnd.github.raw+json"),
  });
  if (res.status === 404) return json({ ok: false, error: "not_found" }, 404);
  if (!res.ok) return json({ ok: false, error: "storage_failed", status: res.status }, 502);

  const bytes = await res.arrayBuffer();
  return new Response(bytes, {
    status: 200,
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${fileName}"`,
      "Cache-Control": "private, no-store",
      ...corsHeaders(),
    },
  });
}

// Sudan Jobs push endpoints — merge into sudan-jobs-cv Worker or deploy as-is
// alongside it. Secrets: FCM_SERVICE_ACCOUNT_JSON (full service-account JSON,
// pasted by Abdullah in Cloudflare only). Reuses verifyFirebaseIdToken/json/
// corsHeaders/requireAuth from existing worker.js when merged; standalone
// copies below are guarded so merging = delete the duplicated helpers.
const PUSH_PROJECT="sudan-jobs-akowd";
const FS=`https://firestore.googleapis.com/v1/projects/${PUSH_PROJECT}/databases/(default)/documents`;
let _saToken=null,_saExp=0;
const b64url=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
async function serviceAccountToken(env){
  if(_saToken&&Date.now()<_saExp-60000)return _saToken;
  const sa=JSON.parse(env.FCM_SERVICE_ACCOUNT_JSON);
  const now=Math.floor(Date.now()/1000);
  const head=b64url(new TextEncoder().encode(JSON.stringify({alg:"RS256",typ:"JWT"})));
  const body=b64url(new TextEncoder().encode(JSON.stringify({iss:sa.client_email,
    scope:"https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging",
    aud:"https://oauth2.googleapis.com/token",iat:now,exp:now+3600})));
  const pem=sa.private_key.replace(/-----[^-]+-----/g,"").replace(/\s/g,"");
  const der=Uint8Array.from(atob(pem),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey("pkcs8",der,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["sign"]);
  const sig=await crypto.subtle.sign("RSASSA-PKCS1-v1_5",key,new TextEncoder().encode(`${head}.${body}`));
  const r=await fetch("https://oauth2.googleapis.com/token",{method:"POST",
    headers:{"Content-Type":"application/x-www-form-urlencoded"},
    body:new URLSearchParams({grant_type:"urn:ietf:params:oauth:grant-type:jwt-bearer",assertion:`${head}.${body}.${b64url(sig)}`})});
  if(!r.ok)throw new Error("sa_oauth_failed");
  const j=await r.json(); _saToken=j.access_token; _saExp=Date.now()+j.expires_in*1000; return _saToken;
}
const fv=v=>!v?null:v.stringValue??v.integerValue??v.booleanValue??
  (v.arrayValue?(v.arrayValue.values||[]).map(fv):v.mapValue?Object.fromEntries(Object.entries(v.mapValue.fields||{}).map(([k,x])=>[k,fv(x)])):v.timestampValue??null);
const fields=doc=>Object.fromEntries(Object.entries(doc?.fields||{}).map(([k,v])=>[k,fv(v)]));
async function fsGet(env,path){const t=await serviceAccountToken(env);
  const r=await fetch(`${FS}/${path}`,{headers:{Authorization:`Bearer ${t}`}});
  return r.ok?fields(await r.json()):null;}
async function fsPatch(env,path,obj){const t=await serviceAccountToken(env);
  const mask=Object.keys(obj).map(k=>`updateMask.fieldPaths=${k}`).join("&");
  const enc=v=>Array.isArray(v)?{arrayValue:{values:v.map(x=>({stringValue:String(x)}))}}:
    typeof v==="boolean"?{booleanValue:v}:{stringValue:String(v)};
  await fetch(`${FS}/${path}?${mask}`,{method:"PATCH",
    headers:{Authorization:`Bearer ${t}`,"Content-Type":"application/json"},
    body:JSON.stringify({fields:Object.fromEntries(Object.entries(obj).map(([k,v])=>[k,enc(v)]))})});}
async function isAdminUid(env,uid){return !!(await fsGet(env,`admins/${uid}`));}
async function sendFcm(env,uid,title,body,url){
  const user=await fsGet(env,`users/${uid}`); const tokens=(user?.fcmTokens||[]).filter(Boolean);
  if(!tokens.length)return{sent:0};
  const t=await serviceAccountToken(env); const bad=[]; let sent=0;
  for(const token of tokens.slice(0,10)){
    const r=await fetch(`https://fcm.googleapis.com/v1/projects/${PUSH_PROJECT}/messages:send`,{
      method:"POST",headers:{Authorization:`Bearer ${t}`,"Content-Type":"application/json"},
      body:JSON.stringify({message:{token,notification:{title,body},
        data:{url},android:{priority:"high",notification:{channel_id:"sudan_jobs"}}}})});
    if(r.ok)sent++; else{const e=await r.text();
      if(/UNREGISTERED|INVALID_ARGUMENT|registration-token-not-registered/i.test(e))bad.push(token);}
  }
  if(bad.length)await fsPatch(env,`users/${uid}`,{fcmTokens:tokens.filter(x=>!bad.includes(x))});
  return{sent,pruned:bad.length};
}
// POST /notify-message {chatId} — sender must be participant and lastSender,
// last message <5min old, 60s cooldown per chat (anti-spam).
async function handleNotifyMessage(request,env,claims){
  const{chatId}=await request.json().catch(()=>({}));
  if(!/^[\w-]{3,200}$/.test(chatId||""))return json({ok:false,error:"bad_chat"},400);
  const chat=await fsGet(env,`chats/${chatId}`); if(!chat)return json({ok:false,error:"not_found"},404);
  const parts=chat.participants||[];
  if(!parts.includes(claims.sub)&&!(await isAdminUid(env,claims.sub)))
    return json({ok:false,error:"forbidden"},403);
  if(chat.lastSender!==claims.sub)return json({ok:false,error:"not_last_sender"},409);
  const age=Date.now()-Date.parse(chat.lastAt||0);
  if(!(age>=0&&age<5*60000))return json({ok:false,error:"stale"},409);
  if(Date.now()-Date.parse(chat.lastNotifiedAt||0)<60000)
    return json({ok:true,sent:0,skipped:"cooldown"});
  const to=parts.find(p=>p!==claims.sub); if(!to)return json({ok:true,sent:0});
  const name=claims.sub===chat.ownerUid?chat.ownerName:chat.userName;
  const res=await sendFcm(env,to,`رسالة جديدة من ${name||"مستخدم"}`,
    String(chat.lastMessage||"لديك رسالة جديدة").slice(0,120),
    "https://akowdnet-beep.github.io/SudanJobs/");
  await fsPatch(env,`chats/${chatId}`,{lastNotifiedAt:new Date().toISOString()});
  return json({ok:true,...res});
}
// POST /notify-job {jobId} — job owner/admin only, once per job (notifiedAt
// marker), recipients = users with tokens and notifyJobs != false (cap 200).
async function handleNotifyJob(request,env,claims){
  const{jobId}=await request.json().catch(()=>({}));
  if(!/^[\w-]{3,200}$/.test(jobId||""))return json({ok:false,error:"bad_job"},400);
  const job=await fsGet(env,`jobs/${jobId}`); if(!job)return json({ok:false,error:"not_found"},404);
  if(job.uid!==claims.sub&&!(await isAdminUid(env,claims.sub)))
    return json({ok:false,error:"forbidden"},403);
  if(job.status!=="active")return json({ok:false,error:"not_active"},409);
  if(job.notifiedAt)return json({ok:true,sent:0,skipped:"already_notified"});
  await fsPatch(env,`jobs/${jobId}`,{notifiedAt:new Date().toISOString()});
  const t=await serviceAccountToken(env);
  const r=await fetch(`${FS}/users?pageSize=300`,{headers:{Authorization:`Bearer ${t}`}});
  const docs=r.ok?(await r.json()).documents||[]:[];
  let sent=0,count=0;
  for(const doc of docs){const uid=doc.name.split("/").pop();const u=fields(doc);
    if(uid===job.uid||u.notifyJobs===false||!(u.fcmTokens||[]).length)continue;
    if(++count>200)break;
    sent+=(await sendFcm(env,uid,"إعلان جديد في وظائف السودان",
      String(job.title||"وظيفة جديدة").slice(0,120),
      "https://akowdnet-beep.github.io/SudanJobs/")).sent;}
  return json({ok:true,sent,recipients:Math.min(count,200)});
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");
    if (origin && origin !== ALLOWED_ORIGIN) {
      return json({ ok: false, error: "origin_not_allowed" }, 403);
    }
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    const url = new URL(request.url);
    const isNotify = url.pathname === "/notify-message" || url.pathname === "/notify-job";
    if (isNotify && !env.FCM_SERVICE_ACCOUNT_JSON) {
      return json({ ok: false, error: "push_not_configured" }, 500);
    }
    if (!isNotify && (!env.GITHUB_TOKEN || !env.GITHUB_OWNER || !env.GITHUB_REPO)) {
      return json({ ok: false, error: "worker_not_configured" }, 500);
    }

    try {
      const authHeader = request.headers.get("Authorization") || "";
      const idToken = (authHeader.match(/^Bearer\s+(.+)$/i) || [])[1] || "";
      const claims = await requireAuth(request);

      if (request.method === "POST" && url.pathname === "/upload") {
        return await handleUpload(request, env, claims);
      }
      if (request.method === "GET" && url.pathname === "/download") {
        return await handleDownload(request, env, claims, idToken.trim());
      }
      if (request.method === "POST" && url.pathname === "/notify-message") {
        return await handleNotifyMessage(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/notify-job") {
        return await handleNotifyJob(request, env, claims);
      }
      return json({ ok: false, error: "not_found" }, 404);
    } catch (err) {
      const msg = String((err && err.message) || err);
      const authErrors = [
        "missing_token", "bad_token", "bad_token_header", "bad_audience",
        "bad_issuer", "bad_subject", "token_expired", "bad_iat",
        "bad_auth_time", "unknown_kid", "bad_signature",
      ];
      if (authErrors.includes(msg)) return json({ ok: false, error: "unauthorized" }, 401);
      return json({ ok: false, error: "internal_error" }, 500);
    }
  },
};
