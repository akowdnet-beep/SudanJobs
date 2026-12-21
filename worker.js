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
const ALLOWED_ORIGINS = new Set([ALLOWED_ORIGIN, "https://sudan-jobs-admin-internal.pages.dev"]);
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
    scope:"https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/androidpublisher",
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
const _genName=n=>!String(n||"").trim()||["مستخدم","صاحب الإعلان","user"].includes(String(n).trim());
async function profileOf(env,uid){ // merge accounts+users: name/photo may live in either
  const [a,u]=await Promise.all([fsGet(env,`accounts/${uid}`).catch(()=>null),fsGet(env,`users/${uid}`).catch(()=>null)]);
  const name=[a?.name,a?.displayName,a?.fullName,u?.name,u?.displayName,u?.fullName].find(x=>!_genName(x))||"";
  const thumb=String(u?.thumb||a?.thumb||u?.photo||a?.photo||"");
  const email=String(a?.email||u?.email||a?.mail||u?.mail||"");
  return {name:String(name),thumb:thumb.slice(0,60000),email};
}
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
        data:{url},android:{priority:"HIGH",notification:{channel_id:"jobs_alerts_high",notification_priority:"PRIORITY_HIGH",visibility:"PUBLIC",default_sound:true,default_vibrate_timings:true}}}})});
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
  let name=claims.sub===chat.ownerUid?chat.ownerName:chat.userName;
  if(_genName(name)) name=(await profileOf(env,claims.sub)).name||chat.lastSenderName||"";
  const res=await sendFcm(env,to,`رسالة جديدة من ${_genName(name)?"مستخدم":name}`,
    String(chat.lastMessage||"لديك رسالة جديدة").slice(0,120),
    `https://akowdnet-beep.github.io/SudanJobs/?chat=${encodeURIComponent(chatId)}`);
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



// POST /notify-review {jobId} — owner of a pending_review job alerts admins (FCM).
async function handleNotifyReview(request,env,claims){
  const{jobId}=await request.json().catch(()=>({}));
  if(!/^[\w-]{3,200}$/.test(jobId||""))return json({ok:false,error:"bad_job"},400);
  const job=await fsGet(env,`jobs/${jobId}`); if(!job)return json({ok:false,error:"not_found"},404);
  if(job.uid!==claims.sub&&!(await isAdminUid(env,claims.sub)))return json({ok:false,error:"forbidden"},403);
  if(job.status!=="pending_review")return json({ok:true,sent:0,skipped:"not_pending"});
  if(Date.now()-Date.parse(job.reviewNotifiedAt||0)<60000)return json({ok:true,sent:0,skipped:"cooldown"});
  await fsPatch(env,`jobs/${jobId}`,{reviewNotifiedAt:new Date().toISOString()});
  const t=await serviceAccountToken(env);
  const r=await fetch(`${FS}/admins?pageSize=50`,{headers:{Authorization:`Bearer ${t}`}});
  const docs=r.ok?(await r.json()).documents||[]:[];
  let sent=0;
  for(const doc of docs){const uid=doc.name.split("/").pop();
    sent+=(await sendFcm(env,uid,"إعلان جديد بانتظار المراجعة",String(job.title||"").slice(0,120),"https://akowdnet-beep.github.io/SudanJobs/")).sent;}
  return json({ok:true,sent,admins:docs.length});
}
// POST /notify-decision {jobId,decision} — admin only; FCM to job owner.
async function handleNotifyDecision(request,env,claims){
  if(!(await isAdminUid(env,claims.sub)))return json({ok:false,error:"forbidden"},403);
  const{jobId,decision}=await request.json().catch(()=>({}));
  if(!/^[\w-]{3,200}$/.test(jobId||"")||!["approved","rejected"].includes(decision))return json({ok:false,error:"bad_request"},400);
  const job=await fsGet(env,`jobs/${jobId}`); if(!job)return json({ok:false,error:"not_found"},404);
  if(!job.uid||job.uid==="admin")return json({ok:true,sent:0});
  const res=await sendFcm(env,job.uid,decision==="approved"?"تمت الموافقة على إعلانك ✅":"رُفض إعلانك ⛔",
    String(job.title||"").slice(0,120),"https://akowdnet-beep.github.io/SudanJobs/");
  return json({ok:true,...res});
}
// POST /notify-broadcast {title,body} — admin only; FCM to all users with tokens (cap 1000).
async function handleNotifyBroadcast(request,env,claims){
  if(!(await isAdminUid(env,claims.sub)))return json({ok:false,error:"forbidden"},403);
  const d=await request.json().catch(()=>({}));
  const title=String(d.title||"").trim().slice(0,80), body=String(d.body||"").trim().slice(0,500);
  if(!title||!body)return json({ok:false,error:"bad_request"},400);
  const t=await serviceAccountToken(env);
  let sent=0,count=0,pageToken="";
  for(let page=0;page<4&&count<1000;page++){
    const r=await fetch(`${FS}/users?pageSize=300${pageToken?`&pageToken=${encodeURIComponent(pageToken)}`:""}`,{headers:{Authorization:`Bearer ${t}`}});
    if(!r.ok)break; const j=await r.json(); const docs=j.documents||[];
    for(const doc of docs){const uid=doc.name.split("/").pop();const u=fields(doc);
      if(!(u.fcmTokens||[]).length)continue; if(++count>1000)break;
      sent+=(await sendFcm(env,uid,title,body,"https://akowdnet-beep.github.io/SudanJobs/")).sent;}
    pageToken=j.nextPageToken||""; if(!pageToken)break;
  }
  return json({ok:true,sent,recipients:Math.min(count,1000)});
}

// ===== Stars: balance, Play purchase verification, featured ads, admin gifts =====
// All balance mutations happen here (service account). Clients only READ
// wallets/{uid} and starLedger (Firestore rules deny client writes).
// Extra env (optional): PLAY_PACKAGE_NAME (default akwdnet.jobs). The service
// account must be granted access in Play Console for purchase verification.
const STARS_DEFAULTS = {
  enabled: true, purchaseEnabled: true, featureEnabled: true, adFreeEnabled: true,
  featureCost: 10, featureDays: 7, offerText: "",
  featurePackages: [
    { id: "soft_3", name: "ناعمة ملونة", stars: 5, days: 3, theme: "soft", ribbon: false, sparkle: false, active: true },
    { id: "gold_7", name: "ذهبية فاخرة", stars: 10, days: 7, theme: "gold", ribbon: true, sparkle: true, active: true },
    { id: "royal_14", name: "ملكية", stars: 18, days: 14, theme: "royal", ribbon: true, sparkle: true, active: true },
    { id: "midnight_30", name: "منتصف الليل", stars: 35, days: 30, theme: "midnight", ribbon: true, sparkle: true, active: true },
  ],
  adFreePackages: [
    { id: "noads_30", name: "إيقاف الإعلانات شهر", stars: 50, days: 30, active: true },
    { id: "noads_365", name: "إيقاف الإعلانات سنة", stars: 300, days: 365, active: true },
  ],
  packages: [
    { productId: "stars_10", stars: 10, bonus: 0, priceLabel: "", offerLabel: "", active: true },
    { productId: "stars_30", stars: 30, bonus: 5, priceLabel: "", offerLabel: "عرض: +5 نجوم هدية", active: true },
    { productId: "stars_100", stars: 100, bonus: 25, priceLabel: "", offerLabel: "عرض: +25 نجمة هدية", active: true },
    { productId: "stars_300", stars: 300, bonus: 100, priceLabel: "", offerLabel: "الأفضل قيمة: +100 نجمة هدية", active: true },
  ],
};
function normalizeStarsSettings(raw) {
  const s = { ...STARS_DEFAULTS, ...(raw || {}) };
  s.enabled = s.enabled !== false;
  s.purchaseEnabled = s.purchaseEnabled !== false;
  s.featureEnabled = s.featureEnabled !== false;
  s.adFreeEnabled = s.adFreeEnabled !== false;
  s.featureCost = Math.min(100000, Math.max(0, Math.floor(Number(s.featureCost)) || 0));
  s.featureDays = Math.min(365, Math.max(1, Math.floor(Number(s.featureDays)) || 7));
  s.offerText = String(s.offerText || "").slice(0, 200);
  const pkgs = Array.isArray(s.packages) && s.packages.length ? s.packages : STARS_DEFAULTS.packages;
  s.packages = pkgs.slice(0, 20).map((p) => ({
    productId: String(p?.productId || "").trim(),
    stars: Math.min(1000000, Math.max(0, Math.floor(Number(p?.stars)) || 0)),
    bonus: Math.min(1000000, Math.max(0, Math.floor(Number(p?.bonus)) || 0)),
    priceLabel: String(p?.priceLabel || "").slice(0, 60),
    offerLabel: String(p?.offerLabel || "").slice(0, 120),
    active: p?.active !== false,
  })).filter((p) => /^[a-z0-9_.-]{1,64}$/.test(p.productId) && p.stars > 0);
  const fp = Array.isArray(s.featurePackages) && s.featurePackages.length
    ? s.featurePackages : STARS_DEFAULTS.featurePackages;
  s.featurePackages = fp.slice(0, 20).map((x) => ({
    id: String(x?.id || "").trim(),
    name: String(x?.name || "").slice(0, 60) || "باقة تمييز",
    stars: Math.min(100000, Math.max(0, Math.floor(Number(x?.stars)) || 0)),
    days: Math.min(365, Math.max(1, Math.floor(Number(x?.days)) || 1)),
    theme: ["gold", "soft", "royal", "midnight"].includes(x?.theme) ? x.theme : "gold",
    ribbon: x?.ribbon === true, sparkle: x?.sparkle === true, active: x?.active !== false,
  })).filter((x) => /^[a-z0-9_-]{1,64}$/.test(x.id));
  const af = Array.isArray(s.adFreePackages) && s.adFreePackages.length
    ? s.adFreePackages : STARS_DEFAULTS.adFreePackages;
  s.adFreePackages = af.slice(0, 20).map((x) => ({
    id: String(x?.id || "").trim(),
    name: String(x?.name || "").slice(0, 60) || "إيقاف الإعلانات",
    stars: Math.min(100000, Math.max(0, Math.floor(Number(x?.stars)) || 0)),
    days: Math.min(3650, Math.max(1, Math.floor(Number(x?.days)) || 1)),
    active: x?.active !== false,
  })).filter((x) => /^[a-z0-9_-]{1,64}$/.test(x.id));
  return s;
}
const adFreePackage = (settings, id) =>
  settings.adFreePackages.find((x) => x.id === id && x.active) || null;
const featurePackage = (settings, id) =>
  settings.featurePackages.find((x) => x.id === id && x.active) || null;
const starsPackage = (settings, productId) =>
  settings.packages.find((p) => p.productId === productId && p.active) || null;
const featuredUntilFrom = (nowMs, days, currentUntilMs) =>
  Math.max(nowMs, Number(currentUntilMs) || 0) + days * 86400000;

const encVal = (v) =>
  v && typeof v === "object" && typeof v.__ts === "string" ? { timestampValue: v.__ts }
  : v === null || v === undefined ? { nullValue: null }
  : typeof v === "boolean" ? { booleanValue: v }
  : typeof v === "number" ? (Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v })
  : Array.isArray(v) ? { arrayValue: { values: v.map(encVal) } }
  : typeof v === "object" ? { mapValue: { fields: Object.fromEntries(Object.entries(v).map(([k, x]) => [k, encVal(x)])) } }
  : { stringValue: String(v) };
const docName = (path) =>
  `projects/${PUSH_PROJECT}/databases/(default)/documents/${path}`;
async function fsGetRaw(env, path) {
  const t = await serviceAccountToken(env);
  const r = await fetch(`${FS}/${path}`, { headers: { Authorization: `Bearer ${t}` } });
  if (r.status === 404) return null;
  if (!r.ok) throw new Error("firestore_read_failed");
  const d = await r.json();
  return { data: fields(d), updateTime: d.updateTime };
}
async function fsCommit(env, writes) {
  const t = await serviceAccountToken(env);
  const r = await fetch(`${FS}:commit`, {
    method: "POST",
    headers: { Authorization: `Bearer ${t}`, "Content-Type": "application/json" },
    body: JSON.stringify({ writes }),
  });
  return r;
}
const writeDoc = (path, obj, precondition) => ({
  update: { name: docName(path), fields: Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, encVal(v)])) },
  updateMask: { fieldPaths: Object.keys(obj) },
  ...(precondition ? { currentDocument: precondition } : {}),
});
const ledgerWrite = (entry) => writeDoc(`starLedger/${crypto.randomUUID()}`, {
  ...entry, createdAt: new Date().toISOString(),
}, { exists: false });
async function loadStarsSettings(env) {
  const doc = await fsGetRaw(env, "settings/stars");
  return normalizeStarsSettings(doc?.data);
}
// Credit/debit a wallet atomically (updateTime precondition + retry).
// mutate(balance) -> {delta, extraWrites(walletObj,balanceAfter), result} or {error,status}
async function walletTransact(env, uid, mutate) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const w = await fsGetRaw(env, `wallets/${uid}`);
    const balance = Math.floor(Number(w?.data?.balance)) || 0;
    const plan = await mutate(balance, w);
    if (plan.error) return plan;
    const after = balance + plan.delta;
    if (after < 0) return { error: "insufficient_stars", status: 409, balance };
    const walletObj = { balance: after, updatedAt: new Date().toISOString(), ...(plan.walletExtra || {}) };
    const writes = [
      writeDoc(`wallets/${uid}`, walletObj, w ? { updateTime: w.updateTime } : { exists: false }),
      ...(plan.writes ? plan.writes(after) : []),
      ledgerWrite({ uid, delta: plan.delta, balanceAfter: after, ...plan.ledger }),
    ];
    const r = await fsCommit(env, writes);
    if (r.ok) return { ok: true, balance: after, ...(plan.result || {}) };
    if (r.status !== 409 && r.status !== 400) throw new Error("firestore_commit_failed");
    // precondition conflict -> re-read and retry (also covers purchase idempotency)
    if (plan.onConflict) { const c = await plan.onConflict(); if (c) return c; }
  }
  return { error: "conflict_retry", status: 409 };
}
const starsErr = (plan) => json({ ok: false, error: plan.error, balance: plan.balance }, plan.status || 400);

// POST /stars/feature {jobId} — owner spends stars, extends featuredUntil.
async function handleStarsFeature(request, env, claims) {
  const { jobId, packageId } = await request.json().catch(() => ({}));
  if (!/^[\w-]{3,200}$/.test(jobId || "")) return json({ ok: false, error: "bad_job" }, 400);
  const settings = await loadStarsSettings(env);
  if (!settings.enabled || !settings.featureEnabled)
    return json({ ok: false, error: "feature_disabled" }, 403);
  const job = await fsGetRaw(env, `jobs/${jobId}`);
  if (!job) return json({ ok: false, error: "not_found" }, 404);
  if (job.data.uid !== claims.sub) return json({ ok: false, error: "forbidden" }, 403);
  if (job.data.status !== "active") return json({ ok: false, error: "not_active" }, 409);
  const pack = packageId ? featurePackage(settings, packageId)
    : (settings.featurePackages.find((x) => x.active) ||
       { id: "legacy", name: "تمييز", stars: settings.featureCost, days: settings.featureDays,
         theme: "gold", ribbon: true, sparkle: true });
  if (!pack) return json({ ok: false, error: "unknown_feature_package" }, 400);
  const untilMs = featuredUntilFrom(Date.now(), pack.days,
    Date.parse(job.data.featuredUntil || "") || 0);
  const until = new Date(untilMs).toISOString();
  const plan = await walletTransact(env, claims.sub, async (balance) => {
    if (balance < pack.stars)
      return { error: "insufficient_stars", status: 409, balance, cost: pack.stars };
    return {
      delta: -pack.stars,
      writes: () => [writeDoc(`jobs/${jobId}`,
        { featured: true, featuredUntil: until, featuredBy: "stars",
          featuredPackageId: pack.id, featuredPackageName: pack.name,
          featuredTheme: pack.theme, featuredRibbon: pack.ribbon,
          featuredSparkle: pack.sparkle },
        { updateTime: job.updateTime })],
      ledger: { type: "feature", jobId, jobTitle: String(job.data.title || "").slice(0, 120),
        featureDays: pack.days, featuredUntil: until, packageId: pack.id,
        packageName: pack.name, theme: pack.theme },
      result: { featuredUntil: until, cost: pack.stars, package: pack },
    };
  });
  return plan.ok ? json({ ok: true, balance: plan.balance, featuredUntil: plan.featuredUntil, cost: plan.cost, package: plan.package })
    : starsErr(plan);
}

// POST /stars/gift {uid, amount, note} — admin only; amount may be negative (deduct).
async function handleStarsGift(request, env, claims) {
  if (!(await isAdminUid(env, claims.sub))) return json({ ok: false, error: "forbidden" }, 403);
  const { uid, amount, note } = await request.json().catch(() => ({}));
  const amt = Math.floor(Number(amount));
  if (!/^[A-Za-z0-9_-]{6,128}$/.test(uid || "") || !amt || Math.abs(amt) > 100000)
    return json({ ok: false, error: "bad_gift" }, 400);
  const plan = await walletTransact(env, uid, async () => ({
    delta: amt,
    ledger: { type: amt > 0 ? "gift" : "admin_deduct", byAdmin: claims.sub,
      note: String(note || "").slice(0, 200) },
  }));
  return plan.ok ? json({ ok: true, uid, balance: plan.balance }) : starsErr(plan);
}

// POST /stars/transfer {to, amount, note?} — any signed-in user gifts stars
// from their own balance to another user, addressed by email or UID.
// Atomic: sender debit + recipient credit + both ledger entries + recipient
// bell notification commit together (preconditions + retry on conflict).
async function resolveRecipient(env, to) {
  const raw = String(to || "").trim();
  if (raw.includes("@")) {
    const email = raw.toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
    const t = await serviceAccountToken(env);
    // Search BOTH accounts and users: many users exist only in users/
    // (that was why email gifting failed while UID worked).
    for (const coll of ["accounts", "users"]) {
      let pageToken = "";
      for (let page = 0; page < 4; page++) {
        const r = await fetch(`${FS}/${coll}?pageSize=1000${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`,
          { headers: { Authorization: `Bearer ${t}` } });
        if (!r.ok) break;
        const j = await r.json();
        for (const doc of j.documents || []) {
          const a = fields(doc);
          const em = String(a.email || a.mail || a.emailAddress || "").trim().toLowerCase();
          if (em === email) {
            const uid2=doc.name.split("/").pop(), prof=await profileOf(env,uid2);
            return { uid: uid2, email: em, name: prof.name || String(a.name || a.displayName || a.fullName || ""), thumb: prof.thumb };
          }
        }
        pageToken = j.nextPageToken || "";
        if (!pageToken) break;
      }
    }
    return null;
  }
  if (!/^[A-Za-z0-9_-]{6,128}$/.test(raw)) return null;
  const prof = await profileOf(env, raw);
  if (prof.email || prof.name || prof.thumb) return { uid: raw, email: prof.email, name: prof.name, thumb: prof.thumb };
  const acc = await fsGet(env, `accounts/${raw}`), usr = acc ? null : await fsGet(env, `users/${raw}`);
  if (acc || usr) return { uid: raw, email: prof.email, name: prof.name, thumb: prof.thumb };
  return null;
}
async function handleStarsTransfer(request, env, claims) {
  const { to, amount, note } = await request.json().catch(() => ({}));
  const amt = Math.floor(Number(amount));
  if (!amt || amt < 1 || amt > 100000) return json({ ok: false, error: "bad_amount" }, 400);
  const settings = await loadStarsSettings(env);
  if (!settings.enabled) return json({ ok: false, error: "stars_disabled" }, 403);
  const rcpt = await resolveRecipient(env, to);
  if (!rcpt) return json({ ok: false, error: "recipient_not_found" }, 404);
  if (rcpt.uid === claims.sub) return json({ ok: false, error: "self_gift" }, 400);
  const noteTxt = String(note || "").slice(0, 200);
  const fromEmail = String(claims.email || "");
  const senderProf = await profileOf(env, claims.sub);
  const senderName = String(senderProf.name || fromEmail.split("@")[0] || "مستخدم");
  const senderThumb = senderProf.thumb || "";
  const chatId = "gift_" + [claims.sub, rcpt.uid].sort().join("_");
  const giftText = `🎁 أهديتك ${amt} ⭐ من النجوم${noteTxt ? " — " + noteTxt : ""}`;
  for (let attempt = 0; attempt < 4; attempt++) {
    const [sw, rw, chatRaw] = await Promise.all([
      fsGetRaw(env, `wallets/${claims.sub}`), fsGetRaw(env, `wallets/${rcpt.uid}`),
      fsGetRaw(env, `chats/${chatId}`)]);
    const sBal = Math.floor(Number(sw?.data?.balance)) || 0;
    const rBal = Math.floor(Number(rw?.data?.balance)) || 0;
    if (sBal < amt) return json({ ok: false, error: "insufficient_stars", balance: sBal }, 409);
    const now = new Date().toISOString();
    const writes = [
      writeDoc(`wallets/${claims.sub}`, { balance: sBal - amt, updatedAt: now },
        sw ? { updateTime: sw.updateTime } : { exists: false }),
      writeDoc(`wallets/${rcpt.uid}`, { balance: rBal + amt, updatedAt: now },
        rw ? { updateTime: rw.updateTime } : { exists: false }),
      ledgerWrite({ uid: claims.sub, delta: -amt, balanceAfter: sBal - amt,
        type: "gift_sent", toUid: rcpt.uid, toEmail: rcpt.email, note: noteTxt }),
      ledgerWrite({ uid: rcpt.uid, delta: amt, balanceAfter: rBal + amt,
        type: "gift_received", fromUid: claims.sub, fromEmail, note: noteTxt }),
      writeDoc(`notifications/${crypto.randomUUID()}`, {
        audience: "user", recipientUid: rcpt.uid, senderUid: claims.sub, senderName, senderThumb,
        type: "stars_gift", title: "🎁 وصلك إهداء نجوم", chatId, amount: amt, note: noteTxt,
        body: `أهداك ${senderName} ${amt} ⭐${noteTxt ? " — " + noteTxt : ""}. رصيدك الآن ${rBal + amt} نجمة.`,
        readBy: [], createdAt: { __ts: now } }, { exists: false }),
      // Direct chat message from sender to recipient (same atomic commit),
      // so the gift arrives in Messages with unread badge, not only bell.
      // Identity fields are ALWAYS (re)written: a chat created by an older
      // merge without ownerUid/userUid/lastSender was invisible in the
      // Messages list (renderChats filters on lastSender / names).
      writeDoc(`chats/${chatId}`, {
        jobId: "", jobTitle: "🎁 إهداء نجوم",
        ownerUid: rcpt.uid, ownerName: rcpt.name || rcpt.email.split("@")[0] || "مستخدم", ownerThumb: rcpt.thumb || "",
        userUid: claims.sub, userName: senderName, userThumb: senderThumb,
        lastSenderName: senderName, lastSenderThumb: senderThumb,
        ...(chatRaw ? {} : { createdAt: { __ts: now } }),
        participants: [rcpt.uid, claims.sub],
        lastMessage: giftText.slice(0, 80), lastSender: claims.sub, lastAt: { __ts: now },
        reads: { ...(chatRaw?.data?.reads || {}), [claims.sub]: { __ts: now } },
        unread: { ...(chatRaw?.data?.unread || {}),
          [claims.sub]: 0,
          [rcpt.uid]: (Math.floor(Number(chatRaw?.data?.unread?.[rcpt.uid])) || 0) + 1 },
      }, chatRaw ? { updateTime: chatRaw.updateTime } : { exists: false }),
      writeDoc(`chats/${chatId}/messages/${crypto.randomUUID()}`, {
        uid: claims.sub, senderUid: claims.sub, senderName, senderThumb,
        text: giftText, type: "stars_gift", amount: amt, note: noteTxt,
        createdAt: { __ts: now },
      }, { exists: false }),
    ];
    const r = await fsCommit(env, writes);
    if (r.ok) {
      // Phone push (FCM) to the recipient — previously missing, so gifts
      // never rang the phone. Best-effort: stars/chat already committed,
      // a push failure must not fail the gift. Deep-link opens the chat.
      let push = { sent: 0 };
      try {
        push = await sendFcm(env, rcpt.uid, "🎁 وصلك إهداء نجوم",
          `${senderName} أهداك ${amt} ⭐${noteTxt ? " — " + noteTxt : ""}`,
          `https://akowdnet-beep.github.io/SudanJobs/?chat=${encodeURIComponent(chatId)}`);
      } catch (e) { push = { sent: 0, error: "push_failed" }; }
      return json({ ok: true, balance: sBal - amt, sent: amt, chatId, push,
        to: { uid: rcpt.uid, email: rcpt.email, name: rcpt.name } });
    }
    if (r.status !== 409 && r.status !== 400) throw new Error("firestore_commit_failed");
  }
  return json({ ok: false, error: "conflict_retry" }, 409);
}


async function sha256Hex(s) {
  const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
// POST /stars/verify-purchase {productId, purchaseToken, orderId}
// Verifies with Google Play Developer API, credits stars+bonus ONCE per token
// (starPurchases/{sha256(token)} created in the same atomic commit), then
// consumes the purchase so the user can buy the same pack again.
async function handleStarsVerifyPurchase(request, env, claims) {
  const { productId, purchaseToken } = await request.json().catch(() => ({}));
  if (!/^[a-z0-9_.-]{1,64}$/.test(productId || "") ||
      typeof purchaseToken !== "string" || purchaseToken.length < 10 || purchaseToken.length > 4096)
    return json({ ok: false, error: "bad_purchase" }, 400);
  const settings = await loadStarsSettings(env);
  if (!settings.enabled || !settings.purchaseEnabled)
    return json({ ok: false, error: "purchase_disabled" }, 403);
  const pack = starsPackage(settings, productId);
  if (!pack) return json({ ok: false, error: "unknown_product" }, 400);
  const pkgName = env.PLAY_PACKAGE_NAME || "akwdnet.jobs";
  const t = await serviceAccountToken(env);
  const base = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${pkgName}/purchases/products/${encodeURIComponent(productId)}/tokens/${encodeURIComponent(purchaseToken)}`;
  const vr = await fetch(base, { headers: { Authorization: `Bearer ${t}` } });
  if (vr.status === 404 || vr.status === 410)
    return json({ ok: false, error: "purchase_not_found" }, 400);
  if (!vr.ok) return json({ ok: false, error: "play_verify_unavailable" }, 502);
  const purchase = await vr.json();
  if (purchase.purchaseState !== 0) // 0=purchased, 1=canceled, 2=pending
    return json({ ok: false, error: purchase.purchaseState === 2 ? "purchase_pending" : "purchase_canceled" }, 409);
  if (purchase.obfuscatedExternalAccountId &&
      purchase.obfuscatedExternalAccountId !== claims.sub)
    return json({ ok: false, error: "purchase_other_account" }, 403);
  const total = pack.stars + pack.bonus;
  const purchaseDocId = await sha256Hex(purchaseToken);
  const already = async () => {
    const prev = await fsGetRaw(env, `starPurchases/${purchaseDocId}`);
    if (!prev) return null;
    if (prev.data.uid !== claims.sub)
      return { error: "purchase_other_account", status: 403 };
    const w = await fsGetRaw(env, `wallets/${claims.sub}`);
    return { ok: true, alreadyCredited: true,
      balance: Math.floor(Number(w?.data?.balance)) || 0, credited: Number(prev.data.credited) || 0 };
  };
  const prev = await already();
  if (prev) return prev.ok ? json(prev) : starsErr(prev);
  const plan = await walletTransact(env, claims.sub, async () => ({
    delta: total,
    writes: () => [writeDoc(`starPurchases/${purchaseDocId}`, {
      uid: claims.sub, productId, orderId: String(purchase.orderId || "").slice(0, 128),
      credited: total, stars: pack.stars, bonus: pack.bonus,
      purchaseTimeMillis: String(purchase.purchaseTimeMillis || ""),
      createdAt: new Date().toISOString(),
    }, { exists: false })],
    ledger: { type: "purchase", productId, orderId: String(purchase.orderId || "").slice(0, 128),
      stars: pack.stars, bonus: pack.bonus },
    result: { credited: total },
    onConflict: already,
  }));
  if (!plan.ok) return starsErr(plan);
  // Consume after crediting; failure is harmless (client also consumes, and
  // re-verification is idempotent via starPurchases).
  let consumed = purchase.consumptionState === 1;
  if (!consumed) {
    const cr = await fetch(`${base}:consume`, { method: "POST", headers: { Authorization: `Bearer ${t}` } });
    consumed = cr.ok;
  }
  return json({ ok: true, balance: plan.balance, credited: plan.credited ?? total,
    alreadyCredited: !!plan.alreadyCredited, consumed });
}
// POST /stars/ad-free {packageId} — spend stars, ad-free starts immediately
// (banner + interstitial hidden in the Android wrapper). Renewals stack.
async function handleStarsAdFree(request, env, claims) {
  const { packageId } = await request.json().catch(() => ({}));
  const settings = await loadStarsSettings(env);
  if (!settings.enabled || !settings.adFreeEnabled)
    return json({ ok: false, error: "adfree_disabled" }, 403);
  const pack = adFreePackage(settings, packageId || "");
  if (!pack) return json({ ok: false, error: "unknown_adfree_package" }, 400);
  const plan = await walletTransact(env, claims.sub, async (balance, w) => {
    if (balance < pack.stars)
      return { error: "insufficient_stars", status: 409, balance, cost: pack.stars };
    const untilMs = featuredUntilFrom(Date.now(), pack.days,
      Date.parse(w?.data?.adFreeUntil || "") || 0);
    const until = new Date(untilMs).toISOString();
    return {
      delta: -pack.stars,
      walletExtra: { adFreeUntil: until, adFreePackageId: pack.id,
        adFreePackageName: pack.name, adFreeBy: "stars" },
      ledger: { type: "adfree", packageId: pack.id, packageName: pack.name,
        adFreeDays: pack.days, adFreeUntil: until },
      result: { adFreeUntil: until, cost: pack.stars, package: pack },
    };
  });
  return plan.ok ? json({ ok: true, balance: plan.balance, adFreeUntil: plan.adFreeUntil, cost: plan.cost, package: plan.package })
    : starsErr(plan);
}

// POST /stars/ad-free-admin {uid, action:"gift"|"extend"|"cancel", packageId?, days?, note?}
// Admin only, free of charge. gift/extend stack days; cancel ends it now.
async function handleStarsAdFreeAdmin(request, env, claims) {
  if (!(await isAdminUid(env, claims.sub))) return json({ ok: false, error: "forbidden" }, 403);
  const { uid, action, packageId, days, note } = await request.json().catch(() => ({}));
  if (!/^[A-Za-z0-9_-]{6,128}$/.test(uid || "") ||
      !["gift", "extend", "cancel"].includes(action))
    return json({ ok: false, error: "bad_adfree_admin" }, 400);
  const settings = await loadStarsSettings(env);
  const pack = packageId ? adFreePackage(settings, packageId) : null;
  if (packageId && !pack) return json({ ok: false, error: "unknown_adfree_package" }, 400);
  const addDays = action === "cancel" ? 0
    : Math.min(3650, Math.max(1, Math.floor(Number(days)) || pack?.days || 30));
  const plan = await walletTransact(env, uid, async (balance, w) => {
    const untilMs = action === "cancel" ? Date.now()
      : featuredUntilFrom(Date.now(), addDays, Date.parse(w?.data?.adFreeUntil || "") || 0);
    const until = new Date(untilMs).toISOString();
    return {
      delta: 0,
      walletExtra: { adFreeUntil: until,
        adFreePackageId: pack?.id || w?.data?.adFreePackageId || "",
        adFreePackageName: pack?.name || w?.data?.adFreePackageName || "",
        adFreeBy: action === "cancel" ? "admin_cancel" : "admin_gift" },
      ledger: { type: action === "cancel" ? "adfree_cancel" : "adfree_gift",
        byAdmin: claims.sub, packageId: pack?.id || "", packageName: pack?.name || "",
        adFreeDays: addDays, adFreeUntil: until, note: String(note || "").slice(0, 200) },
      result: { adFreeUntil: until },
    };
  });
  return plan.ok ? json({ ok: true, uid, balance: plan.balance, adFreeUntil: plan.adFreeUntil,
      adFreeActive: Date.parse(plan.adFreeUntil) > Date.now() }) : starsErr(plan);
}

// GET|POST /stars/status — own balance + ad-free state. The Android wrapper
// calls this with the user's ID token (passed by the web app after sign-in)
// so banner/interstitial hiding cannot be forged locally.
async function handleStarsStatus(env, claims) {
  const w = await fsGetRaw(env, `wallets/${claims.sub}`);
  const until = w?.data?.adFreeUntil || "";
  return json({ ok: true,
    balance: Math.floor(Number(w?.data?.balance)) || 0,
    adFreeUntil: until, adFreeActive: Date.parse(until || "") > Date.now() });
}
export const __starsTest = { normalizeStarsSettings, starsPackage, featurePackage, adFreePackage, featuredUntilFrom, encVal, STARS_DEFAULTS };

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");
    if (origin && !ALLOWED_ORIGINS.has(origin)) {
      return json({ ok: false, error: "origin_not_allowed" }, 403);
    }
    if (request.method === "OPTIONS") {
      const h = corsHeaders();
      if (origin && ALLOWED_ORIGINS.has(origin)) h["Access-Control-Allow-Origin"] = origin;
      return new Response(null, { status: 204, headers: h });
    }
    const res = await routeStarsAware(request, env);
    if (origin && ALLOWED_ORIGINS.has(origin) && origin !== ALLOWED_ORIGIN) {
      const h = new Headers(res.headers);
      h.set("Access-Control-Allow-Origin", origin);
      return new Response(res.body, { status: res.status, headers: h });
    }
    return res;
  },
};
async function routeStarsAware(request, env) {
    const url = new URL(request.url);
    const isNotify = url.pathname.startsWith("/notify-");
    const isStars = url.pathname.startsWith("/stars/");
    if ((isNotify || isStars) && !env.FCM_SERVICE_ACCOUNT_JSON) {
      return json({ ok: false, error: "push_not_configured" }, 500);
    }
    if (!isNotify && !isStars && (!env.GITHUB_TOKEN || !env.GITHUB_OWNER || !env.GITHUB_REPO)) {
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
      if (request.method === "POST" && url.pathname === "/notify-review") {
        return await handleNotifyReview(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/notify-decision") {
        return await handleNotifyDecision(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/notify-broadcast") {
        return await handleNotifyBroadcast(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/stars/feature") {
        return await handleStarsFeature(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/stars/gift") {
        return await handleStarsGift(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/stars/transfer") {
        return await handleStarsTransfer(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/stars/ad-free") {
        return await handleStarsAdFree(request, env, claims);
      }
      if (request.method === "POST" && url.pathname === "/stars/ad-free-admin") {
        return await handleStarsAdFreeAdmin(request, env, claims);
      }
      if ((request.method === "GET" || request.method === "POST") && url.pathname === "/stars/status") {
        return await handleStarsStatus(env, claims);
      }
      if (request.method === "POST" && url.pathname === "/stars/verify-purchase") {
        return await handleStarsVerifyPurchase(request, env, claims);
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
    }
