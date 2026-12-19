// Reader-only deployment. Do not mount this on the existing owner app.
import {identityConfig,beginAuthorization,tokenExchange,verifyJwt,encryptJson,decryptJson,sameString} from "./oidc.mjs";
import {memberStore} from "./member-store.mjs";
const FLOW="__Host-staticid-reader-flow",SESSION="__Host-staticid-reader-session";
const hdr={"Cache-Control":"private, no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff"};
const json=(obj,status=200)=>new Response(JSON.stringify(obj),{status,headers:{...hdr,"Content-Type":"application/json; charset=utf-8"}});
const redirect=(url)=>new Response(null,{status:303,headers:{...hdr,Location:url}});
const cookie=(name,value,seconds)=>name+"="+value+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="+seconds;
function readCookie(request,name){return (request.headers.get("Cookie")||"").split(";").map(s=>s.trim()).find(s=>s.startsWith(name+"="))?.slice(name.length+1)||"";}
function config(env){
 // Separate reader-specific secrets and exact registered origin. Dummy owner UUID is
 // used only to satisfy the unchanged OIDC config validator; it grants no rights.
 return identityConfig({STATIC_ID_ISSUER:env.STATIC_ID_READER_ISSUER,STATIC_ID_APP_ORIGIN:env.STATIC_ID_READER_ORIGIN,STATIC_ID_CLIENT_ID:env.STATIC_ID_READER_CLIENT_ID,STATIC_ID_CLIENT_SECRET:env.STATIC_ID_READER_CLIENT_SECRET,STATIC_ID_COOKIE_KEY:env.STATIC_ID_READER_COOKIE_KEY,STATIC_ID_OWNER_SUB:"00000000-0000-0000-0000-000000000000"});
}
function originOK(request,c){return new URL(request.url).origin===c.origin;}
export async function readerIdentity(request,env,fetcher=fetch){
 try{
  const c=config(env);if(!originOK(request,c))return null;
  const seal=readCookie(request,SESSION);if(!seal)return null;
  const s=await decryptJson(seal,c,"reader-session");
  if(!s||s.emailVerified!==true||typeof s.email!=="string"||!Number.isFinite(s.expires)||s.expires<=Date.now())return null;
  const jwt=await verifyJwt(s.accessToken,{issuer:c.issuer,audience:"authenticated",expectedClientId:c.clientId,fetcher});
  if(!sameString(jwt.sub,s.subject)||jwt.exp*1000<s.expires)return null;
  return {subject:jwt.sub,email:s.email,emailVerified:true};
 }catch{return null;}
}
export async function requireReaderGrant(request,env,app,capability,fetcher=fetch){
 try{
  const i=await readerIdentity(request,env,fetcher);if(!i)return false;
  if(!["GET","HEAD","OPTIONS"].includes(request.method)&&request.headers.get("Origin")!==new URL(request.url).origin)return false;
  return await memberStore(env.STATIC_ID_MEMBERS).hasGrant(i.subject,app,capability)===true;
 }catch{return false;}
}
export async function handleReaderOAuth(request,env,{fetcher=fetch,limit}={}){
 const url=new URL(request.url);
 if(!url.pathname.startsWith("/api/static-id/"))return null;
 let c;try{c=config(env);if(!originOK(request,c))return json({error:"Unrecognized origin"},403);}catch{return json({error:"Reader sign-in unavailable"},503);}
 try{
  if(url.pathname==="/api/static-id/login"&&request.method==="GET"){
   if(typeof limit!=="function"||await limit(request,"reader-login")!==true)return json({error:"Please try again later"},429);
   const flow=await beginAuthorization(c);
   const seal=await encryptJson({state:flow.state,nonce:flow.nonce,verifier:flow.verifier,expires:Date.now()+600000},c,"reader-flow");
   const r=redirect(flow.url);r.headers.append("Set-Cookie",cookie(FLOW,seal,600));return r;
  }
  if(url.pathname==="/api/static-id/callback"&&request.method==="GET"){
   if(typeof limit!=="function"||await limit(request,"reader-callback")!==true)return json({error:"Please try again later"},429);
   const f=await decryptJson(readCookie(request,FLOW),c,"reader-flow");
   if(!f||!Number.isFinite(f.expires)||f.expires<=Date.now()||!sameString(f.state,url.searchParams.get("state")))throw Error("Flow invalid");
   const t=await tokenExchange(c,url.searchParams.get("code")||"",f.verifier,fetcher);
   const id=await verifyJwt(t.id_token,{issuer:c.issuer,audience:c.clientId,nonce:f.nonce,fetcher});
   if(id.email_verified!==true||typeof id.email!=="string"||id.email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(id.email))throw Error("Verified email required");
   const a=await verifyJwt(t.access_token,{issuer:c.issuer,audience:"authenticated",expectedClientId:c.clientId,fetcher});
   if(!sameString(id.sub,a.sub))throw Error("Account mismatch");
   const expires=Math.min(Date.now()+3600000,a.exp*1000,id.exp*1000);
   const seconds=Math.floor((expires-Date.now())/1000);if(seconds<1)throw Error("Expired");
   const seal=await encryptJson({subject:id.sub,email:id.email,emailVerified:true,accessToken:t.access_token,expires},c,"reader-session");
   if(seal.length>4000)throw Error("Session too large");
   const r=redirect(c.origin+"/");r.headers.append("Set-Cookie",cookie(FLOW,"",0));r.headers.append("Set-Cookie",cookie(SESSION,seal,seconds));return r;
  }
  if(url.pathname==="/api/static-id/logout"&&request.method==="POST"){
   if(request.headers.get("Origin")!==c.origin)return json({error:"Origin not authorized"},403);
   const r=json({ok:true});r.headers.append("Set-Cookie",cookie(SESSION,"",0));r.headers.append("Set-Cookie",cookie(FLOW,"",0));return r;
  }
  return json({error:"Not found"},404);
 }catch{const r=json({error:"Reader sign-in failed"},401);r.headers.append("Set-Cookie",cookie(FLOW,"",0));return r;}
}
