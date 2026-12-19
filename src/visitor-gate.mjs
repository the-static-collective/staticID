import {readerIdentity,requireReaderGrant,handleReaderOAuth} from "./reader-session.mjs";
import {memberStore} from "./member-store.mjs";
import {visitorOperation} from "./visitor-policy.mjs";
const page="<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Village Gate · Static ID</title><style>\n:root{color-scheme:light dark}*{box-sizing:border-box}body{margin:auto;max-width:640px;padding:28px;font:16px/1.6 system-ui,sans-serif}h1{font:500 44px/1.15 Georgia,serif;margin:.2em 0}h2{font-size:20px}section{border-top:1px solid #8886;padding:18px 0}input:not([type=checkbox]),button{font:inherit;padding:10px;border:1px solid #8888;border-radius:5px}input:not([type=checkbox]){width:100%}button{cursor:pointer}label{display:block;margin:10px 0}a{color:inherit}small{opacity:.8}#notice{min-height:1.6em}nav{display:flex;gap:16px;align-items:center;flex-wrap:wrap}input[type=checkbox]{margin-right:7px}\n</style><script src=\"/visitor.js\" defer></script></head><body><header><small>STATIC COLLECTIVE · ONE GATE</small><h1>A place to belong.</h1><p>Come for a book, a song, an idea. Membership is free and by invitation.</p><p id=\"notice\" role=\"status\" aria-live=\"polite\">Checking your sign-in…</p></header>\n<section id=\"request\"><h2>Request an invitation</h2><p>Leave an email address for the gatekeeper to review. No account or access is granted by submitting a request.</p><form id=\"request-form\"><label>Email<input id=\"email\" type=\"email\" maxlength=\"254\" required autocomplete=\"email\"></label><label><input id=\"consent\" type=\"checkbox\" required>I agree to the use of this email to review my request and send an invitation if approved.</label><button>Request invitation</button></form></section>\n<section id=\"accept\"><h2>Have an invitation?</h2><p>Sign in with your individual Static ID using the email address on the invitation. Then enter your code.</p><nav><a id=\"login\" href=\"/api/static-id/login\">Sign in with Static ID</a><button id=\"logout\" hidden>Sign out</button></nav><form id=\"accept-form\" hidden><label>Invitation code<input id=\"code\" maxlength=\"64\" minlength=\"64\" pattern=\"[a-f0-9]{64}\" required autocomplete=\"off\" spellcheck=\"false\"></label><button>Accept invitation</button></form></section>\n<section id=\"library\" hidden><h2>Welcome to the village.</h2><p>Your membership includes library reading.</p><a href=\"/library/\">Enter the library</a></section><footer><small>Reading and participation are voluntary. A membership does not give access to private operator tools.</small></footer></body></html>";
const client="\"use strict\";\nconst $=id=>document.getElementById(id),notice=s=>{$(\"notice\").textContent=s;};\nlet busy=false;\nasync function call(path,body){\n const r=await fetch(path,{method:body===undefined?\"GET\":\"POST\",credentials:\"same-origin\",cache:\"no-store\",headers:body===undefined?{}:{\"Content-Type\":\"application/json\"},body:body===undefined?undefined:JSON.stringify(body)});\n const j=await r.json();if(!r.ok)throw Error(j.error||\"Request unavailable\");return j;\n}\nasync function refresh(){\n const s=await call(\"/api/visitor/status\");\n $(\"login\").hidden=s.signedIn;$(\"logout\").hidden=!s.signedIn;\n $(\"accept-form\").hidden=!s.signedIn||s.library;$(\"library\").hidden=!s.library;\n $(\"request\").hidden=s.library;\n notice(s.library?\"Library access granted.\":s.signedIn?\"Signed in. An invitation is still required.\":\"Welcome, visitor.\");\n}\nasync function exclusive(fn){if(busy)return;busy=true;try{await fn();}catch(e){notice(e.message||\"Request unavailable\");}finally{busy=false;}}\n$(\"request-form\").onsubmit=e=>{e.preventDefault();exclusive(async()=>{const j=await call(\"/api/visitor/request\",{email:$(\"email\").value,consent:$(\"consent\").checked});$(\"request-form\").reset();notice(j.message);});};\n$(\"accept-form\").onsubmit=e=>{e.preventDefault();exclusive(async()=>{const code=$(\"code\").value.trim();$(\"code\").value=\"\";await call(\"/api/visitor/accept\",{code});await refresh();});};\n$(\"logout\").onclick=()=>exclusive(async()=>{$(\"code\").value=\"\";await call(\"/api/static-id/logout\",{});location.replace(\"/\");});\nwindow.addEventListener(\"pagehide\",()=>{$(\"code\").value=\"\";});\nexclusive(refresh);\n";
const headers={"Cache-Control":"private, no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"};
const respond=(body,status,type)=>new Response(body,{status,headers:{...headers,"Content-Type":type}});
const json=(obj,status)=>respond(JSON.stringify(obj),status,"application/json; charset=utf-8");
async function bodyOf(request){
 if(!/^application\/json(?:\s*;|$)/i.test(request.headers.get("Content-Type")||""))throw Error("JSON required");
 const reader=request.body?.getReader();if(!reader)throw Error("Missing body");
 let n=0,parts=[];while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>4096){await reader.cancel();throw Error("Body too large");}parts.push(value);}
 const bytes=new Uint8Array(n);let at=0;for(const p of parts){bytes.set(p,at);at+=p.byteLength;}
 return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
}
// Dedicated reader origin only. A trusted rate limiter is mandatory for public mutations and OAuth.
// A future library handler must authorize EVERY protected asset, not only this page.
export async function handleVisitorGate(request,env,{limit,fetcher=fetch,libraryHandler}={}){
 const u=new URL(request.url),path=u.pathname;
 if(u.origin!==env.STATIC_ID_READER_ORIGIN)return json({error:"Unrecognized origin"},403);
 const oauth=await handleReaderOAuth(request,env,{limit,fetcher});if(oauth)return oauth;
 if(path==="/"&&request.method==="GET")return respond(page,200,"text/html; charset=utf-8");
 if(path==="/visitor.js"&&request.method==="GET")return respond(client,200,"text/javascript; charset=utf-8");
 if(path==="/library"||path.startsWith("/library/")){
  if(!await requireReaderGrant(request,env,"library","read",fetcher))return json({error:"Library access required"},403);
  if(!["GET","HEAD"].includes(request.method))return json({error:"Method not allowed"},405);
  if(typeof libraryHandler==="function"){
   try{const r=await libraryHandler(request,env);if(!(r instanceof Response))throw Error("Invalid response");const h=new Headers(r.headers);h.set("Cache-Control","private, no-store");h.set("Referrer-Policy","no-referrer");return new Response(r.body,{status:r.status,headers:h});}catch{return json({error:"Library unavailable"},503);}
  }
  if(path==="/library/"&&request.method==="GET")return respond('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Static Library</title><h1>Library access granted</h1><p>This is the protected staging landing. No books are published here yet.</p><a href="/">Return to Village Gate</a>',200,"text/html; charset=utf-8");
  return json({error:"Not found"},404);
 }
 if(!path.startsWith("/api/visitor/"))return json({error:"Not found"},404);
 if(!env.STATIC_ID_MEMBERS)return json({error:"Membership store unavailable"},503);
 const originOK=request.headers.get("Origin")===u.origin;
 if(request.method==="POST"&&!originOK)return json({error:"Origin not authorized"},403);
 let body;try{if(request.method==="POST")body=await bodyOf(request);}catch{return json({error:"Invalid or oversized JSON"},400);}
 try{
  const identity=path==="/api/visitor/request"?null:await readerIdentity(request,env,fetcher);
  const r=await visitorOperation({path,method:request.method,originOK,body,identity,store:memberStore(env.STATIC_ID_MEMBERS),limit:typeof limit==="function"?p=>limit(request,p):null});
  return json(r.payload,r.status);
 }catch{return json({error:"Service unavailable; please retry later"},503);}
}
