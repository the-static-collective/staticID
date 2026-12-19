// Invoke ONLY from handleVisitorGate's authorized libraryHandler, never as a public fallback.
// R2 bucket must be private with no public or custom-domain access.
const fixed=new Set(['index.html','app.js','catalog.js','catalog-index.json','style.css']);
const mime={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',json:'application/json; charset=utf-8',css:'text/css; charset=utf-8',md:'text/plain; charset=utf-8',txt:'text/plain; charset=utf-8',pdf:'application/pdf',png:'image/png',jpg:'image/jpeg',jpeg:'image/jpeg',webp:'image/webp'};
export function libraryKey(path){
 if(path==='/library/'||path==='/library')return 'index.html';
 if(!path.startsWith('/library/'))return null;
 const key=path.slice(9);
 if(fixed.has(key)||/^(?:books\/[a-z0-9][a-z0-9-]*\.(?:md|txt|pdf)|covers\/[a-z0-9][a-z0-9-]*\.(?:png|jpg|jpeg|webp))$/.test(key))return key;
 return null;
}
export async function privateLibraryHandler(request,env){
 const h={'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"};
 const fail=(status)=>new Response(null,{status,headers:h});
 if(!['GET','HEAD'].includes(request.method))return fail(405);
 const u=new URL(request.url),key=libraryKey(u.pathname);if(!key)return fail(404);
 if(u.pathname==='/library')return new Response(null,{status:308,headers:{...h,Location:'/library/'}});
 if(!env.STATIC_LIBRARY_PRIVATE)return fail(503);
 try{
  const object=await env.STATIC_LIBRARY_PRIVATE.get(key);if(!object)return fail(404);
  h['Content-Type']=mime[key.split('.').pop()];
  if(Number.isSafeInteger(object.size))h['Content-Length']=String(object.size);
  if(key.endsWith('.md')||key.endsWith('.txt'))h['Content-Disposition']='attachment';
  return new Response(request.method==='HEAD'?null:object.body,{status:200,headers:h});
 }catch{return fail(503);}
}
