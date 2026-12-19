// Trusted server dispatch; identity, rate limiting, and store are injected by the host.
export async function visitorOperation({path,method,originOK,body,identity,store,limit}){
 const out=(status,payload)=>({status,payload});
 if(path==="/api/visitor/status"&&method==="GET"){
  if(!identity)return out(200,{signedIn:false,library:false});
  return out(200,{signedIn:true,library:await store.hasGrant(identity.subject,"library","read")===true});
 }
 if(method!=="POST")return out(405,{error:"Method not allowed"});
 if(originOK!==true)return out(403,{error:"Origin not authorized"});
 if(!["/api/visitor/request","/api/visitor/accept"].includes(path))return out(404,{error:"Not found"});
 if(typeof limit!=="function"||await limit(path)!==true)return out(429,{error:"Please try again later"});
 if(!body||typeof body!=="object"||Array.isArray(body))return out(400,{error:"Invalid request"});
 if(path==="/api/visitor/request"){
  if(body.consent!==true||typeof body.email!=="string"||body.email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email.trim()))return out(400,{error:"Valid email and consent required"});
  await store.requestInvite(body.email);
  return out(202,{message:"Request received. If approved, an invitation will be sent privately."});
 }
 if(!identity||identity.emailVerified!==true)return out(401,{error:"Verified reader sign-in required"});
 if(typeof body.code!=="string"||!/^[a-f0-9]{64}$/.test(body.code))return out(400,{error:"Invalid invitation"});
 const accepted=await store.redeemInvite(body.code,identity);
 return accepted===true?out(200,{accepted:true}):out(409,{error:"Invitation could not be accepted"});
}
