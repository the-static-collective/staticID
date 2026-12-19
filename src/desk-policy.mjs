// Server-side only. Pure dispatch is exported for fixture tests, not as a public API.
export async function deskOperation({path,method,owner,originOK,body,store,db}){
 const result=(status,payload)=>({status,payload});
 if(owner!==true)return result(403,{error:"Owner access required"});
 if(method==="POST"&&originOK!==true)return result(403,{error:"Origin not authorized"});
 if(path==="/api/desk/snapshot"&&method==="GET"){
  const list=async q=>(await db.prepare(q).all()).results;
  return result(200,{requests:await list("SELECT id,email,status,created_at FROM invitation_requests ORDER BY created_at DESC,id LIMIT 100"),
   invitations:await list("SELECT digest,email,status,expires_at FROM invitations ORDER BY expires_at DESC,digest LIMIT 100"),
   members:await list("SELECT subject,email,status,created_at FROM members ORDER BY created_at DESC,subject LIMIT 100"),
   grants:await list("SELECT subject,app,capability,status,expires_at FROM member_grants ORDER BY subject,app,capability LIMIT 100"),limit:100});
 }
 if(method!=="POST")return result(405,{error:"Method not allowed"});
 if(!body||typeof body!=="object"||Array.isArray(body))return result(400,{error:"Invalid request"});
 const str=(x,n=256)=>typeof x==="string"&&x.length>0&&x.length<=n;
 let value;
 switch(path){
 case "/api/desk/issue":
  if(!str(body.email,254)||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email.trim()))return result(400,{error:"Valid email required"});
  value=await store.issueInvite(body.email,86400);return result(201,value);
 case "/api/desk/decide":
  if(!str(body.id)||!["approved","declined"].includes(body.decision))return result(400,{error:"Invalid request decision"});
  value=await store.decideRequest(body.id,body.decision);break;
 case "/api/desk/issue-approved":
  if(!str(body.id))return result(400,{error:"Invalid request id"});
  value=await store.issueApprovedRequest(body.id,86400);return value?result(201,value):result(409,{error:"Request not approved"});
 case "/api/desk/revoke-invite":
  if(typeof body.digest!=="string"||!/^[a-f0-9]{64}$/.test(body.digest))return result(400,{error:"Invalid digest"});
  value=await store.revokeInvite(body.digest);break;
 case "/api/desk/revoke-member":
  if(!str(body.subject))return result(400,{error:"Invalid subject"});
  value=await store.revokeMember(body.subject);break;
 default:return result(404,{error:"Not found"});
 }
 return value?result(200,{ok:true}):result(409,{error:"No eligible record changed"});
}
