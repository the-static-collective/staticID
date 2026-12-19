// Server-only storage prototype. Identity verification and operator auth are caller duties.
export const schema = `
CREATE TABLE invitation_requests (
 id TEXT PRIMARY KEY NOT NULL, email TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','declined')),
 created_at INTEGER NOT NULL
);
CREATE TABLE members (
 subject TEXT PRIMARY KEY NOT NULL, email TEXT UNIQUE NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked')), created_at INTEGER NOT NULL
);
CREATE TABLE invitations (
 digest TEXT PRIMARY KEY NOT NULL CHECK(length(digest)=64), email TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'issued' CHECK(status IN ('issued','redeemed','revoked')),
 expires_at INTEGER NOT NULL, redeemed_subject TEXT, redeemed_at INTEGER,
 CHECK((status='redeemed' AND redeemed_subject IS NOT NULL AND redeemed_at IS NOT NULL)
 OR (status!='redeemed' AND redeemed_subject IS NULL AND redeemed_at IS NULL))
);
CREATE TABLE member_grants (
 subject TEXT NOT NULL REFERENCES members(subject), app TEXT NOT NULL, capability TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('active','revoked')), expires_at INTEGER,
 PRIMARY KEY(subject,app,capability)
);
CREATE TABLE membership_receipts (
 id INTEGER PRIMARY KEY, subject TEXT NOT NULL, event TEXT NOT NULL, happened_at INTEGER NOT NULL
);
CREATE TRIGGER redeem_invitation AFTER UPDATE OF status ON invitations
WHEN OLD.status='issued' AND NEW.status='redeemed'
BEGIN
 INSERT INTO members VALUES(NEW.redeemed_subject,NEW.email,'active',NEW.redeemed_at);
 INSERT INTO member_grants VALUES(NEW.redeemed_subject,'library','read','active',NULL);
 INSERT INTO membership_receipts(subject,event,happened_at)
 VALUES(NEW.redeemed_subject,'invite_redeemed',NEW.redeemed_at);
END;
CREATE TRIGGER revoke_member AFTER UPDATE OF status ON members
WHEN OLD.status='active' AND NEW.status='revoked'
BEGIN
 UPDATE member_grants SET status='revoked' WHERE subject=NEW.subject;
 INSERT INTO membership_receipts(subject,event,happened_at)
 VALUES(NEW.subject,'member_revoked',unixepoch());
END;
`;
export const sql = {
 request: "INSERT INTO invitation_requests(id,email,created_at) VALUES(?,?,?)",
 decide: "UPDATE invitation_requests SET status=? WHERE id=? AND status='pending' RETURNING id",
 issue: "INSERT INTO invitations(digest,email,expires_at) VALUES(?,?,?)",
 issueApproved: "INSERT INTO invitations(digest,email,expires_at) SELECT ?,email,? FROM invitation_requests WHERE id=? AND status='approved' RETURNING digest",
 redeem: `UPDATE invitations SET status='redeemed',redeemed_subject=?,redeemed_at=?
 WHERE digest=? AND email=? AND status='issued' AND expires_at>?
 AND NOT EXISTS(SELECT 1 FROM members WHERE subject=? OR email=?) RETURNING redeemed_subject`,
 grant: `SELECT 1 AS allowed FROM members m JOIN member_grants g ON m.subject=g.subject
 WHERE m.subject=? AND m.status='active' AND g.app=? AND g.capability=? AND g.status='active'
 AND (g.expires_at IS NULL OR g.expires_at>?)`,
 revoke: "UPDATE members SET status='revoked' WHERE subject=? AND status='active' RETURNING subject",
 revokeInvite: "UPDATE invitations SET status='revoked' WHERE digest=? AND status='issued' RETURNING digest"
};
function email(value) {
 if(typeof value!=='string'||value.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim())) throw Error('Invalid email');
 return value.trim().toLowerCase();
}
function subject(value) {
 if(typeof value!=='string'||!value||value.length>256) throw Error('Invalid subject');
 return value;
}
const hex=bytes=>Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
export async function digestToken(token) {
 if(typeof token!=='string'||!/^[a-f0-9]{64}$/.test(token)) throw Error('Invalid token');
 return hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token)));
}
const now=()=>Math.floor(Date.now()/1000);
// db is a private D1-compatible binding. Never expose this class directly as HTTP routes.
export function memberStore(db) {
 const statement=(q,...args)=>db.prepare(q).bind(...args);
 const issue=async (target,ttl=86400,requestId=null)=>{
  if(!Number.isSafeInteger(ttl)||ttl<60||ttl>604800)throw Error('Invalid invitation lifetime');
  const token=hex(crypto.getRandomValues(new Uint8Array(32))), digest=await digestToken(token),expiresAt=now()+ttl;
  if(requestId!==null){if(!await statement(sql.issueApproved,digest,expiresAt,requestId).first())return null;}
  else await statement(sql.issue,digest,email(target),expiresAt).run();
  return {token,digest,expiresAt}; // Return once, never log or persist raw token.
 };
 return {
  async requestInvite(target){const id=crypto.randomUUID();await statement(sql.request,id,email(target),now()).run();return id;},
  async decideRequest(id,decision){if(!['approved','declined'].includes(decision))throw Error('Invalid decision');return !!await statement(sql.decide,decision,id).first();},
  issueInvite(target,ttl){return issue(target,ttl);},
  issueApprovedRequest(id,ttl){return issue(null,ttl,id);},
  async redeemInvite(token,verifiedIdentity){
   if(verifiedIdentity?.emailVerified!==true)return false;
   const s=subject(verifiedIdentity?.subject),e=email(verifiedIdentity?.email),t=now();
   const d=await digestToken(token);
   return !!await statement(sql.redeem,s,t,d,e,t,s,e).first();
  },
  async hasGrant(s,app,capability){try{return !!await statement(sql.grant,subject(s),app,capability,now()).first();}catch{return false;}},
  async revokeMember(s){return !!await statement(sql.revoke,subject(s)).first();},
  async revokeInvite(digest){if(typeof digest!=='string'||!/^[a-f0-9]{64}$/.test(digest))throw Error('Invalid digest');return !!await statement(sql.revokeInvite,digest).first();}
 };
}
