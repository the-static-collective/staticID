// Pure policy only. Call from trusted server code AFTER identity verification.
// Never accept member, grant, verifiedEmail or invite records from a browser.
// Invite token digest must be looked up and redemption performed atomically by storage.
export function authorizeMember({subject,member,grant,app,capability,now=Date.now()}={}) {
  if(typeof subject!=="string"||!subject||typeof app!=="string"||!app||typeof capability!=="string"||!capability||!Number.isFinite(now))return false;
  if(!member||member.subject!==subject||member.status!=="active")return false;
  if(!grant||grant.subject!==subject||grant.app!==app||grant.capability!==capability||grant.status!=="active")return false;
  return grant.expiresAt===null||(Number.isFinite(grant.expiresAt)&&grant.expiresAt>now);
}

export function canRedeemInvite({invite,subject,verifiedEmail,now=Date.now()}={}) {
  if(typeof subject!=="string"||!subject||!Number.isFinite(now)||!invite||invite.status!=="issued"||!Number.isFinite(invite.expiresAt)||invite.expiresAt<=now)return false;
  if(typeof invite.email!=="string"||!invite.email.trim()||typeof verifiedEmail!=="string")return false;
  return invite.email.trim().toLowerCase()===verifiedEmail.trim().toLowerCase();
}
