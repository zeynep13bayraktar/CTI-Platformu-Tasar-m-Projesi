import { navigation, pageById } from './navigation.js';
import { validateAccess } from '../api/access.js';
// UI preview policy only. Not a database or API authorization boundary.
const stixPages = ['dashboard','search','reports','observations','incidents','actors','campaigns','malware','vulnerabilities','mitre','entities','graph','stix'];
export const pagePermissions = Object.freeze({...Object.fromEntries(stixPages.map(id=>[id,'stix.object.read'])),sources:'source.document.read',collection:'source.document.read',taxii:'taxii.collection.read','sharing-policies':'stix.object.share',approvals:'taxii.export.approve',users:'tenant.membership.manage.basic',organizations:'tenant.membership.manage.basic',groups:'tenant.group.manage.basic',roles:'tenant.role.catalog.manage',markings:'marking.clearance.manage',audit:'audit.read'});
export function createNavigationAccess(identity, access, state, pipelineAllowed = false) {
  const demo = identity === null;
  let permissions = new Set(), verified = false;
  if (!demo && state === 'reachable') {
    try { permissions = new Set(validateAccess(access, identity).effective_permissions); verified = true; } catch { /* fail closed */ }
  }
  const canNavigate = id => Object.hasOwn(pageById,id) && (demo || id==='settings' || (id==='health' && verified) || (Object.hasOwn(pagePermissions,id) && permissions.has(pagePermissions[id])) || (id==='roles' && permissions.has('tenant.role.assign.basic')) || (id==='markings' && permissions.has('stix.object.members.manage')) || (pipelineAllowed === true && permissions.has('source.document.read') && ['validation','conflicts'].includes(id)));
  const groups = navigation.map(group=>({...group,items:group.items.filter(item=>canNavigate(item.id))})).filter(group=>group.items.length);
  return {canNavigate,groups,resolvePage: id=>canNavigate(id)?id:'settings'};
}
export function filterWorkspaceResults(result, canNavigate) {
  return {pages:result.pages.filter(item=>canNavigate(item.id)),records:result.records.filter(item=>canNavigate(item.pageId))};
}
