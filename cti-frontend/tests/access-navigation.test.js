import test from 'node:test';
import assert from 'node:assert/strict';
import { createNavigationAccess, filterWorkspaceResults, pagePermissions } from '../src/config/accessNavigation.js';
import { navigation, pageById } from '../src/config/navigation.js';
const demo={user_id:1,organization_id:1,email:'demo@example.invalid',authenticated:true};
const analyst={user_id:900000000441,organization_id:1,email:'analyst@example.invalid',authenticated:true};
const foreign={user_id:900000000442,organization_id:900000000441,email:'foreign@example.invalid',authenticated:true};
const profile=(id,permissions,roles=['untrusted display label'])=>({...id,organization_name:'org',assigned_roles:roles,effective_permissions:permissions});
const stix='stix.object.read', source='source.document.read', taxii='taxii.collection.read';
const policy=(id,perms,state='reachable')=>createNavigationAccess(id,profile(id,perms),state);
const ids=p=>p.groups.flatMap(g=>g.items.map(i=>i.id));
test('demo preview retains all 29 routes',()=>assert.deepEqual(ids(createNavigationAccess(null,null,'idle')),navigation.flatMap(g=>g.items.map(i=>i.id))));
test('Viewer only sees STIX preview and settings',()=>{const p=policy(demo,[stix]);assert.equal(ids(p).length,15);assert.ok(p.canNavigate('stix'));assert.ok(!p.canNavigate('sources'));assert.ok(!p.canNavigate('taxii'));});
test('Analyst sees three additional permitted routes',()=>{const p=policy(analyst,[stix,source,taxii]);assert.equal(ids(p).length,18);assert.ok(p.canNavigate('sources'));assert.ok(p.canNavigate('collection'));assert.ok(p.canNavigate('taxii'));});
test('Foreign viewer has same UI scope, not same data access',()=>assert.deepEqual(ids(policy(foreign,[stix])),ids(policy(demo,[stix]))));
test('roles are display-only, not permission grants',()=>assert.deepEqual(ids(createNavigationAccess(demo,profile(demo,[],['CTI v2 Org Administrator']),'reachable')),['health','settings']));
test('empty permissions and unknown identity fail closed',()=>{assert.deepEqual(ids(policy(demo,[])),['health','settings']);assert.deepEqual(ids(createNavigationAccess(undefined,null,'reachable')),['settings']);});
test('refresh or unavailable state clears preview privileges',()=>{for(const state of ['checking','unavailable','idle'])assert.deepEqual(ids(policy(analyst,[stix,source,taxii],state)),['settings']);});
test('invalid or mismatched profiles fail closed',()=>{for(const a of [null,profile(foreign,[stix]),profile(demo,[stix,stix]),profile(demo,[null])])assert.deepEqual(ids(createNavigationAccess(demo,a,'reachable')),['settings']);});
test('unmapped and unknown pages denied even for other effective privileges',()=>{const p=policy(analyst,[stix,source,taxii,'stix.object.update']);for(const id of ['users','groups','roles','organizations','markings','audit','ai','sharing-policies','validation','conflicts','__proto__','missing'])assert.equal(p.canNavigate(id),false,id);});
test('saved start or currently requested page falls back to settings on loss',()=>{assert.equal(policy(analyst,[stix,source]).resolvePage('sources'),'sources');assert.equal(policy(analyst,[stix]).resolvePage('sources'),'settings');assert.equal(policy(analyst,[stix,source],'checking').resolvePage('sources'),'settings');});
test('permission sets evaluated independently',()=>{assert.deepEqual(ids(policy(analyst,[source])),['sources','collection','health','settings']);assert.deepEqual(ids(policy(analyst,[taxii])),['taxii','health','settings']);});
test('search hides disallowed page and management record targets',()=>{const result={pages:[{id:'stix'},{id:'sources'},{id:'users'}],records:[{pageId:'sources',key:1},{pageId:'users',key:2}]};assert.deepEqual(filterWorkspaceResults(result,policy(demo,[stix]).canNavigate),{pages:[{id:'stix'}],records:[]});assert.deepEqual(filterWorkspaceResults(result,policy(analyst,[stix,source,taxii]).canNavigate),{pages:[{id:'stix'},{id:'sources'}],records:[{pageId:'sources',key:1}]});});
test('all mapping keys registered, no empty groups',()=>{assert.ok(Object.keys(pagePermissions).every(id=>Object.hasOwn(pageById,id)));assert.ok(policy(demo,[stix]).groups.every(g=>g.items.length));});

test('collection requires source permission and pipeline stays blocked',()=>{assert.ok(policy(analyst,[source]).canNavigate('collection'));assert.equal(policy(demo,[stix]).canNavigate('collection'),false);for(const id of ['validation','conflicts'])assert.equal(policy(analyst,[source]).canNavigate(id),false);});

test('governance navigation uses independent current permission codes',()=>{for(const [code,allowed,denied] of [['stix.object.share','sharing-policies','approvals'],['taxii.export.approve','approvals','sharing-policies']]){const p=policy(analyst,[code]);assert.equal(p.canNavigate(allowed),true);assert.equal(p.canNavigate(denied),false);assert.equal(policy(analyst,[]).canNavigate(allowed),false);}});

test('IAM independent scope mapping',()=>{for(const [code,allowed] of [['tenant.membership.manage.basic',['users','organizations']],['tenant.group.manage.basic',['groups']],['tenant.role.catalog.manage',['roles']],['tenant.role.assign.basic',['roles']],['marking.clearance.manage',['markings']],['stix.object.members.manage',['markings']]]){const p=policy(analyst,[code]);for(const id of ['users','organizations','groups','roles','markings'])assert.equal(p.canNavigate(id),allowed.includes(id),code+' '+id);}});

test("monitoring uses verified identity and separate audit permission",()=>{assert.ok(policy(demo,[]).canNavigate("health"));assert.ok(!policy(demo,[]).canNavigate("audit"));assert.ok(policy(demo,["audit.read"]).canNavigate("audit"));assert.ok(!policy(demo,["audit.read"],"checking").canNavigate("health"));});
