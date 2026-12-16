import {apiRequest,ApiError} from './client.js';
const fail=()=>{throw new ApiError('unexpected-response');};
const count=n=>Number.isSafeInteger(n)&&n>=0;
const day=s=>typeof s==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString().slice(0,10)===s;
const instant=s=>typeof s==='string'&&/T.*(?:Z|[+-]\d{2}:\d{2})$/.test(s)&&Number.isFinite(Date.parse(s));
export const dashboardPeriods=[7,14,30];
export function validateDashboard(d,days){
 if(!d||!dashboardPeriods.includes(days)||d.days!==days||!day(d.start)||!day(d.end)||!instant(d.as_of)||new Date(d.as_of).toISOString().slice(0,10)!==d.end||(Date.parse(d.end)-Date.parse(d.start))/86400000!==days-1)fail();
 const {total_visible:t,period_versions:n,period_objects:o,period_relationships:r,activity:a,distribution:dist,recent}=d;
 if(![t,n,o,r].every(count)||n>t||o>n||r>n||Boolean(o)!==Boolean(n)||!Array.isArray(a)||a.length!==days||!Array.isArray(dist)||!Array.isArray(recent)||recent.length!==Math.min(n,10))fail();
 if(a.some((x,i)=>!x||x.date!==new Date(Date.parse(d.start)+i*86400000).toISOString().slice(0,10)||!count(x.count))||a.reduce((s,x)=>s+x.count,0)!==n)fail();
 const types=new Set();for(const x of dist){if(!x||typeof x.object_type!=='string'||!x.object_type||types.has(x.object_type)||!count(x.count)||!x.count)fail();types.add(x.object_type);}
 if(dist.reduce((s,x)=>s+x.count,0)!==n||(dist.find(x=>x.object_type==='relationship')?.count??0)!==r)fail();
 const ids=new Set();for(const x of recent){if(!x||!count(x.version_id)||!x.version_id||ids.has(x.version_id)||!types.has(x.object_type)||typeof x.stix_id!=='string'||!x.stix_id.startsWith(x.object_type+'--')||typeof x.name!=='string'||!instant(x.ingested_at)||Date.parse(x.ingested_at)>Date.parse(d.as_of)||new Date(x.ingested_at).toISOString().slice(0,10)<d.start)fail();ids.add(x.version_id);}
 return d;
}
export async function loadDashboard(token,days,options={}){
 if(typeof token!=='string'||! /^[A-Za-z0-9_-]{43}$/.test(token)||!dashboardPeriods.includes(days))throw new ApiError('invalid-stix-input');
 return validateDashboard(await apiRequest(`/stix/dashboard?days=${days}`,{...options,method:'GET',token}),days);
}
