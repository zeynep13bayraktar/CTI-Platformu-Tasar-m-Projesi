import {objectTypes} from './dashboardDemo.js';
// Preserve the original palette for familiar categories. Other STIX types have stable colors.
const extra={ 'intrusion-set':['Saldırı grupları','#c084fc'],campaign:['Kampanyalar','#fbbf24'],tool:['Araçlar','#fb923c'], 'x-mitre-analytic':['MITRE analitikleri','#38bdf8'],'x-mitre-detection-strategy':['MITRE tespit stratejileri','#a78bfa']};
export function dashboardDistribution(rows){
 return rows.map(({object_type:type,count})=>{const known=objectTypes.find(x=>x.type===type);const [label,color]=Object.hasOwn(extra,type)?extra[type]:[type,'#94a3b8'];return {type,count,label:known?.label??label,color:known?.color??color};}).sort((a,b)=>b.count-a.count||a.type.localeCompare(b.type));
}
