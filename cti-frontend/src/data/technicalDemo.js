// Sentetik kaynak gözlemleri: CVSS, STIX payload'ından ayrı tutulur.
// 2099 kimlikleri gerçek CVE kayıtları değildir; sadece arayüz senaryosudur.
export const observableTypes=['ipv4-addr','ipv6-addr','domain-name','url','file','email-addr'];
export const demoCvss={331:{version:'3.1',score:9.8,vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',source:'Demo CVE beslemesi'},341:{version:'3.1',score:5.3,vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',source:'Demo CVE beslemesi'}};
export function cvssSeverity(score){if(!Number.isFinite(score)||score<0||score>10)return 'unknown';return score===0?'none':score<4?'low':score<7?'medium':score<9?'high':'critical';}
export const severityLabels={unknown:'Puan yok',none:'Yok',low:'Düşük',medium:'Orta',high:'Yüksek',critical:'Kritik'};
export function cveIds(row){return (row.payload.external_references??[]).filter(r=>r.source_name==='cve'&&r.external_id).map(r=>r.external_id);}
export function technicalValue(row){return row.payload.value??(row.payload.hashes?Object.entries(row.payload.hashes).map(([k,v])=>`${k}: ${v}`).join(' · '):row.payload.pattern??null);}
