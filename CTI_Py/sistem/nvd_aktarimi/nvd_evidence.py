"""Read and revalidate all completed NVD batches without network or writes."""
import sqlite3
from pathlib import Path
import cti_33_5_nvd as n


def load(state, manifest, index):
    ids=sorted(index); groups=n.batches(ids)
    n.need(manifest['commit']==n.COMMIT and len(ids)==1810 and len(groups)==19,'Expected CISA input')
    key=n.digest(n.canonical({'commit':n.COMMIT,'cisa_hash':manifest['sha256']['known_exploited_vulnerabilities.json'],'ids':ids}))
    records={}; pages=[]
    db=sqlite3.connect((state/'nvd_kev.sqlite3').resolve().as_uri()+'?mode=ro',uri=True)
    try:
        db.execute('BEGIN')
        n.need(db.execute('SELECT v FROM settings WHERE k=?',('input_sha256',)).fetchone()==(key,),'NVD input identity')
        n.need(db.execute('SELECT n FROM pages ORDER BY n').fetchall()==[(i,) for i in range(1,20)],'All 19 batches present')
        for i,group in enumerate(groups,1):
            out=n.read_page(db,i,group)
            n.need(out is not None and set(out)==set(group) and not records.keys() & out.keys(),'Complete distinct batch '+str(i))
            raw,url,sha,meta=db.execute('SELECT raw,url,sha256,metadata FROM pages WHERE n=?',(i,)).fetchone()
            metadata=n.parse(meta.encode())
            evidence={'provider':'nvd','endpoint':n.ENDPOINT,'request_url':url,'batch':i,'requested_cve_ids':group,'input_sha256':key,'cisa_commit':n.COMMIT,'cisa_catalog_sha256':manifest['sha256']['known_exploited_vulnerabilities.json'],'response_sha256':sha,'response_timestamp':n.parse(raw)['timestamp'],'retrieval':metadata,'notice':n.NOTICE,'validation':'structural only; not full NVD JSON schema','publication_allowed':False}
            pages.append((raw,sha,url,evidence,out)); records.update(out)
    finally: db.close()
    summary=n.summarize(records,ids,19,19)
    n.need(summary==n.parse((state/'report.json').read_bytes()) and summary['status']=='nvd_kev_enrichment_staged','Exact successful NVD report')
    n.need(len({p[1] for p in pages})==19 and set(records)==set(ids),'1810 distinct CVEs across 19 raw responses')
    return pages,summary
