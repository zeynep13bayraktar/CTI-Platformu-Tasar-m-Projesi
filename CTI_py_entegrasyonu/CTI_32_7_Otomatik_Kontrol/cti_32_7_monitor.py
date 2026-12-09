"""Bounded scheduled TAXII staging. No PostgreSQL connection or secret input."""
import argparse, json, sqlite3, sys, uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import cti_32_6_incremental as p
from rate_control import Gate, exclusive

BASE=Path(__file__).resolve().parent
ROOT=BASE.parent
STATE=BASE/'state'
PRIOR=ROOT/'CTI_32_6_Artimli_Guncelleme'/'state'
SPOOL=p.SPOOL
need=p.need

def stamp(): return datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
def atomic_json(path,data):
    tmp=path.with_name(path.name+'.tmp')
    tmp.write_text(json.dumps(data,indent=2,ensure_ascii=False),encoding='utf-8')
    tmp.replace(path)

def open_ro(path):
    need(path.is_file(),'Missing SQLite evidence')
    return sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=10)

def prior_check():
    report=json.loads((PRIOR/'report.json').read_text(encoding='utf-8'))
    need(report['status']=='incremental_staging_verified_not_applied' and report['added_after']==p.START and report['scan_complete'] is True and report['received']==0 and report['applied_watermark'] is None,'Expected successful 32.6 empty baseline')
    with closing(open_ro(PRIOR/'catchup.sqlite3')) as c:
        p.verify(c)
        need(c.execute('SELECT start,endpoint,next,last,complete FROM window').fetchone()==(p.START,p.URL,None,None,1),'Unexpected previous window')
        need(c.execute('SELECT count(*),coalesce(sum(count),0) FROM pages').fetchone()==(1,0),'Unexpected previous page counts')

def windows(state):
    return sorted(x for x in state.glob('scan_*.sqlite3') if x.is_file())

def select_window(state,restart=False):
    ws=windows(state)
    if ws:
        last=ws[-1]
        with closing(open_ro(last)) as c:
            p.verify(c)
            need(c.execute('SELECT start,endpoint FROM window').fetchone()==(p.START,p.URL),'Window configuration mismatch')
            complete=c.execute('SELECT complete FROM window').fetchone()[0]
        if not complete and not restart: return last
    # A new completed scan must never reuse the old terminal next token.
    path=state/('scan_'+stamp()+'_'+uuid.uuid4().hex[:8]+'.sqlite3')
    with closing(sqlite3.connect(path,timeout=10)) as c: p.init(c)
    return path

def scan(path,send,limit,validator=p.validate):
    with closing(sqlite3.connect(path,timeout=10)) as c:
        p.init(c); p.verify(c)
        for _ in range(limit):
            token,_,complete=c.execute('SELECT next,last,complete FROM window').fetchone()
            if complete: break
            raw,meta=send(token)
            n,num=p.store(c,raw,meta,token,validator)
            print('PAGE:',n,'OBJECTS:',num,'| local checkpoint',flush=True)
        p.verify(c)
        pages,total=c.execute('SELECT count(*),coalesce(sum(count),0) FROM pages').fetchone()
        _,last,complete=c.execute('SELECT next,last,complete FROM window').fetchone()
        unique,review=c.execute("SELECT count(*),coalesce(sum(CASE WHEN valid=0 OR issues<>'[]' THEN 1 ELSE 0 END),0) FROM checks").fetchone()
    status='staging_partial' if not complete else ('staging_review_required' if total else 'staging_no_objects_returned')
    return {'status':status,'scan_file':path.name,'added_after':p.START,'pages':pages,'received':total,'unique':unique,'validation_review':review,'scan_complete':bool(complete),'last_server_date_added':last,'applied_watermark':None,'postgresql_writes':False,'publication_allowed':False}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--pages',type=int,default=3,choices=range(1,11)); ap.add_argument('--status',action='store_true'); ap.add_argument('--restart-window',action='store_true',help='Archive incomplete window and restart fixed floor; retains all evidence'); a=ap.parse_args()
    need(not(a.status and a.restart_window),'Incompatible arguments')
    if a.status:
        print((STATE/'last_run.json').read_text(encoding='utf-8')); return 0
    print('CTI 32.7 | RECURRING TAXII STAGING | NO DATABASE CONNECTION',flush=True)
    rate=SPOOL/'mitre_rate_state.sqlite3'; need(rate.is_file(),'Shared rate state missing')
    with exclusive(SPOOL/'mitre_rate.lock'):
        STATE.mkdir(exist_ok=True)
        run={'status':'running','started_utc':stamp(),'added_after':p.START,'applied_watermark':None,'postgresql_writes':False,'publication_allowed':False}
        atomic_json(STATE/'last_run.json',run)
        try:
            prior_check()
            path=select_window(STATE,a.restart_window)
            run['scan_file']=path.name; atomic_json(STATE/'last_run.json',run)
            gate=Gate(rate)
            try: result=scan(path,lambda token:gate.request(lambda:p.fetch(token)),a.pages)
            finally: gate.close()
            run.update(result); run['ended_utc']=stamp(); atomic_json(STATE/'last_run.json',run)
            print('SUMMARY:',json.dumps(run),flush=True)
            print('DURUM: recurring_taxii_staging_verified | REPORT:',STATE/'last_run.json',flush=True)
            return 0
        except (Exception,KeyboardInterrupt) as e:
            run.update(status='staging_stopped',ended_utc=stamp(),error_type=type(e).__name__)
            atomic_json(STATE/'last_run.json',run)
            print('STOP:',type(e).__name__,'| committed evidence retained',flush=True); return 1

if __name__=='__main__':
    try: raise SystemExit(main())
    except (Exception,KeyboardInterrupt) as e:
        print('STOP:',type(e).__name__,'| no database connection',flush=True); raise SystemExit(1)
