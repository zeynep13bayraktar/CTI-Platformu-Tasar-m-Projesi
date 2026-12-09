"""Persistent, conservative request budget for one local collector installation."""
import math, sqlite3, time
from contextlib import contextmanager
from datetime import timezone
from email.utils import parsedate_to_datetime
from urllib.error import HTTPError, URLError

HOST='attack-taxii.mitre.org'
INTERVAL=15
COOLDOWN=615
MAX_WAIT=900

class RateStop(RuntimeError): pass

@contextmanager
def exclusive(path):
    # OS releases the lock on process exit, including abnormal termination.
    # Do not remove the lock file while the collector is running.
    with open(path,'a+b') as f:
        f.seek(0,2)
        if f.tell()==0:
            f.write(b'\0'); f.flush()
        f.seek(0)
        if __import__('os').name=='nt':
            import msvcrt
            try: msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            except OSError as e: raise RateStop('Another patched collector is running') from e
            try: yield
            finally:
                f.seek(0); msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)
        else:
            import fcntl
            try: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except OSError as e: raise RateStop('Another patched collector is running') from e
            try: yield
            finally: fcntl.flock(f,fcntl.LOCK_UN)

def retry_after(value, now):
    if not value: return None
    value=value.strip()
    try:
        if value.isascii() and value.isdecimal():
            if len(value)>12: return 10**12
            return float(int(value))
        date=parsedate_to_datetime(value)
        if date.tzinfo is None: date=date.replace(tzinfo=timezone.utc)
        return max(0,date.timestamp()-now)
    except (ValueError,TypeError,OverflowError): return None

class Gate:
    def __init__(self,path,clock=time.time,sleep=time.sleep,announce=print):
        self.clock=clock; self.sleep=sleep; self.announce=announce
        self.db=sqlite3.connect(path,timeout=10)
        self.db.execute('PRAGMA synchronous=FULL')
        with self.db:
            self.db.execute('CREATE TABLE IF NOT EXISTS request_gate(host TEXT PRIMARY KEY, next_allowed REAL NOT NULL, reason TEXT NOT NULL)')
            self.db.execute('INSERT OR IGNORE INTO request_gate VALUES(?,?,?)',(HOST,0,'initial'))
    def close(self): self.db.close()
    def state(self):
        return self.db.execute('SELECT next_allowed,reason FROM request_gate WHERE host=?',(HOST,)).fetchone()
    def set(self,delay,reason):
        if not math.isfinite(delay) or delay<0: raise RateStop('Invalid cooldown')
        with self.db:
            self.db.execute('UPDATE request_gate SET next_allowed=?, reason=? WHERE host=?',(self.clock()+delay,reason,HOST))
    def before(self):
        while True:
            deadline,reason=self.state()
            delay=deadline-self.clock()
            if not math.isfinite(delay): raise RateStop('Invalid persisted cooldown')
            if delay<=0: break
            if delay>MAX_WAIT: raise RateStop(f'Server/local cooldown remains {math.ceil(delay)} seconds; resume later, do not reset rate state')
            self.announce(f'WAIT: {math.ceil(delay)} seconds ({reason})',flush=True)
            self.sleep(delay)
        # Reserve crash-safe cooldown before every actual request. On a normal response
        # this is replaced by the appropriate spacing/cooldown, while a kill retains it.
        self.set(COOLDOWN,'unfinished request / conservative recovery')
    def request(self,send):
        for attempt in range(3):
            self.before()
            try:
                result=send()
            except HTTPError as exc:
                delay=retry_after(exc.headers.get('Retry-After') if exc.headers else None,self.clock())
                if exc.code==429:
                    wait=max(COOLDOWN, (delay+1) if delay is not None else 0)
                    self.set(wait,'HTTP 429')
                    self.announce(f'HTTP 429: saved cooldown {math.ceil(wait)} seconds',flush=True)
                elif exc.code in (500,502,503,504):
                    self.set(max(INTERVAL,2**(attempt+1),(delay+1) if delay is not None else 0),f'HTTP {exc.code}')
                else:
                    self.set(max(INTERVAL,(delay+1) if delay is not None else 0),f'HTTP {exc.code}')
                    raise
                exc.close()
                if attempt==2: raise
            except (URLError,TimeoutError,ConnectionError):
                self.set(max(INTERVAL,2**(attempt+1)),'network error')
                if attempt==2: raise
            except BaseException:
                # Unknown outcome: keep the conservative reservation.
                raise
            else:
                self.set(INTERVAL,'normal request spacing')
                return result
        raise AssertionError('unreachable')
