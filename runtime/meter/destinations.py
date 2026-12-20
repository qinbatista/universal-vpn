"""Current-month destination metadata, kept separately from credentials on the encrypted T7."""
import datetime as dt
import ipaddress
import json
from pathlib import Path
import queue
import re
import sqlite3
import threading
import time
from zoneinfo import ZoneInfo

ZONE=ZoneInfo("America/Los_Angeles")
DB=Path('/var/log/universal-vpn/access.sqlite3')
SCHEMA=1
MAX_QUEUE=32768

def month_start(t):
    return int(dt.datetime.fromtimestamp(t,ZONE).replace(day=1,hour=0,minute=0,second=0,microsecond=0).timestamp())


def open_writer(path):
    if path.is_symlink() or path.parent.is_symlink() or path.parent.stat().st_mode&0o077:
        raise ValueError("private journal directory required")
    if path.exists() and (not path.is_file() or path.stat().st_mode&0o077):
        raise ValueError("unsafe journal file")
    db=sqlite3.connect(path,timeout=1)
    path.chmod(0o600)
    version=db.execute('PRAGMA user_version').fetchone()[0]
    if version not in (0,SCHEMA):
        raise ValueError("unsupported journal version")
    if not version:
        db.execute('PRAGMA auto_vacuum=FULL')
        db.executescript('''
        BEGIN IMMEDIATE;
        CREATE TABLE destinations(
            minute INTEGER NOT NULL,account TEXT NOT NULL,port INTEGER NOT NULL,proto TEXT NOT NULL,
            domain TEXT NOT NULL,ip TEXT NOT NULL,remote_port INTEGER NOT NULL,
            first_seen INTEGER NOT NULL,last_seen INTEGER NOT NULL,opens INTEGER NOT NULL,
            up INTEGER NOT NULL,down INTEGER NOT NULL,
            PRIMARY KEY(minute,account,proto,domain,ip,remote_port)
        ) WITHOUT ROWID;
        CREATE INDEX account_time ON destinations(account,minute DESC);
        CREATE INDEX ip_time ON destinations(ip,minute DESC);
        CREATE INDEX domain_time ON destinations(domain,minute DESC);
        CREATE TABLE monthly(month TEXT,account TEXT,name TEXT,port INTEGER,up INTEGER,down INTEGER,
                            PRIMARY KEY(month,account)) WITHOUT ROWID;
        CREATE TABLE status(id INTEGER PRIMARY KEY CHECK(id=1),started INTEGER,checked INTEGER,
                            month_start INTEGER,lost INTEGER);
        PRAGMA user_version=1;
        COMMIT;
        ''')
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA secure_delete=ON')
    db.execute('PRAGMA synchronous=FULL')
    db.execute('PRAGMA busy_timeout=1200')
    db.execute('PRAGMA journal_size_limit=1048576')
    return db


def normalize(event,allowed,at):
    account=event['User']
    if account not in allowed or event['Proto'] not in ('tcp','udp'):
        raise ValueError('unrecognized account')
    domain=event['Domain'].lower().rstrip('.')
    if not re.fullmatch(r'[a-z0-9._-]{0,253}',domain):
        raise ValueError('invalid domain')
    ip=str(ipaddress.ip_address(event['IP'])) if event['IP'] else ''
    if not domain and not ip:
        raise ValueError('missing destination')
    minute,port,first,last,opens,up,down=(event[k] for k in ('Minute','Port','First','Last','Opens','Up','Down'))
    if not all(type(v) is int and 0<=v<2**61 for v in (minute,port,first,last,opens,up,down)):
        raise ValueError('invalid event')
    if not 0<port<65536 or not first//60==last//60==minute or not first<=last<=at+5:
        raise ValueError('invalid event time')
    return (minute,account,allowed[account]['port'],event['Proto'],domain,ip,port,first,last,opens,up,down)


class Journal:
    def __init__(self,path=DB):
        self.path=path
        self.db=None
        self.pending=queue.Queue(MAX_QUEUE)
        self.health={}
        self.lost=0
        self.last_saved=0
        self.buffer=[]
        self.started=time.monotonic()

    def attach(self,core,proc):
        self.health[core]=0
        def consume():
            try:
                with proc.stdout as pipe:
                    for raw in pipe:
                        if not raw.startswith(b'{') or len(raw)>2048:
                            continue
                        try:
                            event=json.loads(raw)
                            if 'LocalHeartbeat' in event:
                                self.health[core]=time.monotonic()
                                self.lost+=int(event['Lost'])
                            elif 'User' in event:
                                self.pending.put_nowait(event)
                        except (KeyError,TypeError,ValueError,queue.Full):
                            self.lost+=1
            except OSError:
                self.lost+=1
        threading.Thread(target=consume,daemon=True,name='destinations-'+core).start()

    def ready(self):
        return bool(self.db and len(self.health)==2 and all(time.monotonic()-v<10 for v in self.health.values()))

    def write(self,users,ledger,at):
        if self.db is None:
            self.db=open_writer(self.path)
        db=self.db
        allowed={u['id']:u for u in users}
        first_of_month=month_start(at)
        prior=db.execute('SELECT month_start,lost FROM status WHERE id=1').fetchone()
        if prior and first_of_month<prior[0]:
            raise ValueError('clock moved back')
        rollover=bool(prior and prior[0]<first_of_month)
        while len(self.buffer)<MAX_QUEUE:
            try:
                self.buffer.append(self.pending.get_nowait())
            except queue.Empty:
                break
        rows=[]
        rejected=0
        for event in self.buffer:
            try:
                row=normalize(event,allowed,at)
                if row[7]>=first_of_month:
                    rows.append(row)
            except (KeyError,TypeError,ValueError,AttributeError):
                rejected+=1
        month=dt.datetime.fromtimestamp(at,ZONE).strftime('%Y-%m')
        totals=ledger['months'].get(month,{})
        recent=[(month,k,u['name'],u['port'],*totals.get(k,[0,0])) for k,u in allowed.items()]
        errors=self.lost
        missing=(prior[1] if prior and not rollover else 0)+errors-self.last_saved+rejected
        with db:
            if rollover:
                db.execute('DELETE FROM destinations WHERE first_seen<?',(first_of_month,))
            db.executemany('''INSERT INTO destinations VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(minute,account,proto,domain,ip,remote_port) DO UPDATE SET
                first_seen=min(destinations.first_seen,excluded.first_seen),
                last_seen=max(destinations.last_seen,excluded.last_seen),
                opens=destinations.opens+excluded.opens,up=destinations.up+excluded.up,down=destinations.down+excluded.down''',rows)
            db.executemany('''INSERT INTO monthly VALUES(?,?,?,?,?,?) ON CONFLICT(month,account)
                DO UPDATE SET up=excluded.up,down=excluded.down,name=excluded.name
                WHERE monthly.up!=excluded.up OR monthly.down!=excluded.down OR monthly.name!=excluded.name''',recent)
            db.execute('''INSERT INTO status VALUES(1,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                checked=excluded.checked,month_start=excluded.month_start,lost=excluded.lost''',(at,at,first_of_month,missing))
        self.buffer.clear()
        self.last_saved=errors
        if rollover:
            db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        return missing

    def close(self):
        if self.db is not None:
            self.db.close()
