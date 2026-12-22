"""Read-only, local operator query for the Universal VPN log. No credential input."""
import datetime as dt
import json
import ipaddress
from pathlib import Path
import sqlite3
import sys
import time
from destinations import DB,ZONE,SCHEMA,month_start


def retired_ids(path):
    """Read the reset's identifier list without access to any account credentials."""
    retired=path.with_suffix('.retired.json')
    if not retired.exists() and not retired.is_symlink():
        return []
    if retired.is_symlink() or not retired.is_file() or retired.stat().st_mode&0o077:
        raise ValueError('unsafe retirement list')
    ids=json.loads(retired.read_text(encoding='utf-8'))
    if not isinstance(ids,list) or not all(isinstance(item,str) for item in ids):
        raise ValueError('invalid retirement list')
    return ids


def query(req,path=DB,at=None):
    at=int(time.time()) if at is None else at
    local=dt.datetime.fromtimestamp(at,ZONE)
    first=month_start(at)
    when=req.get('period','month')
    if when=='today':
        first=max(first,int(local.replace(hour=0,minute=0,second=0,microsecond=0).timestamp()))
    elif when in ('hour','day'):
        first=max(first,at-(3600 if when=='hour' else 86400))
    elif when!='month':
        day=dt.date.fromisoformat(when)
        if day>local.date() or day.strftime('%Y-%m')!=local.strftime('%Y-%m'):
            raise ValueError('outside current month')
        first=int(dt.datetime.combine(day,dt.time(),tzinfo=ZONE).timestamp())
    until=at
    if when not in ('today','month','hour','day'):
        until=min(until,int(dt.datetime.combine(day+dt.timedelta(days=1),dt.time(),tzinfo=ZONE).timestamp())-1)
    mode=req.get('mode','top')
    limit=req.get('limit',100)
    offset=req.get('offset',0)
    if mode not in ('top','latest','sites') or type(limit)!=int or not 1<=limit<=500 or type(offset)!=int or not 0<=offset<=100000000:
        raise ValueError('invalid range')
    search=req.get('target','').strip().lower()
    if len(search)>253:
        raise ValueError('search too long')
    cond=['d.minute BETWEEN ? AND ?']
    args=[first//60,until//60]
    if search:
        try:
            ip=str(ipaddress.ip_address(search))
        except ValueError:
            cond.append('(instr(d.domain,?)>0 OR instr(d.ip,?)>0)')
            args.extend([search,search])
        else:
            cond.append('d.ip=?')
            args.append(ip)
    for field,k in (('port','d.port'),('id','d.account'),('name','m.name'),('protocol','d.proto'),('remote_port','d.remote_port')):
        if req.get(field):
            cond.append(k+'=?')
            args.append(req[field])
    if path.is_symlink() or not path.is_file() or path.stat().st_mode&0o077:
        raise ValueError('unsafe/missing journal')
    db=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=3)
    db.row_factory=sqlite3.Row
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA cache_size=-8192')
        db.execute('BEGIN')
        if db.execute('PRAGMA user_version').fetchone()[0]!=SCHEMA:
            raise ValueError('schema mismatch')
        status=dict(db.execute('SELECT started,checked,lost FROM status WHERE id=1').fetchone())
        month=local.strftime('%Y-%m')
        retired=retired_ids(path)
        monthly='SELECT account,name,port,up,down FROM monthly WHERE month=?'
        params=[month]
        if retired:
            monthly+=' AND account NOT IN (SELECT value FROM json_each(?))'
            params.append(json.dumps(retired))
        accounts=[dict(r) for r in db.execute('SELECT account AS id,name,port,up,down FROM ('+monthly+') ORDER BY port,name,account',params)]
        frm=' FROM destinations d JOIN ('+monthly+') m ON m.account=d.account WHERE '+' AND '.join(cond)
        params+=args
        total=dict(db.execute('SELECT ifnull(sum(d.up),0) AS up,ifnull(sum(d.down),0) AS down,ifnull(sum(d.opens),0) AS opens'+frm,params).fetchone())
        cols='SELECT d.account AS account,m.name AS name,d.port AS port,d.proto AS proto,d.domain AS domain,d.ip AS ip,d.remote_port AS remote,'
        if mode=='sites':
            sql="""SELECT d.account AS account,m.name AS name,d.port AS port,d.domain AS domain,
                CASE WHEN count(DISTINCT d.ip)>1 THEN printf('%d 个 IP',count(DISTINCT d.ip)) ELSE min(d.ip) END AS ip,
                CASE WHEN min(d.proto)!=max(d.proto) THEN 'tcp/udp' ELSE min(d.proto) END AS proto,
                CASE WHEN min(d.remote_port)!=max(d.remote_port) THEN 0 ELSE min(d.remote_port) END AS remote,
                min(d.first_seen) AS first,max(d.last_seen) AS last,sum(d.opens) AS opens,sum(d.up) AS up,sum(d.down) AS down"""+frm+"""
                GROUP BY d.account,d.domain,CASE WHEN d.domain='' THEN d.ip ELSE '' END
                ORDER BY sum(d.up+d.down) DESC,last DESC,d.account,d.domain,ip"""
        elif mode=='top':
            sql=cols+'min(d.first_seen) AS first,max(d.last_seen) AS last,sum(d.opens) AS opens,sum(d.up) AS up,sum(d.down) AS down'+frm+'''
                GROUP BY d.account,d.proto,d.domain,d.ip,d.remote_port
                ORDER BY sum(d.up+d.down) DESC,last DESC,d.account,d.ip,d.domain,d.remote_port,d.proto'''
        else:
            sql=cols+'d.first_seen AS first,d.last_seen AS last,d.opens AS opens,d.up AS up,d.down AS down'+frm+'''
                ORDER BY d.minute DESC,d.last_seen DESC,d.account,d.ip,d.domain,d.remote_port,d.proto'''
        records=[dict(r) for r in db.execute(sql+' LIMIT ? OFFSET ?',params+[limit+1,offset])]
        return {'status':status,'accounts':accounts,'records':records[:limit],'more':len(records)>limit,
                'total':total,'from':first,'to':until,'zone':str(ZONE),'month':month,'mode':mode}
    finally:
        db.close()


if __name__=='__main__':
    try:
        req=json.loads(sys.stdin.buffer.readline(8192))
        print(json.dumps(query(req),ensure_ascii=False))
    except Exception as error:
        print('Private log query unavailable ('+type(error).__name__+').',file=sys.stderr)
        sys.exit(1)
