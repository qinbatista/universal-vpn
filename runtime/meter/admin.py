"""Root-only guest entry. Commands arrive on stdin, never as shell fragments."""
import fcntl
from datetime import date
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from accounts import PORTS, add, link, load_private, read, rows, save
from traffic import now, report

ROOT=Path('/etc/dockervpn')
PEOPLE=ROOT/'accounts/accounts.json'
LEDGER=ROOT/'traffic/usage.json'


def live():
    result=subprocess.run(['docker','exec','universal-vpn','cat','/run/dockervpn/live.json'],
                          capture_output=True,timeout=5,check=True)
    status=json.loads(result.stdout)
    if not status['ok'] or not 0<=time.time()-status['time']<15:
        raise RuntimeError('meter is not current')
    return status


def respond(obj):
    print(json.dumps(obj,ensure_ascii=False),flush=True)


def main(req):
    action=req['action']
    if not LEDGER.exists():
        print('分用户流量统计尚未启用。原 VPN 正常运行，尚无可查询的统计数据。',file=sys.stderr)
        raise SystemExit(3)
    if action in ('report','watch'):
        period=req.get('period')
        if period and not re.fullmatch(r'\d{4}-(0[1-9]|1[0-2])(-[0-3]\d)?',period):
            raise ValueError('invalid period')
        while True:
            active=live()
            registry=read(PEOPLE)
            users=rows(load_private(ROOT/'secrets.json'),registry)
            state=read(LEDGER)
            if active['rev']!=registry['rev']:
                raise RuntimeError('pending configuration')
            day=period if period and len(period)==10 else None
            if day and not date.fromisoformat(state['since'][:10])<=date.fromisoformat(day)<=date.fromisoformat(now()[:10]):
                raise ValueError('day outside measured range')
            if period and (period[:7]<state['since'][:7] or period[:7]>state['current'] or
                           (day and day[:7]!=state['current']) or
                           (not state.get('keep_months',True) and period[:7]!=state['current'])):
                raise ValueError('period outside retention')
            respond(report(users,state,active,month=period,port=req.get('port'),name=req.get('name'),day=day))
            if action!='watch':
                return
            time.sleep(2)
    if action not in ('link','add'):
        raise ValueError('bad action')
    with (ROOT/'accounts/manage.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        private=load_private(ROOT/'secrets.json')
        registry=read(PEOPLE)
        old=read(PEOPLE)
        current=live()
        if current['rev']!=registry['rev']:
            raise RuntimeError('active revision mismatch')
        if action=='link':
            user=next((u for u in rows(private,registry) if u['id']==req['id']),None)
            if not user or user['id'] not in current['ids']:
                raise ValueError('unknown account')
            respond({'name':user['name'],'id':user['id'],'port':user['port'],'uri':link(private,user)})
            return
        row,created=add(registry,req['port'],req['name'])
        if created:
            rows(private,registry)
            registry['rev']=secrets.token_hex(16)
            save(PEOPLE,registry)
            try:
                for _ in range(60):
                    time.sleep(.65)
                    try:
                        status=live()
                    except (RuntimeError,subprocess.SubprocessError):
                        continue
                    if status['rejected']==registry['rev']:
                        raise RuntimeError('new registry rejected')
                    if status['rev']==registry['rev'] and row['id'] in status['ids']:
                        break
                else:
                    raise RuntimeError('reload did not complete')
            except BaseException:
                save(PEOPLE,old)
                raise
        respond({'name':row['name'],'id':row['id'],'port':row['port'],'created':created})


if __name__=='__main__':
    os.umask(0o077)
    try:
        main(json.loads(sys.stdin.readline()))
    except (BrokenPipeError,KeyboardInterrupt):
        pass
    except Exception as exc:
        print('VPN query failed ('+type(exc).__name__+'). Check account, date and live status.',file=sys.stderr)
        sys.exit(1)
