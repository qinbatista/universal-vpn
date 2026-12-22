"""Root-only guest entry. Commands arrive on stdin, never as shell fragments."""
import copy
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
    result = manage(req, PEOPLE, ROOT/'secrets.json', live)
    if action == 'add':
        del result['uri']
    respond(result)


def manage(req, people, secret, status, *, nonblocking=False):
    """Serialize the CLI and HTTPS writers through the same on-disk lock."""
    with people.with_name('manage.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        private = load_private(secret)
        registry = read(people)
        current = status()
        if current['rev'] != registry['rev']:
            raise RuntimeError('active revision mismatch')
        users = rows(private, registry)
        if req['action'] == 'link':
            row = next((user for user in users if user['id'] == req['id']), None)
            if not row or row['id'] not in current['ids']:
                raise ValueError('unknown account')
            return {'name': row['name'], 'id': row['id'], 'port': row['port'], 'uri': link(private, row)}
        if req['action'] != 'add':
            raise ValueError('bad action')
        candidate = copy.deepcopy(registry)
        row, created = add(candidate, req['port'], req['name'])
        uri = link(private, row)
        if created:
            rows(private, candidate)
            candidate['rev'] = secrets.token_hex(16)
            save(people, candidate)
            try:
                wait_active(status, candidate['rev'], row['id'])
            except BaseException:
                if read(people)['rev'] == candidate['rev']:
                    save(people, registry)
                raise
        elif row['id'] not in current['ids']:
            raise RuntimeError('account is not active')
        return {'name': row['name'], 'id': row['id'], 'port': row['port'], 'created': created, 'uri': uri}


def wait_active(status, revision, account_id):
    deadline = time.monotonic() + 39
    while time.monotonic() < deadline:
        time.sleep(.35)
        try:
            current = status()
        except (RuntimeError, subprocess.SubprocessError, FileNotFoundError):
            continue
        if current['rejected'] == revision:
            raise RuntimeError('new registry rejected')
        if current['rev'] == revision and account_id in current['ids']:
            return
    raise RuntimeError('reload did not complete')


if __name__=='__main__':
    os.umask(0o077)
    try:
        main(json.loads(sys.stdin.readline()))
    except (BrokenPipeError,KeyboardInterrupt):
        pass
    except Exception as exc:
        print('VPN query failed ('+type(exc).__name__+'). Check account, date and live status.',file=sys.stderr)
        sys.exit(1)
