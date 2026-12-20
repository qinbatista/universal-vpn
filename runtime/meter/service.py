"""Run the two existing VPN cores, validate changes before replacement, and sample counters."""
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

from accounts import configs, load_private, read, rows, save
from traffic import Ledger, now
import sqlite3
from destinations import Journal

BASE=Path(__file__).resolve().parent
RUNTIME=Path('/run/dockervpn')
PEOPLE=Path('/run/vpn-accounts/accounts.json')
SECRET=Path('/run/secrets/dockervpn.json')
USAGE=Path('/var/lib/dockervpn/usage.json')
BINS={key:str(BASE/'audit'/key) for key in ('xray','sing-box')}
stop=False


def secret_configs(registry):
    private=load_private(SECRET)
    users=rows(private,registry)
    return users, configs('/app',private,users)


def checked(bundle):
    with tempfile.TemporaryDirectory(dir=RUNTIME) as directory:
        for core,exe in BINS.items():
            path=Path(directory)/(core+'.json')
            save(path,bundle[path.name])
            verify=['run','-test'] if core=='xray' else ['check']
            proc=subprocess.run([exe,*verify,'-c',path],capture_output=True,timeout=20)
            if proc.returncode:
                raise RuntimeError(core+' rejected candidate')


def counters():
    result=subprocess.run([BASE/'readstats'],capture_output=True,timeout=3,check=True)
    return json.loads(result.stdout)


def terminate(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def listeners():
    found={'tcp':set(),'udp':set()}
    for proto,ports in found.items():
        for suffix in ('','6'):
            source=Path('/proc/net')/(proto+suffix)
            if not source.exists():
                continue
            for line in source.read_text().splitlines()[1:]:
                parts=line.split()
                if proto=='udp' or parts[3]=='0A':
                    ports.add(int(parts[1].split(':')[1],16))
    return {443,7003,18443,18700}<=found['tcp'] and {7000,7001,7002}<=found['udp']


def healthy():
    live=read(RUNTIME/'live.json')
    kids=read(RUNTIME/'children.json')
    for kid in kids:
        os.kill(kid['pid'],0)
    return len(kids)==2 and listeners() and live['ok'] and live.get('journal',False) and 0<=time.time()-live['time']<15


class Runtime:
    def __init__(self):
        self.ledger=Ledger(USAGE)
        self.journal=Journal()
        self.procs={}
        self.epochs={}
        self.registry=read(PEOPLE)
        self.users,self.bundle=secret_configs(self.registry)
        self.error=None

    def start(self,core,bundle):
        filename=core+'.json'
        save(RUNTIME/filename,bundle[filename])
        proc=subprocess.Popen([BINS[core],'run','-c',RUNTIME/filename],
                              stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              env={**os.environ,'DVPN_LOCAL_USAGE':'1'})
        self.journal.attach(core,proc)
        self.procs[core]=proc
        self.epochs[core]=secrets.token_hex(12)

    def verify(self):
        for _ in range(45):
            if any(p.poll() is not None for p in self.procs.values()):
                raise RuntimeError('core exited during start')
            if listeners() and all(self.journal.health.get(k) for k in BINS) and all(isinstance(v,dict) for v in counters().values()):
                save(RUNTIME/'children.json',[{'pid':proc.pid} for proc in self.procs.values()])
                return
            time.sleep(.15)
        raise RuntimeError('VPN listeners or counters unavailable')

    def sample(self,event=None):
        at=now()
        try:
            counts=counters()
            ok=all(isinstance(counts.get(k),dict) for k in BINS)
            self.ledger.update(self.users,counts,self.epochs,at,event)
        except (OSError,ValueError,KeyError,subprocess.SubprocessError):
            ok=False
        missing=None
        try:
            missing=self.journal.write(self.users,self.ledger.state,int(time.time()))
            journal_ok=self.journal.ready()
        except (sqlite3.Error,ValueError,OSError):
            journal_ok=False
        save(RUNTIME/'live.json',{'sample':at,'journal':journal_ok,'missing':missing,'time':time.time(),'ok':ok,'rev':self.registry['rev'],
                                  'rejected':self.error,'ids':[u['id'] for u in self.users]})
        return ok

    def reload(self,proposal):
        try:
            users,bundle=secret_configs(proposal)
            checked(bundle)
        except (ValueError,KeyError,OSError,RuntimeError,subprocess.SubprocessError):
            self.error=proposal['rev']
            return
        if not self.sample():
            return
        changed=[k for k in BINS if self.bundle[k+'.json']!=bundle[k+'.json']]
        try:
            for core in changed:
                terminate(self.procs[core])
                self.start(core,bundle)
            self.verify()
        except Exception:
            for core in changed:
                terminate(self.procs[core])
                self.start(core,self.bundle)
            self.verify()
            self.error=proposal['rev']
            self.sample('reverted')
            return
        self.users,self.bundle,self.registry=users,bundle,proposal
        self.error=None
        self.sample('activated')

    def run(self):
        checked(self.bundle)
        try:
            for core in BINS:
                self.start(core,self.bundle)
            self.verify()
            self.sample('started')
            next_poll=time.monotonic()+2
            while not stop:
                if any(p.poll() is not None for p in self.procs.values()):
                    raise RuntimeError('VPN process exited')
                if time.monotonic()>=next_poll:
                    self.sample()
                    try:
                        proposal=read(PEOPLE)
                        if proposal['rev'] not in (self.registry['rev'],self.error):
                            self.reload(proposal)
                    except (ValueError,KeyError,OSError):
                        pass
                    next_poll=time.monotonic()+2
                time.sleep(.15)
        finally:
            try:
                if len(self.procs)==2:
                    self.sample('stopped')
            finally:
                for proc in self.procs.values():
                    terminate(proc)
                self.journal.close()
                for name in ('children.json','live.json'):
                    (RUNTIME/name).unlink(missing_ok=True)


def shutdown(signum,frame):
    global stop
    stop=True


if __name__=='__main__':
    os.umask(0o077)
    try:
        action=sys.argv[1] if len(sys.argv)>1 else 'serve'
        if action=='check':
            checked(secret_configs(read(PEOPLE))[1])
            print('Validated all VPN protocol configurations')
        elif action=='health':
            sys.exit(0 if healthy() else 1)
        elif action=='serve':
            signal.signal(signal.SIGTERM,shutdown)
            signal.signal(signal.SIGINT,shutdown)
            Runtime().run()
        else:
            sys.exit(2)
    except Exception as error:
        print('VPN operation failed ('+type(error).__name__+'); private details suppressed',file=sys.stderr)
        sys.exit(1)
