import copy
import json
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch
import uuid
from urllib.parse import urlsplit,unquote,parse_qs
import accounts as a
from traffic import Ledger,init,report,sample
import admin

ROOT=Path(os.environ.get('VPN_TEMPLATE_DIR',Path(__file__).resolve().parents[1]/'templates'))
AT='2026-12-20T10:11:12-08:00'
def demo():
    reality=str(uuid.uuid4())
    return {'domain':'local.example','reality':{'uuid':reality,'clients':[{'flow':'xtls-rprx-vision','id':reality}],
        'private_key':secrets.token_urlsafe(32),'public_key':secrets.token_urlsafe(32),'short_id':secrets.token_hex(8),
        'server_name':'www.example.com','target':'www.example.com:443'},
        'hysteria2':{'password':secrets.token_urlsafe(20)},
        'hysteria2_salamander':{'password':secrets.token_urlsafe(20),'obfs_password':secrets.token_urlsafe(20)},
        'tuic':{'uuid':str(uuid.uuid4()),'password':secrets.token_urlsafe(20)},
        'trojan':{'password':secrets.token_urlsafe(20)}}

class Tests(unittest.TestCase):
    def setUp(self):
        self.sec=demo()
        self.reg={'rev':'fixture','schema':1,'accounts':[]}
        for p in a.PORTS:
            for name in ('甲','乙'):
                a.add(self.reg,p,name)
        self.users=a.rows(self.sec,self.reg)
        self.bundle=a.configs(ROOT,self.sec,self.users)
        self.epochs={'xray':'first','sing-box':'first'}
        self.state=init(AT)
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir=Path(self.tmp.name)

    def snapshots(self,n):
        result={'xray':{},'sing-box':{}}
        for i,u in enumerate(self.users,1):
            base='user>>>'+a.identity(u)+'>>>traffic>>>'
            result[a.CORE[u['port']]].update({base+'uplink':n*i,base+'downlink':10*n*i})
        return result

    def test_every_port_separate_identity(self):
        self.assertEqual(len(set(a.identity(u) for u in self.users)),15)
        x=self.bundle['xray.json']; s=self.bundle['sing-box.json']
        self.assertEqual(len(x['inbounds'][0]['settings']['clients']),3)
        self.assertEqual(x['inbounds'][0]['settings']['clients'][0]['id'],self.sec['reality']['uuid'])
        self.assertTrue(x['policy']['levels']['0']['statsUserUplink'])
        self.assertTrue(x['policy']['levels']['0']['statsUserDownlink'])
        self.assertEqual(x['api']['listen'],'127.0.0.1:18443')
        self.assertEqual(s['experimental']['v2ray_api']['listen'],'127.0.0.1:18700')
        self.assertEqual(len(s['experimental']['v2ray_api']['stats']['users']),12)
        for inbound in s['inbounds']:
            self.assertEqual(len(set(u['password'] for u in inbound['users'])),3)
            self.assertEqual(inbound['users'][0]['password'],self.sec[a.SECTIONS[inbound['listen_port']]]['password'])
        before=a.render(ROOT,self.sec)
        self.assertEqual(x['routing'],before['xray.json']['routing'])
        self.assertEqual(s['route'],before['sing-box.json']['route'])
        self.assertEqual(s['dns'],before['sing-box.json']['dns'])

    def test_explicit_registry_stays_empty_until_provisioned(self):
        registry={'schema':2,'accounts':[],'rev':'reset'}
        self.assertEqual(a.rows(self.sec,registry),[])
        for port in [None,*a.PORTS]:
            candidate=copy.deepcopy(registry)
            if port is not None:
                a.add(candidate,port,'甲')
            users=a.rows(self.sec,candidate)
            cfg=a.configs(ROOT,self.sec,users)
            for core in cfg.values():
                for inbound in core['inbounds']:
                    active=inbound.get('port',inbound.get('listen_port'))==port
                    auth=inbound['settings']['clients'] if 'settings' in inbound else inbound['users']
                    self.assertEqual(len(auth),int(active))
                    self.assertEqual(inbound['listen'],'0.0.0.0' if active else '127.0.0.1')
            self.assertFalse(any(u['id'].endswith('-default') for u in users))
        with self.assertRaises(ValueError):
            a.rows(self.sec,{**registry,'schema':3})

    def test_links_and_identity(self):
        baseline={item['port']:item['uri'].split('#')[0] for item in a.client_links(self.sec)}
        for user in self.users:
            link=a.link(self.sec,user)
            parsed=urlsplit(link)
            if user['name']=='默认':
                self.assertEqual(link.split('#')[0],baseline[user['port']])
            self.assertEqual(parsed.port,user['port'])
            self.assertEqual(parsed.hostname,'local.example')
            self.assertIn(user['id'],unquote(parsed.fragment))
            if 'uuid' in user:
                self.assertEqual(parsed.username,user['uuid'])
            if 'password' in user:
                self.assertEqual(unquote(parsed.password or parsed.username),user['password'])
            if user['port']==7001:
                self.assertEqual(parse_qs(parsed.query)['obfs-password'][0],self.sec['hysteria2_salamander']['obfs_password'])
            self.assertNotIn(self.sec['reality']['private_key'],link)

    def test_no_duplicate_on_retry(self):
        old=copy.deepcopy(self.reg)
        self.assertFalse(a.add(self.reg,7003,'甲')[1])
        self.assertEqual(self.reg,old)

    def test_invalid_id_and_password_rejected(self):
        for name in ['默认','',' \n','a\nb','\033[H']:
            with self.assertRaises(ValueError):
                a.add(self.reg,7002,name)
        with self.assertRaises(ValueError):
            a.add(self.reg,7009,'丙')
        self.reg['accounts'][-1]['password']=self.reg['accounts'][-2]['password']
        with self.assertRaises(ValueError):
            a.rows(self.sec,self.reg)

    def test_per_id_and_per_name(self):
        snap=self.snapshots(1)
        sample(self.state,self.users,snap,self.epochs,AT)
        self.assertFalse(sample(self.state,self.users,snap,self.epochs,AT))
        sample(self.state,self.users,self.snapshots(4),self.epochs,AT)
        for i,user in enumerate(self.users,1):
            self.assertEqual(self.state['months']['2026-12'][user['id']],[4*i,40*i])
        results=report(self.users,self.state,{'ok':True,'sample':AT},name='甲')
        self.assertEqual(len(results['accounts']),5)
        self.assertEqual(results['total'],sum(44*i for i,u in enumerate(self.users,1) if u['name']=='甲'))
        self.assertNotIn('password',json.dumps(results))
        self.assertNotIn('uuid',json.dumps(self.state))
        self.assertNotIn(self.sec['trojan']['password'],json.dumps(self.state))

    def test_restart_higher_than_old_and_missing_meter(self):
        snap=self.snapshots(2)
        sample(self.state,self.users,snap,self.epochs,AT)
        sample(self.state,self.users,{'xray':None,'sing-box':{}},self.epochs,AT)
        self.epochs['xray']='new'
        sample(self.state,self.users,self.snapshots(5),self.epochs,AT)
        self.assertEqual(self.state['months']['2026-12']['443-default'],[7,70])
        self.assertEqual(self.state['months']['2026-12']['7000-default'],[10,100])
        sample(self.state,self.users,self.snapshots(1),self.epochs,AT)
        self.assertEqual(self.state['months']['2026-12']['7000-default'],[12,120])

    def test_rollover_and_persistence(self):
        filename=self.dir/'traffic.json'
        a.save(filename,self.state)
        self.assertEqual(filename.stat().st_mode&0o777,0o600)
        l=Ledger(filename)
        l.update(self.users,self.snapshots(3),self.epochs,AT,event='started')
        original=copy.deepcopy(self.reg)
        l=Ledger(filename)
        l.update(self.users,self.snapshots(5),self.epochs,'2027-01-01T00:00:00-08:00')
        v=a.read(filename)
        self.assertEqual(v['months']['2026-12']['443-default'],[3,30])
        self.assertEqual(v['months']['2027-01']['443-default'],[2,20])
        self.assertEqual(list(v['days']),['2027-01-01'])
        self.assertEqual(v['events'],[])
        self.assertEqual(self.reg,original)

    def test_strict_retention_and_idle_rollover(self):
        self.state['keep_months']=False
        snap=self.snapshots(2)
        sample(self.state,self.users,snap,self.epochs,AT)
        self.assertTrue(sample(self.state,self.users,snap,self.epochs,'2027-01-01T00:00:01-08:00'))
        self.assertEqual(self.state['months'],{})
        self.assertEqual(self.state['days'],{})
        self.assertEqual(len(self.users),15)

    def test_write_failure_replays_without_doubling(self):
        filename=self.dir/'traffic.json'
        a.save(filename,self.state)
        book=Ledger(filename)
        with patch('traffic.save',side_effect=OSError()):
            with self.assertRaises(OSError):
                book.update(self.users,self.snapshots(1),self.epochs,AT)
        book.update(self.users,self.snapshots(4),self.epochs,AT)
        self.assertEqual(a.read(filename)['months']['2026-12']['443-default'],[4,40])

    def test_admin_rollback_and_add(self):
        (self.dir/'accounts').mkdir()
        file=self.dir/'accounts/accounts.json'
        a.save(file,self.reg)
        a.save(self.dir/'secrets.json',self.sec)
        req={'action':'add','port':7001,'name':'丙'}
        def status():
            r=a.read(file)
            return {'rev':r['rev'],'ids':[u['id'] for u in r['accounts']],'rejected':None}
        with patch.object(admin,'LEDGER',file),patch.object(admin,'ROOT',self.dir),patch.object(admin,'PEOPLE',file),patch('admin.time.sleep'),patch('admin.respond') as response:
            with patch('admin.live',side_effect=lambda:{**status(),'rejected':status()['rev']}):
                with self.assertRaises(RuntimeError): admin.main(req)
            self.assertEqual(a.read(file),self.reg)
            with patch('admin.live',side_effect=status):
                admin.main(req)
                result=response.call_args[0][0]
                self.assertTrue(result['created'])
                self.assertNotIn('password',result)
                admin.main(req)
                self.assertFalse(response.call_args[0][0]['created'])
                admin.main({'action':'link','id':result['id']})
                self.assertTrue(response.call_args[0][0]['uri'].startswith('hysteria2://'))

if __name__=='__main__':
    unittest.main(verbosity=2)
