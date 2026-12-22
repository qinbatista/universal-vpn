import datetime as dt
import os
import json
import sqlite3
import unittest
from pathlib import Path
import tempfile
from destinations import Journal,ZONE
from log_query import query

class LogCases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'demo.sqlite3'
        self.j=Journal(self.path)
        self.addCleanup(self.j.close)
        self.users=[{'id':'7001-default','port':7001,'name':'默认'},{'id':'7001-aaaaaaaabbbb','port':7001,'name':'甲'}]
        self.time=int(dt.datetime(2026,12,31,23,59,55,tzinfo=ZONE).timestamp())
        self.state={'months':{'2026-12':{self.users[0]['id']:[122,310],self.users[1]['id']:[34,50]}}}
        self.event={'Minute':self.time//60,'User':self.users[0]['id'],'Proto':'tcp','IP':'198.51.100.5','Domain':'EXAMPLE.test','First':self.time-5,'Last':self.time,'Port':443,'Opens':1,'Up':20,'Down':40}

    def add(self,**fields):
        self.j.pending.put({**self.event,**fields})

    def test_counts_and_filters(self):
        self.add()
        self.add(Opens=0,Up=5,Down=11)
        self.add(User=self.users[1]['id'],Domain='',Proto='udp')
        self.add(First=self.time-60,Last=self.time-60,Minute=self.time//60-1)
        self.assertEqual(self.j.write(self.users,self.state,self.time),0)
        q=lambda **req:query(req,self.path,self.time)
        self.assertEqual(q()['total'],{'up':65,'down':131,'opens':3})
        self.assertEqual(q(name='甲')['total']['down'],40)
        self.assertEqual(q(target='EXAMPLE')['total']['up'],45)
        self.assertEqual(q(name='甲')['records'][0]['domain'],'')
        self.assertEqual(len(q(mode='latest')['records']),3)
        self.assertEqual(len(q(target='198.51.100.5')['records']),2)
        self.assertEqual(q(port=7000)['records'],[])
        self.assertEqual(q(target="' OR 1=1 --")['records'],[])
        self.assertTrue(q(limit=1)['more'])
        self.assertEqual(q(limit=1,offset=1)['records'][0]['name'],'甲')
        self.assertFalse(self.path.stat().st_mode&0o077)

    def test_retirement_filters_choices_records_and_totals(self):
        for user in self.users:
            self.add(User=user['id'])
        self.j.write(self.users,self.state,self.time)
        retired=self.path.with_suffix('.retired.json')
        retired.write_text(json.dumps([self.users[0]['id']]))
        retired.chmod(0o600)
        for mode in ('top','latest','sites'):
            result=query({'mode':mode},self.path,self.time)
            self.assertEqual([u['id'] for u in result['accounts']],[self.users[1]['id']])
            self.assertEqual(result['total']['up'],20)
            self.assertEqual([r['account'] for r in result['records']],[self.users[1]['id']])
        self.assertEqual(query({'id':self.users[0]['id']},self.path,self.time)['records'],[])
        self.assertEqual(self.j.db.execute('SELECT count(*) FROM destinations').fetchone()[0],2)

    def test_no_password_url_or_unknown_ids(self):
        self.add(Domain='https://example.test/private?password=secret')
        self.add(User='unknown')
        self.add(IP='bad')
        self.assertEqual(self.j.write(self.users,self.state,self.time),3)
        self.assertEqual(query({},self.path,self.time)['records'],[])
        self.assertNotIn('secret',json.dumps(query({},self.path,self.time)))

    def test_calendar_boundary_retains_totals(self):
        self.add()
        self.j.write(self.users,self.state,self.time)
        self.add()
        self.j.write(self.users,self.state,self.time+6)
        self.assertEqual(self.j.db.execute('SELECT count(*) FROM destinations').fetchone()[0],0)
        self.assertEqual(self.j.db.execute("SELECT sum(up) FROM monthly WHERE month='2026-12'").fetchone()[0],156)
        self.assertEqual(len(query({},self.path,self.time+6)['accounts']),2)
        self.assertEqual(self.j.db.execute('PRAGMA integrity_check').fetchone()[0],'ok')
        self.assertEqual(self.state['months']['2026-12']['7001-default'],[122,310])
        with self.assertRaises(ValueError):
            query({'period':'2026-12-31'},self.path,self.time+6)

    def test_group_domain_with_separate_ip_only_targets(self):
        self.add()
        self.add(IP='198.51.100.12',Proto='udp',Port=53)
        self.add(Domain='',IP='198.51.100.12')
        self.add(Domain='',IP='198.51.100.13')
        self.j.write(self.users,self.state,self.time)
        result=query({'mode':'sites'},self.path,self.time)
        self.assertEqual(len(result['records']),3)
        self.assertEqual(result['records'][0]['ip'],'2 个 IP')
        self.assertEqual(result['records'][0]['up'],40)
        self.assertEqual(result['records'][0]['remote'],0)

    def test_restart_same_minute(self):
        self.add()
        self.j.write(self.users,self.state,self.time)
        self.j.close()
        self.j=Journal(self.path)
        self.addCleanup(self.j.close)
        self.j.write(self.users,self.state,self.time+1)
        self.assertEqual(query({},self.path,self.time+1)['total']['up'],20)
        self.assertFalse('password' in json.dumps(query({},self.path,self.time+1)))
if __name__=='__main__':
    os.umask(0o077)
    unittest.main()
