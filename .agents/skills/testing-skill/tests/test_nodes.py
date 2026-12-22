"""Synthetic requests against the actual WSGI app and the generated iPhone actions."""
import base64
import hashlib
from io import BytesIO
import json
from pathlib import Path
import plistlib
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT / 'runtime/meter'), str(ROOT / 'tools')]
from accounts import PORTS, save, read
from node_shortcuts import Workflow, KEY_PATH
from test_meter import demo
import node_api as api
from traffic import init


class NodeContracts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        paths = {name: root / (name + '.json') for name in ('PEOPLE', 'LIVE', 'USAGE', 'SECRET')}
        mounted = patch.multiple(api, **paths)
        mounted.start()
        self.addCleanup(mounted.stop)
        self.key = secrets.token_hex(32)
        save(root / 'node-api.json', {'sha256': hashlib.sha256(self.key.encode()).hexdigest()})
        self.private = demo()
        save(api.SECRET, self.private)
        save(api.PEOPLE, {'rev': 'initial', 'accounts': [], 'schema': 1})
        self.state = init('2026-02-02T09:00:00-08:00')
        save(api.USAGE, self.state)
        self.activate()

    def activate(self, *args):
        registry = read(api.PEOPLE)
        ids = [r['id'] for r in registry['accounts']]
        save(api.LIVE, dict(time=time.time(), ok=True, sample=self.state['since'], ids=ids, rev=registry['rev'], rejected=None, interval_seconds=2.5, deltas={}, ledger_updated=self.state['updated']))

    def request(self, resource, data=None, key=None):
        url = urlsplit(api.PREFIX + resource)
        encoded = json.dumps(data).encode() if data is not None else b''
        env = {'HTTP_AUTHORIZATION': 'Bearer ' + (key if key is not None else self.key),
               'REQUEST_METHOD': 'POST' if data is not None else 'GET', 'PATH_INFO': url.path, 'QUERY_STRING': url.query,
               'CONTENT_TYPE': 'application/json', 'CONTENT_LENGTH': str(len(encoded)), 'wsgi.input': BytesIO(encoded)}
        response = {}
        def receive(status, headers):
            response['status'] = int(status.split()[0])
            self.assertEqual(dict(headers)['Cache-Control'], 'no-store')
        body = b''.join(api.application(env, receive))
        self.assertNotIn(self.key.encode(), body)
        self.assertNotIn(self.private['reality']['private_key'].encode(), body)
        return response['status'], json.loads(body)

    def test_auth_and_validation_precede_writes(self):
        for endpoint in ('ports', 'usage', 'nodes'):
            self.assertEqual(self.request(endpoint, key='0' * 64)[0], 401)
        for port in (True, 443.0, 22, {}, '443 · invented'):
            self.assertEqual(self.request('nodes', dict(name='手机', port=port))[0], 400)
        for name in ('', '默认', 'x\ny', 'x' * 49):
            self.assertEqual(self.request('nodes', dict(name=name, port=443))[0], 400)
        self.assertEqual(self.request('nodes', dict(name='a', port=443, action='link'))[0], 400)
        self.assertEqual(read(api.PEOPLE)['accounts'], [])

    def test_activation_retry_and_private_qr(self):
        choices = self.request('ports')[1]['choices']
        self.assertEqual(len(choices), 5)
        with patch('admin.time.sleep', self.activate):
            for choice, port in zip(choices, PORTS):
                status, result = self.request('nodes', dict(name='我的手机 & 1', port=choice))
                self.assertEqual(status, 201)
                node = result['node']
                self.assertEqual(json.loads(result['clipboard_json']), node)
                self.assertEqual(urlsplit(node['uri']).port, port)
                self.assertTrue(base64.b64decode(result['qr_png_base64']).startswith(b'\x89PNG'))
                status, retry = self.request('nodes', dict(name='我的手机 & 1', port=port))
                self.assertEqual((status, retry['node'], retry['created']), (200, node, False))
        self.assertEqual(len(read(api.PEOPLE)['accounts']), 5)
        save(api.LIVE, {**read(api.LIVE), 'ids': []})
        status, missing = self.request('nodes', dict(name='我的手机 & 1', port=443))
        self.assertEqual(status, 503)
        self.assertNotIn('node', missing)

    def test_usage_rates_periods_and_stale_snapshot(self):
        user = '7000-default'
        self.state.update(current='2026-03', months={'2026-02': {user: [3, 4]}, '2026-03': {user: [120, 400]}}, days={'2026-03-03': {user: [5, 10]}})
        save(api.USAGE, self.state)
        save(api.LIVE, {**read(api.LIVE), 'sample': '2026-03-03T11:22:00-08:00', 'deltas': {user: [25, 200]}})
        status, result = self.request('usage?id=7000-default')
        self.assertEqual(status, 200)
        row, = result['accounts']
        self.assertEqual((row['up_bytes_per_second'], row['down_bytes_per_second']), (10, 80))
        self.assertEqual((row['total'], row['retained_total']), (520, 527))
        self.assertNotIn('password', json.dumps(result))
        self.assertNotIn('uri', row)
        self.assertEqual(self.request('usage?period=2026-02')[1]['total'], 7)
        self.assertEqual(self.request('usage?period=2026-03-03')[1]['total'], 15)
        self.assertEqual(self.request('usage?period=2026-02-02')[0], 400)
        self.assertEqual(self.request('usage?period=2026-03-99')[0], 400)
        save(api.LIVE, {**read(api.LIVE), 'deltas': None, 'interval_seconds': 0})
        self.assertIsNone(self.request('usage')[1]['accounts'][0]['down_bytes_per_second'])
        save(api.LIVE, {**read(api.LIVE), 'time': time.time() - 30})
        self.assertEqual(self.request('usage')[0], 503)

    def test_shortcut_outputs_and_key_separation(self):
        for create in (True, False):
            data = plistlib.dumps(Workflow('https://example.org').build(create))
            actions = plistlib.loads(data)['WFWorkflowActions']
            known = set()
            order = []
            for action in actions:
                kind = action['WFWorkflowActionIdentifier'].split('actions.')[1]
                parameters = action['WFWorkflowActionParameters']
                order.append(kind)
                if kind == 'documentpicker.open':
                    self.assertEqual(parameters['WFGetFilePath'], KEY_PATH)
                if kind == 'downloadurl':
                    self.assertIn('Authorization', str(parameters['WFHTTPHeaders']))
                    self.assertNotIn('Bearer', str(parameters['WFURL']))
                if kind == 'setclipboard':
                    self.assertTrue(parameters['WFLocalOnly'])
                    self.assertEqual(parameters['WFInput']['Value']['OutputName'], 'clipboard_json')
                references = plistlib.dumps(parameters).decode().split('<key>OutputUUID</key>')[1:]
                for ref in references:
                    self.assertIn(ref.split('<string>')[1].split('</string>')[0], known)
                known.add(parameters['UUID'])
            self.assertEqual(order.count('downloadurl'), 2 if create else 1)
            if create:
                self.assertLess(order.index('ask'), order.index('choosefromlist'))
                self.assertEqual(order[-2:], ['setclipboard', 'previewdocument'])
            else:
                self.assertNotIn('setclipboard', order)
