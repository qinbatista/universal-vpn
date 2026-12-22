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
from urllib.parse import parse_qs, quote, unquote, urlsplit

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
        result = json.loads(body)
        # Shortcuts can treat a present empty string as a value and take its exit branch.
        if response['status'] < 400:
            self.assertNotIn('error', result, 'A successful response must skip the Shortcut error dialog')
        else:
            self.assertIsInstance(result['error'], str)
            self.assertTrue(result['error'].strip())
        return response['status'], result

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

    def test_short_link_and_profile_match_active_credentials(self):
        name = '北 京 & + #1/雪? 98.5Mbpsa'
        with patch('admin.time.sleep', self.activate):
            for port in PORTS:
                status, result = self.request('nodes', dict(name=name, port=port))
                self.assertEqual(status, 201)
                row = read(api.PEOPLE)['accounts'][-1]
                node, profile = result['node'], result['shadowrocket']
                uri = urlsplit(node['uri'])
                query = parse_qs(uri.query)
                self.assertEqual((uri.hostname, uri.port), (self.private['domain'], port))
                self.assertEqual((profile['host'], profile['port']), (uri.hostname, str(port)))
                self.assertEqual(unquote(uri.fragment), name)
                self.assertEqual(uri.fragment, quote(name, safe=''))
                self.assertEqual((list(profile)[-1], profile['title']), ('title', name))
                self.assertNotIn(row['id'], node['uri'])
                self.assertNotIn('uuid', profile)
                self.assertEqual(profile['peer'], query.get('peer', query.get('sni'))[0])
                if port in (443, 7002):
                    self.assertEqual(uri.username, row['uuid'])
                if port != 443:
                    self.assertEqual(unquote(uri.password or uri.username), row['password'])
                    self.assertEqual(profile['password'], row['password'])
                if port == 7000:
                    self.assertEqual(uri.scheme, 'hysteria2')
                    self.assertEqual((uri.path, uri.query), ('', 'peer=local.example'))
                    self.assertEqual((profile['type'], profile['obfs'], profile['obfsParam']), ('Hysteria2', 'none', ''))
                elif port == 7001:
                    self.assertEqual(query['obfs'], ['salamander'])
                    self.assertEqual(query['obfs-password'], [self.private['hysteria2_salamander']['obfs_password']])
                    self.assertEqual(profile['obfsParam'], query['obfs-password'][0])
                elif port == 443:
                    self.assertEqual((profile['password'], profile['publicKey'], profile['shortId']), (row['uuid'], query['pbk'][0], query['sid'][0]))
                    self.assertEqual(profile['flow'], 'xtls-rprx-vision')
                elif port == 7002:
                    self.assertEqual((profile['user'], profile['alpn'], profile['udp_relay_mode']), (row['uuid'], 'h3', 'native'))
                else:
                    self.assertEqual((profile['type'], query['allowInsecure']), ('Trojan', ['0']))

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
        self.assertEqual(result['summary'].splitlines()[-1].split(), ['HY2', '90', 'B/s', '527', 'B', '7000'])
        self.assertNotIn('password', json.dumps(result))
        self.assertNotIn('uri', row)
        self.assertEqual(self.request('usage?period=2026-02')[1]['total'], 7)
        day = self.request('usage?period=2026-03-03')[1]
        self.assertEqual(day['total'], 15)
        self.assertIn('527 B', day['summary'])
        self.assertNotIn('15 B', day['summary'])
        self.assertEqual(self.request('usage?period=2026-02-02')[0], 400)
        self.assertEqual(self.request('usage?period=2026-03-99')[0], 400)
        save(api.LIVE, {**read(api.LIVE), 'deltas': None, 'interval_seconds': 0})
        with patch('node_api.time.sleep'):
            waiting = self.request('usage')[1]
        self.assertIsNone(waiting['accounts'][0]['down_bytes_per_second'])
        self.assertEqual(waiting['summary'].count('—'), len(PORTS))
        self.assertNotIn('0 B/s', waiting['summary'])
        self.assertNotIn('/s', waiting['summary'])
        save(api.LIVE, {**read(api.LIVE), 'time': time.time() - 30})
        self.assertEqual(self.request('usage')[0], 503)

    def test_phone_table_has_one_header_and_one_row_per_account(self):
        self.state['months'] = {'2026-02': {'7000-default': [0, 3 << 30], '7001-default': [1 << 30, 0]}}
        save(api.USAGE, self.state)
        sample = read(api.LIVE)
        for count in range(6):
            speeds = {f'{p}-default': [2560, 5120] for p in list(PORTS)[:count]}
            save(api.LIVE, {**sample, 'deltas': speeds})
            report = self.request('usage')[1]
            self.assertEqual([item['port'] for item in report['accounts']], list(PORTS))
            header, rule, *rows = report['summary'].splitlines()
            self.assertEqual(header.split(), ['名称', '速度', '总流量', 'Port'])
            self.assertEqual(set(rule), {'─'})
            self.assertEqual([row.split()[-1] for row in rows], list(map(str, PORTS)))
            self.assertEqual(rows[1].split()[0], 'HY2')
            self.assertIn('3.00 GiB', rows[1])
            self.assertIn('1.00 GiB', rows[2])
            self.assertEqual(report['summary'].count('3.00 KiB/s'), count)
            self.assertEqual(sum('0 B/s' in row for row in rows), len(PORTS) - count)
            self.assertNotIn('默认', report['summary'])

    def test_column_edges_stay_fixed_for_mixed_width_values_and_names(self):
        for name, speed, total, port in [
            ('名称', '速度', '总流量', 'Port'),
            ('VLESS', '0 B/s', '0 B', '443'),
            ('旅行 A', '15.47 MiB/s', '903.8 GiB', '7001'),
            ('Office', '—', '64.70 GiB', '7000'),
            ('一个很长的节点名称', '200 KiB/s', '2.00 TiB', '7003'),
        ]:
            row = api.table_row(name, speed, total, port)
            self.assertTrue(row.startswith(name))
            numbers = row.splitlines()[-1]
            end = 0
            for cell, edge in ((speed, 11000), (total, 17000), (port, 21000)):
                end = numbers.index(cell, end) + len(cell)
                self.assertAlmostEqual(api.text_width(numbers[:end]), edge, delta=23)

    def test_next_sample_recovers_speed_and_preserves_named_accounts(self):
        with patch('admin.time.sleep', self.activate):
            node = self.request('nodes', dict(name='旅行', port=7000))[1]['node']
        snapshot = read(api.LIVE)
        warming = {**snapshot, 'deltas': None, 'interval_seconds': 0}
        fresh = {**snapshot, 'deltas': {node['id']: [0, 2560]}}
        with patch('node_api.live', side_effect=[warming, fresh]), patch('node_api.time.sleep') as pause:
            report = self.request('usage')[1]
        pause.assert_called_once()
        self.assertIn('旅行', report['summary'])
        self.assertIn('默认', report['summary'])
        self.assertEqual(report['summary'].count('7000'), 2)
        self.assertNotIn('速率采样中', report['summary'])
        self.assertEqual(report['summary'].splitlines()[4].split(), ['旅行', '1.00', 'KiB/s', '0', 'B', '7000'])

    def test_shortcut_outputs_and_key_separation(self):
        for create in (True, False):
            data = plistlib.dumps(Workflow('https://example.org').build(create))
            actions = plistlib.loads(data)['WFWorkflowActions']
            known = {}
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
                    link = known[parameters['WFInput']['Value']['OutputUUID']]
                    node = known[link['WFInput']['Value']['OutputUUID']]
                    self.assertEqual((node['WFDictionaryKey'], link['WFDictionaryKey']), ('node', 'uri'))
                    self.assertNotIn('clipboard_json', str(actions))
                references = plistlib.dumps(parameters).decode().split('<key>OutputUUID</key>')[1:]
                for ref in references:
                    self.assertIn(ref.split('<string>')[1].split('</string>')[0], known)
                known[parameters['UUID']] = parameters
            self.assertEqual(order.count('downloadurl'), 2 if create else 1)
            if create:
                self.assertLess(order.index('ask'), order.index('choosefromlist'))
                self.assertEqual(order[-2:], ['setclipboard', 'previewdocument'])
            else:
                self.assertNotIn('setclipboard', order)
