"""Synthetic requests against the actual WSGI app and the generated iPhone actions."""
import base64
import hashlib
from io import BytesIO
import json
import os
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
            response['headers'] = dict(headers)
            self.assertEqual(dict(headers)['Cache-Control'], 'no-store')
        body = b''.join(api.application(env, receive))
        self.assertNotIn(self.key.encode(), body)
        self.assertNotIn(self.private['reality']['private_key'].encode(), body)
        if response['headers']['Content-Type'] == 'application/pdf':
            self.assertEqual(int(response['headers']['Content-Length']), len(body))
            self.assertEqual(response['headers']['Content-Disposition'], 'inline; filename="VPN.pdf"')
            return response['status'], body
        result = json.loads(body)
        # Shortcuts can treat a present empty string as a value and take its exit branch.
        if response['status'] < 400:
            self.assertNotIn('error', result, 'A successful response must skip the Shortcut error dialog')
        else:
            self.assertIsInstance(result['error'], str)
            self.assertTrue(result['error'].strip())
        return response['status'], result

    def test_auth_and_validation_precede_writes(self):
        for endpoint in ('ports', 'usage', 'usage.pdf', 'nodes'):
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
        labels = {'7000': 'Hysteria2 42.1Mbps', '7003': 'TLS #1 / 测速'}
        save(api.PEOPLE.with_name('node-titles.json'), labels)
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
                title = labels.get(str(port), PORTS[port])
                self.assertEqual(row['name'], name)
                self.assertEqual((node['name'], unquote(uri.fragment)), (title, title))
                self.assertEqual(uri.fragment, quote(title, safe=''))
                self.assertEqual((list(profile)[-1], profile['title']), ('title', title))
                self.assertNotIn(name, json.dumps(result, ensure_ascii=False))
                self.assertNotIn(quote(name, safe=''), node['uri'])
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

    def test_same_port_same_title_preserves_private_identities_and_distinct_credentials(self):
        with patch('admin.time.sleep', self.activate):
            for port, title in PORTS.items():
                accounts = []
                for name in ('后台甲', '后台乙'):
                    status, created = self.request('nodes', dict(name=name, port=port))
                    self.assertEqual(status, 201)
                    node = created['node']
                    self.assertEqual((node['name'], created['shadowrocket']['title']), (title, title))
                    self.assertEqual(unquote(urlsplit(node['uri']).fragment), title)
                    self.assertNotIn(name, json.dumps(created, ensure_ascii=False))
                    self.assertEqual(self.request('nodes', dict(name=name, port=port))[1]['node'], node)
                    report = self.request('usage?id=' + node['id'])[1]
                    self.assertEqual(report['accounts'][0]['name'], name)
                    self.assertIn(name, report['summary'])
                    accounts.append(node)
                first, second = accounts
                self.assertNotEqual(first['id'], second['id'])
                self.assertNotEqual(first['uri'], second['uri'])
                if port in (443, 7002):
                    self.assertNotEqual(first['uuid'], second['uuid'])
                if port != 443:
                    self.assertNotEqual(first['password'], second['password'])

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
        self.assertEqual(api.display_table(result)[1][-1], ('默认', '<1', '<1', '<1', '<1', '<1', '7000'))
        self.assertEqual(result['overview'], dict(peak_up_bytes_per_second=10, peak_down_bytes_per_second=80,
                                                  retained_up=123, retained_down=404, retained_total=527))
        self.assertNotIn('password', json.dumps(result))
        self.assertNotIn('uri', row)
        self.assertEqual(self.request('usage?period=2026-02')[1]['total'], 7)
        day = self.request('usage?period=2026-03-03')[1]
        self.assertEqual(day['total'], 15)
        self.assertEqual(next(r['retained_total'] for r in day['accounts'] if r['port'] == 7000), 527)
        self.assertEqual(self.request('usage?period=2026-02-02')[0], 400)
        self.assertEqual(self.request('usage?period=2026-03-99')[0], 400)
        save(api.LIVE, {**read(api.LIVE), 'deltas': None, 'interval_seconds': 0})
        with patch('node_api.time.sleep'):
            waiting = self.request('usage')[1]
        self.assertIsNone(waiting['accounts'][0]['down_bytes_per_second'])
        self.assertEqual(waiting['accounts'][1]['peak_down_bytes_per_second'], 80)
        self.assertEqual(waiting['summary'].count('MB/s'), 2)
        save(api.LIVE, {**read(api.LIVE), 'time': time.time() - 30})
        self.assertEqual(self.request('usage')[0], 503)

    def test_phone_table_has_two_lines_per_account_and_fits_portrait_width(self):
        self.state['months'] = {'2026-02': {'7000-default': [0, 3 << 30], '7001-default': [1 << 30, 0]}}
        save(api.USAGE, self.state)
        sample = read(api.LIVE)
        for count in range(6):
            speeds = {f'{p}-default': [2560, 5120] for p in list(PORTS)[:count]}
            save(api.LIVE, {**sample, 'deltas': speeds})
            report = self.request('usage')[1]
            self.assertEqual([item['port'] for item in report['accounts']], list(PORTS))
            lines = report['summary'].splitlines()
            header, units, overview, peak_row, rule, *rows = lines
            self.assertEqual(header.split(), ['姓名', '↑GB', '↓GB', '合计GB'])
            self.assertEqual(units.split(), ['峰值', 'MB/s', 'MB/s', '端口'])
            self.assertEqual(overview.split(), ['总计', '1', '3', '4'])
            self.assertEqual(peak_row.split(), ['峰值', *(['<1', '<1'] if count else ['0', '0']), '—'])
            self.assertEqual(set(rule), {'─'})
            self.assertEqual(len(rows), len(PORTS) * 2)
            self.assertLessEqual(max(map(api.text_width, lines)), 12100)
            self.assertEqual([row.split()[-1] for row in rows[1::2]], ['7000', '7001', '443', '7002', '7003'])
            self.assertEqual([row.split()[-1] for row in rows[::2]], ['3', '1', '0', '0', '0'])
            self.assertEqual([row.split()[1:3] for row in rows[::2][:2]], [['0', '3'], ['1', '0']])
            for row in rows[1::2]:
                active = row.split()[-1] + '-default' in speeds
                self.assertEqual(row.split()[1:3], ['<1', '<1'] if active else ['0', '0'])

    def test_display_ranks_exact_retained_bytes_before_rounding_and_keeps_overview_first(self):
        self.state.update(current='2026-03', months={
            '2026-02': {'7002-default': [9_000_000, 0]},
            '2026-03': {'7000-default': [0, 10_000_000], '7001-default': [8_000_000, 2_000_001],
                        '7002-default': [1_000_000, 2], '7003-default': [10_000_000, 0]},
        })
        save(api.USAGE, self.state)
        for query in ('usage', 'usage?period=2026-02'):
            report = self.request(query)[1]
            self.assertEqual([item['port'] for item in report['accounts']], list(PORTS))
            _, _, overview, _, _, *rows = report['summary'].splitlines()
            self.assertEqual(overview.split()[0], '总计')
            self.assertEqual([[a.split()[-1], b.split()[-1]] for a, b in zip(rows[::2], rows[1::2])], [
                ['10', '7002'], ['10', '7001'], ['10', '7000'], ['10', '7003'], ['0', '443']])

    def test_column_edges_stay_fixed_for_mixed_width_values_and_names(self):
        for name, *cells in [
            ('姓名', '↑GB', '↓GB', '合计GB'),
            ('峰值', 'MB/s', 'MB/s', '端口'),
            ('总计', '999', '876', '997'),
            ('默认', '0', '—', '443'),
            ('旅行 A', '15', '870', '7001'),
            ('Office', '—', '—', '7000'),
            ('一个很长的节点名称', '<1', '12', '7003'),
        ]:
            row = api.table_row(name, *cells)
            self.assertTrue(row.endswith(cells[-1]))
            self.assertTrue(row.startswith(name))
            numbers = row.splitlines()[-1]
            end = 0
            for cell, edge in zip(cells, (4800, 7800, 11800)):
                end = numbers.index(cell, end) + len(cell)
                self.assertAlmostEqual(api.text_width(numbers[:end]), edge, delta=23)

    def test_units_use_whole_numbers_and_distinguish_small_values_from_zero(self):
        values = [None, 0, 1, 500_000, 999_999, 1_000_000, 10_000_000, 10_499_999, 10_500_000, 12_345_678]
        self.assertEqual(api.traffic_column(values), ('MB', ['—', '0', '<1', '<1', '<1', '1', '10', '10', '11', '12']))
        self.assertEqual(api.traffic_column([None, None]), ('MB', ['—', '—']))
        self.assertEqual(api.traffic_column([999_499_999]), ('MB', ['999']))
        self.assertEqual(api.traffic_column([999_500_000]), ('GB', ['<1']))
        self.assertEqual(api.traffic_column([1_000_000, 1_000_000_000]), ('GB', ['<1', '1']))
        self.assertEqual(api.traffic_column([10_000_000_000]), ('GB', ['10']))
        self.assertEqual(api.traffic_column([10_500_000_000_000]), ('TB', ['11']))

    def test_shared_ports_preserve_names_and_totals(self):
        with patch('admin.time.sleep', self.activate):
            user = self.request('nodes', dict(name='陈小明', port=7001))[1]['node']
        self.state.update(current='2026-03', months={'2026-02': {user['id']: [20_000_000, 0]},
                                                   '2026-03': {user['id']: [5_000_000, 250_000]}})
        save(api.USAGE, self.state)
        save(api.LIVE, {**read(api.LIVE), 'sample': '2026-03-03T11:22:00-08:00', 'deltas': {user['id']: [1_250_000, 2_500_000]}})
        result = self.request('usage')[1]
        names = [list(row) for row in api.display_table(result)[1] if row[-1] == '7001']
        self.assertEqual(names[0], ['陈小明', '<1', '1', '25', '<1', '25', '7001'])
        self.assertEqual(names[1][0], '默认')
        self.assertEqual(result['total'], 5_250_000)
        self.assertEqual(result['accounts'][-1]['retained_total'], 25_250_000)
        self.assertEqual(result['overview']['retained_total'], 25_250_000)

    def test_overview_sums_original_bytes_before_rounding_and_respects_account_filters(self):
        self.state['months'] = {'2026-02': {'7000-default': [600_400_000, 50_300_000],
                                             '7001-default': [600_400_000, 75_300_000]}}
        save(api.USAGE, self.state)
        report = self.request('usage')[1]
        self.assertEqual(report['overview']['retained_up'], 1_200_800_000)
        self.assertEqual(report['overview']['retained_down'], 125_600_000)
        self.assertEqual(report['overview']['retained_total'], 1_326_400_000)
        self.assertEqual(list(api.display_table(report)[0]), ['MB/s', 'MB/s', 'GB', 'MB', 'GB'])
        self.assertEqual(list(api.display_table(report)[1][0]), ['总计', '0', '0', '1', '126', '1', '—'])
        filtered = self.request('usage?id=7000-default')[1]
        self.assertEqual(filtered['overview']['retained_total'], 650_700_000)
        self.assertEqual(list(api.display_table(filtered)[1][0]), ['总计', '0', '0', '601', '50', '651', '—'])

    def test_whole_traffic_uses_larger_remainder_and_preserves_subunit_values(self):
        pairs = [(43_400_000, 26_300_000), (2_600_000, 8_800_000), (5_000_000, 1), (0, 0)]
        items = [dict(retained_up=up, retained_down=down, retained_total=up+down) for up, down in pairs]
        units, columns = api.retained_columns(items)
        self.assertEqual(units, ('MB', 'MB', 'MB'))
        self.assertEqual(list(zip(*columns)), [('44', '26', '70'), ('2', '9', '11'), ('5', '<1', '5'), ('0', '0', '0')])

    def test_sampler_retains_independent_peaks_without_usage_requests(self):
        with patch('admin.time.sleep', self.activate):
            first, second = [self.request('nodes', dict(name=name, port=7000))[1]['node']['id'] for name in ('张三', '李四')]
        frame = read(api.LIVE)
        windows = [
            {**frame, 'time': 1, 'interval_seconds': 2, 'deltas': {first: [20_000_000, 0], second: [0, 60_000_000]}},
            {**frame, 'time': 2, 'interval_seconds': 4, 'deltas': {first: [4, 80_000_000], second: [8_000_000, 4]}},
            {**frame, 'time': 3, 'interval_seconds': 0, 'deltas': {first: [10**12, 10**12]}},
        ]
        with patch('node_api.live', side_effect=windows), patch('node_api.time.sleep'):
            with self.assertRaises(StopIteration):
                api.watch_peaks()
        path = api.USAGE.with_name('peaks.json')
        stored = read(path)
        self.assertEqual(stored['accounts'][first], [10_000_000, 20_000_000])
        self.assertEqual(stored['accounts'][second], [2_000_000, 30_000_000])
        self.assertNotIn('张三', path.read_text())
        with patch('node_api.save') as writer:
            result = self.request('usage')[1]
            writer.assert_not_called()
        self.assertEqual(result['peaks_since'], frame['sample'])
        self.assertEqual(result['accounts'][-1]['down_bytes_per_second'], 0)
        self.assertEqual(result['accounts'][-1]['peak_down_bytes_per_second'], 30_000_000)
        named = [list(row) for row in api.display_table(result)[1] if row[0] in ('张三', '李四')]
        self.assertEqual(named, [['张三', '10', '20', '0', '0', '0', '7000'], ['李四', '2', '30', '0', '0', '0', '7000']])
        self.assertEqual(list(api.display_table(result)[1][0]), ['总计', '10', '30', '0', '0', '0', '—'])
        self.assertEqual(result['overview']['peak_up_bytes_per_second'], 10_000_000)
        self.assertEqual(result['overview']['peak_down_bytes_per_second'], 30_000_000)

    def test_unobserved_peaks_stay_unknown_and_corrupt_history_is_preserved(self):
        save(api.LIVE, {**read(api.LIVE), 'deltas': None, 'interval_seconds': 0})
        with patch('node_api.time.sleep'):
            result = self.request('usage')[1]
        self.assertIsNone(result['peaks_since'])
        self.assertIsNone(result['overview']['peak_up_bytes_per_second'])
        self.assertIsNone(result['overview']['peak_down_bytes_per_second'])
        self.assertEqual(list(api.display_table(result)[1][0]), ['总计', '—', '—', '0', '0', '0', '—'])
        self.assertTrue(all(row.split()[1:3] == ['—', '—'] for row in result['summary'].splitlines()[6::2]))
        path = api.USAGE.with_name('peaks.json')
        self.assertFalse(path.exists())
        self.activate()
        save(path, {'schema': 99})
        self.assertEqual(self.request('usage')[0], 503)
        self.assertEqual(read(path), {'schema': 99})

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
        named = [list(row) for row in api.display_table(report)[1] if row[0] == '旅行']
        self.assertEqual(named, [['旅行', '0', '<1', '0', '0', '0', '7000']])

    def test_reset_revokes_logins_and_same_name_gets_fresh_credentials(self):
        payload=dict(port=7000,name='旅行')
        with patch('admin.time.sleep', self.activate):
            first=self.request('nodes',payload)[1]['node']
            self.state['months']={'2026-02':{first['id']:[12,34],'7000-default':[56,78]}}
            save(api.USAGE,self.state)
            save(api.PEOPLE,{'schema':2,'accounts':[],'rev':'reset'})
            self.activate()
            result=self.request('usage')[1]
            self.assertEqual(result['accounts'],[])
            self.assertEqual(result['overview']['retained_total'],0)
            for uid in (first['id'],'7000-default'):
                self.assertEqual(self.request('usage?id='+uid)[0],400)
            fresh=self.request('nodes',payload)[1]['node']
            self.assertNotEqual(first['id'],fresh['id'])
            self.assertNotEqual(first['uri'],fresh['uri'])
            current=self.request('usage')[1]
            self.assertEqual([x['id'] for x in current['accounts']],[fresh['id']])
            self.assertEqual(current['overview']['retained_total'],0)
            self.assertEqual(read(api.PEOPLE)['schema'],2)

    def test_portrait_scales_and_ranks_each_account_on_a_shared_port(self):
        with patch('admin.time.sleep', self.activate):
            user = self.request('nodes', dict(name='小林', port=7000))[1]['node']
        self.state['months'] = {'2026-02': {'7000-default': [4_000_000_000, 2_000_000_000],
                                             user['id']: [350_000_000, 50_000_000]}}
        save(api.USAGE, self.state)
        result = self.request('usage')[1]
        units, rows = api.display_table(result, portrait=True)
        self.assertEqual(units[2:], ('GB', 'GB', 'GB'))
        self.assertEqual([row[0] for row in rows[:3]], ['总计', '默认', '小林'])
        self.assertEqual(rows[1][3:7], ('4', '2', '6', '7000'))
        self.assertEqual(rows[2][3:7], ('350', '50', '400', '7000'))
        self.assertEqual(rows[2][7][2:], ('MB', 'MB', 'MB'))
        self.assertEqual([row[8] for row in rows[1:3]], [0.9375, 0.0625])
        self.assertEqual(len(api.display_table(result)[1][2]), 7)
        idle = self.request('usage?id=7001-default')[1]
        self.assertEqual(api.display_table(idle, portrait=True)[1][1][-1], 0)

    @unittest.skipUnless(os.environ.get('DVPN_REPORT_PACKAGES'), 'optional PDF runtime and font')
    def test_compact_pdf_fits_32_accounts_and_trims_short_pages(self):
        from pypdf import PdfReader
        import usage_pdf

        def report(names):
            accounts = [dict(name=name, port=7000, retained_up=10**6, retained_down=2*10**6,
                             retained_total=3*10**6, peak_up_bytes_per_second=8*10**6,
                             peak_down_bytes_per_second=9*10**6) for name in names]
            result = dict(accounts=accounts, overview=api.usage_overview(accounts))
            with patch.object(usage_pdf, 'PACKAGES', Path(os.environ['DVPN_REPORT_PACKAGES'])):
                data = usage_pdf.render('2026-01-01', *api.display_table(result, portrait=True))
            pages = PdfReader(BytesIO(data), strict=True).pages
            self.assertTrue(all(page.mediabox.width == 390 for page in pages))

            def cells(page):
                # Text extraction can join adjacent columns on the same line.
                values = []

                def capture(text, *_):
                    if text.strip():
                        values.append(text.strip())

                page.extract_text(visitor_text=capture)
                return values

            return [(page.mediabox.height, cells(page)) for page in pages]

        names = [f'U{i:02}' for i in range(1, 34)]
        empty, = report([])
        self.assertEqual(empty[0], 74)
        self.assertIn('0 个账号', empty[1])
        self.assertIn('总计', empty[1])
        self.assertEqual([height for height, _ in report(names[:6])], [182])
        first, last = report(names)
        self.assertEqual((first[0], last[0]), (650, 92))
        for _, cells in (first, last):
            self.assertEqual(cells[3:11], ['姓名', '上传', '下载', '合计', '↑峰值', '↓峰值', '端口', '总计'])
        self.assertEqual([s for _, cells in (first, last) for s in cells if s in names], names)
        self.assertEqual(last[1][-12:], ['U33', '1', 'MB', '2', 'MB', '3', 'MB', '8', 'MB/s', '9', 'MB/s', '7000'])
        before, after = report(names[:31] + ['林' * 48])
        self.assertNotIn('林', ''.join(before[1]))
        self.assertEqual(''.join(after[1]).count('林'), 48)
        self.assertEqual(after[1][-1], '7000')

    def test_pdf_authentication_display_only_input_and_failed_renderer_recovery(self):
        with patch('node_api.subprocess.run') as worker:
            self.assertEqual(self.request('usage.pdf', key='0' * 64)[0], 401)
            self.assertEqual(self.request('usage.pdf?unexpected=1')[0], 400)
            worker.assert_not_called()
            worker.return_value.stdout = b'incomplete'
            self.assertEqual(self.request('usage.pdf')[0], 503)
            worker.return_value.stdout = b'%PDF-1.4\n%%EOF'
            self.assertEqual(self.request('usage.pdf'), (200, worker.return_value.stdout))
            args = worker.call_args.kwargs
            self.assertTrue(args['check'])
            self.assertLessEqual(args['timeout'], 15)
            data = json.loads(args['input'])
            self.assertEqual(data[2][0][0], '总计')
            self.assertEqual(len(data[2]), len(PORTS) + 1)
            self.assertNotIn('7000-default', str(data))
            self.assertNotIn('password', str(data))
            self.assertNotIn(self.key, str(data))

    def test_pdf_workflow_uses_direct_preview_and_no_storage_actions(self):
        flow = Workflow('https://example.org').build(False, pdf=True)
        actions = flow['WFWorkflowActions']
        self.assertEqual([a['WFWorkflowActionIdentifier'].split('actions.')[1] for a in actions],
                         ['documentpicker.open', 'detect.text', 'downloadurl', 'previewdocument'])
        download, preview = [a['WFWorkflowActionParameters'] for a in actions[-2:]]
        self.assertEqual(download['WFURL']['Value']['string'], 'https://example.org/universal-vpn/v1/usage.pdf')
        self.assertIn('Authorization', str(download['WFHTTPHeaders']))
        self.assertEqual(preview['WFInput']['Value']['OutputUUID'], download['UUID'])

    def test_retrieve_qr_by_name_and_port(self):
        actions = Workflow('https://example.org').build(True)['WFWorkflowActions']
        self.assertEqual(actions[0]['WFWorkflowActionIdentifier'], 'is.workflow.actions.ask')
        self.assertIn('同名同端口', actions[0]['WFWorkflowActionParameters']['WFAskActionPrompt'])
        choices = self.request('ports')[1]['choices']
        selected = [next(choice for choice in choices if choice.startswith(str(port) + ' '))
                    for port in (7000, 7001, 7000)]
        with patch('admin.time.sleep', self.activate):
            first, other, retry = [self.request('nodes', dict(name='新手机', port=choice)) for choice in selected]
        self.assertEqual((first[0], other[0], retry[0]), (201, 201, 200))
        self.assertFalse(retry[1]['created'])
        self.assertEqual(first[1]['node'], retry[1]['node'])
        self.assertEqual(first[1]['qr_png_base64'], retry[1]['qr_png_base64'])
        self.assertNotEqual(first[1]['node']['id'], other[1]['node']['id'])
        self.assertNotEqual(first[1]['node']['password'], other[1]['node']['password'])
        self.assertEqual(len(read(api.PEOPLE)['accounts']), 2)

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
                self.assertNotIn('previewdocument', order)
                self.assertEqual(order[-4:], ['base64encode', 'detect.images', 'setclipboard', 'output'])
                decode, image, _, output = [a['WFWorkflowActionParameters'] for a in actions[-4:]]
                self.assertEqual(known[decode['WFInput']['Value']['OutputUUID']]['WFDictionaryKey'], 'qr_png_base64')
                self.assertEqual(decode['WFEncodeMode'], 'Decode')
                self.assertEqual(image['WFInput']['Value']['OutputUUID'], decode['UUID'])
                self.assertEqual(output['WFNoOutputSurfaceBehavior'], 'Respond')
                for field in ('WFOutput', 'WFResponse'):
                    token = output[field]['Value']
                    self.assertEqual(token['string'], '\ufffc')
                    self.assertEqual(token['attachmentsByRange']['{0, 1}']['OutputUUID'], image['UUID'])
            else:
                self.assertNotIn('setclipboard', order)
