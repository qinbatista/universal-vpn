"""Private Unix-socket API for the metered VPN and Apple Shortcuts."""
import base64
from datetime import date
import hashlib
import hmac
from http import HTTPStatus
from io import BytesIO
import json
import os
from pathlib import Path
import re
import sys
import time
import unicodedata
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

# The native supervisor uses isolated Python. Only the read-only release is on the path.
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / 'api_packages')]
import segno
from waitress import serve
from accounts import PORTS, load_private, read, rows, valid_name
from admin import manage
from traffic import report

PREFIX = '/universal-vpn/v1/'
PEOPLE = Path('/run/vpn-accounts/accounts.json')
SECRET = Path('/run/secrets/dockervpn.json')
LIVE = Path('/run/dockervpn/live.json')
USAGE = Path('/var/lib/dockervpn/usage.json')
SOCKET = '/run/vpn-api/nodes.sock'
CHOICES = {f'{port} · {name}': port for port, name in PORTS.items()}
SHORT_MODES = {443: 'VLESS', 7000: 'HY2', 7001: 'HY2 混淆', 7002: 'TUIC', 7003: 'Trojan'}


class InvalidRequest(ValueError):
    """Only explicitly public messages from request validation may leave the API."""


def live():
    active = read(LIVE)
    if not active['ok'] or not 0 <= time.time() - active['time'] < 15:
        raise RuntimeError('meter not ready')
    return active


def create_node(payload):
    if not isinstance(payload, dict) or set(payload) != {'name', 'port'}:
        raise InvalidRequest('请输入节点名称并选择协议。')
    port = payload['port']
    if isinstance(port, str):
        port = CHOICES.get(port, port)
        if isinstance(port, str) and port in map(str, PORTS):
            port = int(port)
    if type(port) is not int or port not in PORTS:
        raise InvalidRequest('请选择列表中的端口。')
    try:
        name = valid_name(payload['name'])
    except ValueError as error:
        raise InvalidRequest('名称限 1 至 48 个字符，不能使用“默认”、首尾空格或控制字符。') from error

    active = manage({'action': 'add', 'name': name, 'port': port}, PEOPLE, SECRET, live, nonblocking=True)
    return shadowrocket_export(active)


def shadowrocket_export(active):
    """Keep the CLI link intact. The iPhone receives one short URI and its connection fields."""
    port, name = active['port'], active['name']
    parts = urlsplit(active['uri'])
    options = {key: values[0] for key, values in parse_qs(parts.query).items()}
    profile = {'host': parts.hostname, 'port': str(port), 'peer': options['sni'], 'udp': 1}
    node = {'id': active['id'], 'port': port, 'server': parts.hostname, 'protocol': parts.scheme, 'mode': PORTS[port], 'options': options}
    if port in (443, 7002):
        node['uuid'] = parts.username
    if port != 443:
        node['password'] = unquote(parts.password if port == 7002 else parts.username)
        profile['password'] = node['password']
    if port in (7000, 7001):
        profile.update(type='Hysteria2', obfs=options.get('obfs', 'none'), obfsParam=options.get('obfs-password', ''))
        # Shadowrocket exports the TLS name as peer. Preserve all other non-default options.
        query = {'peer': options['sni']}
        query.update((key, value) for key, value in options.items() if key != 'sni' and (key, value) != ('insecure', '0'))
        parts = parts._replace(path='', query=urlencode(query))
    elif port == 443:
        profile.update(type='VLESS', password=node['uuid'], tls=1, publicKey=options['pbk'], shortId=options['sid'], flow=options['flow'], fp=options['fp'])
    elif port == 7002:
        profile.update(type='TUIC', user=node['uuid'], alpn=options['alpn'], congestion_control=options['congestion_control'], udp_relay_mode=options['udp_relay_mode'])
    else:
        profile.update(type='Trojan')
    profile['title'] = name
    uri = parts._replace(fragment=quote(name, safe='')).geturl()
    node.update(uri=uri, name=name)
    png = BytesIO()
    segno.make_qr(uri, error='m').save(png, kind='png', scale=8, border=4)
    return {'created': active['created'], 'node': node, 'shadowrocket': profile, 'clipboard_json': json.dumps(node, ensure_ascii=False),
            'qr_png_base64': base64.b64encode(png.getvalue()).decode('ascii')}


def readable(amount):
    if 0 < amount < 1:
        return '<1 B'
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB'):
        if amount < 1024 or unit == 'TiB':
            precision = 0 if unit == 'B' or amount >= 1000 else 1 if amount >= 100 else 2
            return f'{amount:.{precision}f} {unit}'
        amount /= 1024


def usage_sample():
    # A first or interrupted interval has no reliable rate. Allow one more meter cycle.
    for attempt in range(6):
        if attempt:
            time.sleep(0.5)
        active = live()
        if active['deltas'] is not None and 0 < active['interval_seconds'] < 15:
            return active, active['deltas']
    return active, None


# Show Result uses proportional text. Approximate advances in thousandths of an em
# from the 17 pt system font, including the tighter decimal point between digits.
ADVANCE = dict(zip('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', (
    604, 438, 578, 602, 618, 593, 611, 544, 613, 611,
    648, 632, 690, 701, 570, 547, 721, 717, 242, 513, 633, 542, 849,
    717, 746, 610, 746, 628, 612, 608, 712, 648, 942, 653, 630, 636,
    526, 589, 534, 589, 546, 336, 584, 563, 222, 221, 518, 228, 845,
    558, 565, 585, 584, 355, 498, 338, 558, 517, 749, 499, 518, 514,
)))
ADVANCE.update({' ': 256, '.': 215, '/': 279, '—': 849, '<': 604, '-': 446, '_': 558})
EM, THIN, HAIR = '\u2003', '\u2009', '\u200a'
ADVANCE.update({EM: 973, THIN: 115, HAIR: 45})


def text_width(value):
    width = 0
    for char in value:
        if not unicodedata.combining(char):
            width += ADVANCE.get(char, 991 if unicodedata.east_asian_width(char) in ('W', 'F') else 550)
    return width - 88 * value.count('Tr') - 15 * value.count('70')


def table_row(name, speed, total, port):
    # Measure to each absolute column edge so rounding never drifts across the row.
    line, cursor = name, text_width(name)
    if cursor + text_width(speed) > 10300:
        line, cursor = name + '\n', 0
    for value, edge in ((speed, 11000), (total, 17000), (port, 21000)):
        width = text_width(value)
        whole, remainder = divmod(max(500, edge - cursor - width), ADVANCE[EM])
        thin, remainder = divmod(remainder, ADVANCE[THIN])
        hair = round(remainder / ADVANCE[HAIR])
        padding = EM * whole + THIN * thin + HAIR * hair
        line += padding + value
        cursor += text_width(padding) + width
    return line


def phone_summary(result):
    items = result['accounts']
    named_ports = {row['port'] for row in items if row['name'] != '默认'}
    lines = [table_row('名称', '速度', '总流量', 'Port'), '─' * 21]
    for item in sorted(items, key=lambda row: row['port']):
        port, name = item['port'], item['name']
        if name == '默认' and port not in named_ports:
            name = SHORT_MODES[port]
        up, down = item['up_bytes_per_second'], item['down_bytes_per_second']
        speed = '—' if up is None or down is None else readable(up + down) + '/s'
        lines.append(table_row(name, speed, readable(item['retained_total']), str(port)))
    return '\n'.join(lines)


def usage(query):
    if len(query) > 256 or query.count('&') > 1:
        raise InvalidRequest('无效的流量查询。')
    filters = parse_qs(query, keep_blank_values=True, max_num_fields=2)
    if set(filters) - {'id', 'period'} or any(len(values) != 1 or not values[0] for values in filters.values()):
        raise InvalidRequest('无效的流量查询。')
    account_id = filters.get('id', [None])[0]
    active, deltas = usage_sample()
    registry = read(PEOPLE)
    state = read(USAGE)
    if active['rev'] != registry['rev'] or active['ledger_updated'] != state['updated']:
        raise RuntimeError('changing snapshot')
    users = rows(load_private(SECRET), registry)
    if account_id:
        users = [user for user in users if user['id'] == account_id]
        if not users:
            raise InvalidRequest('没有找到对应的节点。')
    period = filters.get('period', [state['current']])[0]
    day = period if len(period) == 10 else None
    try:
        parsed = date.fromisoformat(day or period + '-01')
    except ValueError as error:
        raise InvalidRequest('请输入 YYYY-MM 或 YYYY-MM-DD。') from error
    first = state['since'][:7] if state.get('keep_months', True) else state['current']
    if (parsed.isoformat()[:len(period)] != period or len(period) not in (7, 10)
            or not first <= period[:7] <= state['current']
            or day and (period[:7] != state['current'] or not state['since'][:10] <= day <= active['sample'][:10])):
        raise InvalidRequest('可查询保留月份的月报和本月的日报。')
    result = report(users, state, active, month=period, day=day)
    interval = active['interval_seconds']
    result.update(interval_seconds=interval, retained_from=first)
    for item in result['accounts']:
        uid = item['id']
        totals = [sum(month.get(uid, (0, 0))[i] for month in state['months'].values()) for i in range(2)]
        up = down = None
        if deltas is not None:
            sent, received = deltas.get(uid, (0, 0))
            up, down = round(sent / interval, 2), round(received / interval, 2)
        item.update(mode=PORTS[item['port']], retained_up=totals[0], retained_down=totals[1], retained_total=sum(totals), up_bytes_per_second=up, down_bytes_per_second=down)
    result['summary'] = phone_summary(result)
    return result


def dispatch(env):
    method, path, query = env['REQUEST_METHOD'], env['PATH_INFO'], env['QUERY_STRING']
    if method == 'GET' and path == PREFIX + 'ports' and not query:
        live()
        return 200, {'choices': list(CHOICES), 'ports': [{'port': port, 'mode': mode} for port, mode in PORTS.items()]}
    if method == 'GET' and path == PREFIX + 'usage':
        return 200, usage(query)
    if method == 'POST' and path == PREFIX + 'nodes' and not query:
        if env.get('CONTENT_TYPE', '').split(';')[0].strip().lower() != 'application/json':
            return 415, {'error': '请求需要 JSON 格式。'}
        length = int(env.get('CONTENT_LENGTH') or 0)
        if not 0 < length <= 2048:
            return 413, {'error': '无效的请求长度。'}
        payload = json.loads(env['wsgi.input'].read(length).decode('utf-8'))
        result = create_node(payload)
        return (201 if result['created'] else 200), result
    return 404, {'error': '接口不存在。'}


def authorized(header):
    if not re.fullmatch(r'Bearer [a-f0-9]{64}', header):
        return False
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    return hmac.compare_digest(digest, read(PEOPLE.with_name('node-api.json'))['sha256'])


def application(env, respond):
    auth = env.get('HTTP_AUTHORIZATION', '')
    try:
        if not authorized(auth):
            status, body = 401, {'error': '密钥无效，请检查快捷指令目录中的密钥文件。'}
        else:
            status, body = dispatch(env)
    except InvalidRequest as error:
        status, body = 400, {'error': str(error)}
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        status, body = 400, {'error': '无法读取 JSON。'}
    except BlockingIOError:
        status, body = 409, {'error': '正在开通其他节点，请稍后用原名称和端口重试。'}
    except Exception:
        status, body = 503, {'error': 'VPN 状态尚未确认，请稍后重试。重复提交相同名称和端口不会重复开通。'}
    # The installed Shortcuts test whether "error" has a value, including empty text.
    content = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()
    respond(f'{status} {HTTPStatus(status).phrase}', [('Content-Type', 'application/json; charset=utf-8'),
            ('Content-Length', str(len(content))), ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff')])
    return [content]


if __name__ == '__main__':
    os.umask(0o077)
    serve(application, unix_socket=SOCKET, unix_socket_perms='600', threads=4, connection_limit=32,
          max_request_header_size=8192, max_request_body_size=4096, channel_timeout=60,
          cleanup_interval=5, expose_tracebacks=False)
