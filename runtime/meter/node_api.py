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
import subprocess
import sys
import threading
import time
import unicodedata
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

# The native supervisor uses isolated Python. Only the read-only release is on the path.
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE / 'api_packages')]
import segno
from waitress import serve
from accounts import PORTS, load_private, read, rows, save, valid_name
from admin import manage
from traffic import report

PREFIX = '/universal-vpn/v1/'
PEOPLE = Path('/run/vpn-accounts/accounts.json')
SECRET = Path('/run/secrets/dockervpn.json')
LIVE = Path('/run/dockervpn/live.json')
USAGE = Path('/var/lib/dockervpn/usage.json')
SOCKET = '/run/vpn-api/nodes.sock'
PEAK_LOCK = threading.Lock()
REPORT_SLOT = threading.BoundedSemaphore(1)
CHOICES = {f'{port} · {name}': port for port, name in PORTS.items()}
DISPLAY_UNITS = {'MB': 10**6, 'GB': 10**9, 'TB': 10**12, 'PB': 10**15}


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

    # Only a server-owned title may reach the import. The submitted name stays in the registry.
    titles = PEOPLE.with_name('node-titles.json')
    title = valid_name(read(titles).get(str(port), PORTS[port])) if titles.exists() else PORTS[port]
    active = manage({'action': 'add', 'name': name, 'port': port}, PEOPLE, SECRET, live, nonblocking=True)
    return shadowrocket_export(active, title)


def shadowrocket_export(active, title):
    """Replace the private CLI fragment with the public port title for every import format."""
    port = active['port']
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
    profile['title'] = title
    uri = parts._replace(fragment=quote(title, safe='')).geturl()
    node.update(uri=uri, name=title)
    png = BytesIO()
    segno.make_qr(uri, error='m').save(png, kind='png', scale=8, border=4)
    return {'created': active['created'], 'node': node, 'shadowrocket': profile, 'clipboard_json': json.dumps(node, ensure_ascii=False),
            'qr_png_base64': base64.b64encode(png.getvalue()).decode('ascii')}


def traffic_column(amounts):
    """Round a display column to whole SI units. The ledger and API stay in bytes."""
    largest = max((n for n in amounts if n is not None), default=0)
    for unit, scale in DISPLAY_UNITS.items():
        if largest < 1000 * scale - scale // 2 or unit == 'PB':
            break
    cells = []
    for amount in amounts:
        if amount is None:
            cells.append('—')
        elif 0 < amount < scale:
            cells.append('<1')
        else:
            cells.append(str(int((amount + scale // 2) // scale)))
    return unit, cells


def usage_overview(accounts):
    """Sum retained bytes before rounding. Peaks may come from different intervals."""
    overview = {key: sum(row[key] for row in accounts)
                for key in ('retained_up', 'retained_down', 'retained_total')}
    for key in ('peak_up_bytes_per_second', 'peak_down_bytes_per_second'):
        overview[key] = max((row[key] for row in accounts if row[key] is not None), default=None)
    return overview


def retained_columns(items):
    up_unit, uploads = traffic_column([row['retained_up'] for row in items])
    down_unit, downloads = traffic_column([row['retained_down'] for row in items])
    total_unit, totals = traffic_column([row['retained_total'] for row in items])
    if up_unit == down_unit == total_unit:
        # Assign a single spare unit to the larger remainder so both directions add up.
        scale = DISPLAY_UNITS[total_unit]
        for i, row in enumerate(items):
            if min(row['retained_up'], row['retained_down']) < scale:
                continue  # Preserve the distinction between zero and <1.
            up, up_rest = divmod(row['retained_up'], scale)
            down, down_rest = divmod(row['retained_down'], scale)
            if int(totals[i]) == up + down + 1:
                uploads[i] = str(up + int(up_rest >= down_rest))
                downloads[i] = str(down + int(down_rest > up_rest))
    return (up_unit, down_unit, total_unit), (uploads, downloads, totals)


def sample_rates(active):
    interval = active['interval_seconds']
    if active['deltas'] is None or not 0 < interval < 15:
        return None
    return {uid: (round(up / interval, 2), round(down / interval, 2))
            for uid, (up, down) in active['deltas'].items()}


def peak_snapshot(active, rates):
    """Commit each new maximum once, even if a usage request sees a sample first."""
    with PEAK_LOCK:
        path = USAGE.with_name('peaks.json')
        history = read(path) if path.exists() else {'schema': 1, 'since': None, 'accounts': {}}
        if history['schema'] != 1:
            raise ValueError('unknown peak history')
        if rates is None:
            return history
        changed = history['since'] is None
        if changed:
            history['since'] = active['sample']
        for uid, (up, down) in rates.items():
            previous_up, previous_down = history['accounts'].get(uid, (0, 0))
            if up > previous_up or down > previous_down:
                history['accounts'][uid] = [max(previous_up, up), max(previous_down, down)]
                changed = True
        if changed:
            save(path, history)
        return history


def watch_peaks():
    """Observe the native meter independently of Shortcut requests and VPN core restarts."""
    previous = None
    while True:
        try:
            active = live()
            if active['time'] != previous:
                peak_snapshot(active, sample_rates(active))
                previous = active['time']
        except (OSError, RuntimeError, KeyError, TypeError, ValueError):
            # Retry without replacing an unreadable ledger or recording a fabricated zero.
            pass
        time.sleep(0.4)


def usage_sample():
    # A first or interrupted interval has no reliable rate. Allow one more meter cycle.
    for attempt in range(6):
        if attempt:
            time.sleep(0.5)
        active = live()
        rates = sample_rates(active)
        if rates is not None:
            return active, rates
    return active, None


# Show Result uses proportional text. Approximate advances in thousandths of an em
# from the 17 pt system font.
ADVANCE = dict(zip('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz', (
    604, 438, 578, 602, 618, 593, 611, 544, 613, 611,
    648, 632, 690, 701, 570, 547, 721, 717, 242, 513, 633, 542, 849,
    717, 746, 610, 746, 628, 612, 608, 712, 648, 942, 653, 630, 636,
    526, 589, 534, 589, 546, 336, 584, 563, 222, 221, 518, 228, 845,
    558, 565, 585, 584, 355, 498, 338, 558, 517, 749, 499, 518, 514,
)))
ADVANCE.update({' ': 256, '.': 271, '/': 279, '—': 849, '<': 604, '-': 446, '_': 558, '(': 356, ')': 356})
ADVANCE.update({'↑': 756, '↓': 756})
EM, THIN, HAIR = '\u2003', '\u2009', '\u200a'
ADVANCE.update({EM: 973, THIN: 115, HAIR: 45})


def text_width(value):
    width = 0
    for char in value:
        if not unicodedata.combining(char):
            width += ADVANCE.get(char, 991 if unicodedata.east_asian_width(char) in ('W', 'F') else 550)
    return width - 88 * value.count('Tr') - 15 * value.count('70')


def table_row(name, upload, download, right):
    # Measure to each absolute column edge so rounding never drifts across the row.
    line, cursor = name, text_width(name)
    if cursor + text_width(upload) > 4300:
        line, cursor = name + '\n', 0
    for value, edge in ((upload, 4800), (download, 7800), (right, 11800)):
        width = text_width(value)
        whole, remainder = divmod(max(500, edge - cursor - width), ADVANCE[EM])
        thin, remainder = divmod(remainder, ADVANCE[THIN])
        hair = round(remainder / ADVANCE[HAIR])
        padding = EM * whole + THIN * thin + HAIR * hair
        line += padding + value
        cursor += text_width(padding) + width
    return line.rstrip()


def display_cells(items):
    """Round each column for a group that shares a unit label."""
    up_rate_unit, up_peaks = traffic_column([item['peak_up_bytes_per_second'] for item in items])
    down_rate_unit, down_peaks = traffic_column([item['peak_down_bytes_per_second'] for item in items])
    units, columns = retained_columns(items)
    values = [(item['name'], *cells, str(item['port']))
              for item, *cells in zip(items, up_peaks, down_peaks, *columns)]
    return (up_rate_unit + '/s', down_rate_unit + '/s', *units), values


def display_table(result, *, portrait=False):
    """The dialog shares column units. The PDF puts units beside each number."""
    items = [{'name': '总计', 'port': '—', **result['overview']}]
    items.extend(sorted(result['accounts'], key=lambda row: (-row['retained_total'], row['port'])))
    if not portrait:
        return display_cells(items)
    units, values = display_cells(items[:1])
    total = items[0]['retained_total']
    for item in items[1:]:
        scales, (row,) = display_cells([item])
        share = round(item['retained_total'] / total, 5) if total else 0
        values.append((*row, scales, share))
    return units, values


def phone_summary(units, values):
    lines = [table_row('姓名', '↑' + units[2], '↓' + units[3], '合计' + units[4]),
             table_row('峰值', units[0], units[1], '端口')]
    for i, (name, peak_up, peak_down, up, down, total, port) in enumerate(values):
        lines.append(table_row(name, up, down, total))
        lines.append(table_row('峰值', peak_up, peak_down, port))
        if i == 0:
            lines.append('─' * 12)
    return '\n'.join(lines)


def pdf_report(sample, units, values):
    """Send display-only cells through pipes. Each renderer exits with its font cache."""
    data = json.dumps([sample, units, values], ensure_ascii=False).encode()
    if not REPORT_SLOT.acquire(timeout=5):
        raise RuntimeError('report busy')
    try:
        output = subprocess.run([sys.executable, '-IB', str(HERE / 'usage_pdf.py')],
                                input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=12, check=True).stdout
    finally:
        REPORT_SLOT.release()
    if not output.startswith(b'%PDF-') or not output.rstrip().endswith(b'%%EOF'):
        raise RuntimeError('incomplete report')
    return output


def usage(query, *, pdf=False):
    if len(query) > 256 or query.count('&') > 1:
        raise InvalidRequest('无效的流量查询。')
    filters = parse_qs(query, keep_blank_values=True, max_num_fields=2)
    if set(filters) - {'id', 'period'} or any(len(values) != 1 or not values[0] for values in filters.values()):
        raise InvalidRequest('无效的流量查询。')
    account_id = filters.get('id', [None])[0]
    active, rates = usage_sample()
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
    peaks = peak_snapshot(active, rates)
    result.update(interval_seconds=active['interval_seconds'], retained_from=first, peaks_since=peaks['since'])
    unobserved = (None, None) if peaks['since'] is None else (0, 0)
    for item in result['accounts']:
        uid = item['id']
        totals = [sum(month.get(uid, (0, 0))[i] for month in state['months'].values()) for i in range(2)]
        up, down = (None, None) if rates is None else rates.get(uid, (0, 0))
        peak_up, peak_down = peaks['accounts'].get(uid, unobserved)
        item.update(mode=PORTS[item['port']], retained_up=totals[0], retained_down=totals[1], retained_total=sum(totals),
                    up_bytes_per_second=up, down_bytes_per_second=down,
                    peak_up_bytes_per_second=peak_up, peak_down_bytes_per_second=peak_down)
    result['overview'] = usage_overview(result['accounts'])
    units, values = display_table(result, portrait=pdf)
    if pdf:
        return pdf_report(result['sample'], units, values)
    result['summary'] = phone_summary(units, values)
    return result


def dispatch(env):
    method, path, query = env['REQUEST_METHOD'], env['PATH_INFO'], env['QUERY_STRING']
    if method == 'GET' and path == PREFIX + 'ports' and not query:
        live()
        return 200, {'choices': list(CHOICES), 'ports': [{'port': port, 'mode': mode} for port, mode in PORTS.items()]}
    if method == 'GET' and path in (PREFIX + 'usage', PREFIX + 'usage.pdf'):
        return 200, usage(query, pdf=path.endswith('.pdf'))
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
    if isinstance(body, bytes):
        content = body
        headers = [('Content-Type', 'application/pdf'), ('Content-Disposition', 'inline; filename="VPN.pdf"')]
    else:
        content = json.dumps(body, ensure_ascii=False, separators=(',', ':')).encode()
        headers = [('Content-Type', 'application/json; charset=utf-8')]
    respond(f'{status} {HTTPStatus(status).phrase}', headers + [
            ('Content-Length', str(len(content))), ('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff')])
    return [content]


if __name__ == '__main__':
    os.umask(0o077)
    threading.Thread(target=watch_peaks, name='peak-sampler', daemon=True).start()
    options = dict(unix_socket=SOCKET, unix_socket_perms='600', threads=4, connection_limit=32,
          max_request_header_size=8192, max_request_body_size=4096, channel_timeout=60,
          cleanup_interval=5, expose_tracebacks=False)

    host = os.environ.get('VPN_NODE_HTTPS_HOST')
    if host:
        from node_tls import serve_https
        serve_https(host, serve, application, SOCKET, options)
    else:
        serve(application, **options)
