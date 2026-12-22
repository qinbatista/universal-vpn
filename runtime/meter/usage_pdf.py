"""Render one private portrait report from display cells in memory."""
from datetime import datetime
from io import BytesIO
import json
from pathlib import Path
import sys

PACKAGES = Path(__file__).resolve().parent / 'report_packages'
sys.path.insert(0, str(PACKAGES))
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas

WIDTH, HEIGHT = 390, 654
TOP, BOTTOM = 218, 620
PAPER, PANEL, STRIPE, RULE = '#0D1624', '#192C45', '#132134', '#2B3D54'
WHITE, MUTED, UP, DOWN, PORT = '#F5F9FF', '#AABCD2', '#6AE0C2', '#81BAFF', '#BDD6FF'
EDGES = (149, 226, 303, 373)


def wrap_name(name):
    """Keep long identifiers readable without displacing the numeric columns."""
    glyphs = pdfmetrics.getFont('CJK').face.charToGlyph
    tokens = [char if ord(char) in glyphs else f'U+{ord(char):04X}' for char in name]
    wide = pdfmetrics.stringWidth(''.join(tokens), 'CJK', 14) > 116
    limit = 350 if wide else 59
    lines = ['']
    for token in tokens:
        if lines[-1] and pdfmetrics.stringWidth(lines[-1] + token, 'CJK', 14) > limit:
            lines.append('')
        lines[-1] += token
    return lines, wide


def pages_for(accounts):
    """Keep rows intact, fitting up to ten short names per portrait page."""
    pages = [[]]
    used = 0
    for name, *values in accounts:
        lines, wide = wrap_name(name)
        height = 40 + 17 * len(lines) if wide else max(40, 17 * len(lines) + 6)
        if used and used + height > BOTTOM - TOP:
            pages.append([])
            used = 0
        pages[-1].append((lines, wide, values, height))
        used += height
    return pages


def label(page, x, y, value, size, color=WHITE, font='CJK', *, right=False):
    page.setFont(font, size)
    page.setFillColor(HexColor(color))
    draw = page.drawRightString if right else page.drawString
    draw(x, HEIGHT - y, value)


def box(page, x, y, width, height, color, radius=0):
    page.setFillColor(HexColor(color))
    page.roundRect(x, HEIGHT - y - height, width, height, radius, stroke=0, fill=1)


def draw_overview(page, sample, units, values, count):
    for i, height in enumerate((9, 16, 24)):
        box(page, 18 + i * 7, 39 - height, 5, height, (UP, DOWN, '#5C90FF')[i], 2)
    label(page, 46, 37, 'VPN', 21, WHITE, 'Helvetica-Bold')
    label(page, 94, 36, '节点流量', 20)
    label(page, 372, 35, sample.strftime('%m/%d  %H:%M:%S'), 14, MUTED, 'Helvetica', right=True)
    box(page, 13, 54, 364, 126, PANEL, 15)
    label(page, 29, 95, '累计流量', 15, '#CCDBEF')
    total = values[5]
    label(page, 99, 99, total, 35, WHITE, 'Helvetica-Bold')
    label(page, 106 + pdfmetrics.stringWidth(total, 'Helvetica-Bold', 35), 98, units[4], 16, MUTED, 'Helvetica')
    label(page, 359, 94, f'{count} 个账号', 14, '#D8E7F7', right=True)
    box(page, 29, 112, 331, 0.8, '#3D536F')
    for x, title, index in ((29, '上传', 2), (107, '下载', 3), (185, '上传峰值', 0), (278, '下载峰值', 1)):
        label(page, x, 134, title, 13, UP if index % 2 == 0 else DOWN)
        value = values[index + 1]
        face = 'CJK' if value == '—' else 'Helvetica-Bold'
        label(page, x, 162, value, 20, WHITE, face)
        if value != '—':
            label(page, x + pdfmetrics.stringWidth(value, face, 20) + 4, 161, units[index], 11, '#D4E2F3', 'Helvetica')


def quantity(page, edge, baseline, value, unit, *, bold=False):
    # MB and GB differ in width. Reserve a fixed suffix slot for aligning digits.
    label(page, edge - 21, baseline, value, 17, WHITE, 'Helvetica-Bold' if bold else 'Helvetica', right=True)
    label(page, edge - 18, baseline, unit, 11, MUTED, 'Helvetica')


def peak(page, edge, baseline, value, unit, color):
    if value == '—':
        label(page, edge, baseline, '峰 —', 12, MUTED, right=True)
        return
    suffix = value + ' ' + unit
    label(page, edge - pdfmetrics.stringWidth(suffix, 'Helvetica', 12) - 4, baseline, '峰', 11, color, right=True)
    label(page, edge, baseline, suffix, 12, color, 'Helvetica', right=True)


def draw_accounts(page, units, entries):
    if not entries:
        label(page, 18, 226, '暂无 VPN 节点', 17)
        label(page, 18, 254, '在快捷指令里运行「新建 VPN 节点」即可添加。', 14, MUTED)
        return 291
    label(page, 18, 206, '姓名', 14, MUTED)
    for x, title, color in zip(EDGES, ('↑ 上传', '↓ 下载', '合计', '端口'), (UP, DOWN, WHITE, MUTED)):
        label(page, x, 206, title, 14, color, right=True)
    y = TOP
    box(page, 14, y - 1, 362, 1, RULE)
    extra = min(27, (BOTTOM - TOP - sum(row[3] for row in entries)) / len(entries))
    for i, (lines, wide, values, height) in enumerate(entries):
        height += extra
        if i % 2 == 0:
            box(page, 10, y, 370, height, STRIPE, 6)
        # During a rolling update a running API may still send the original shared scale.
        up_peak, down_peak, up, down, total, port, *details = values
        scales, share = details or (units, None)
        center = y + (height + (17 * len(lines) if wide else 0)) / 2
        first = y + 16 if wide else center + 5 - (len(lines) - 1) * 8.5
        for j, line in enumerate(lines):
            label(page, 18, first + j * 17, line, 14)
        for j, (amount, speed, color) in enumerate(((up, up_peak, UP), (down, down_peak, DOWN))):
            quantity(page, EDGES[j], center - 3, amount, scales[j + 2])
            peak(page, EDGES[j], center + 13, speed, scales[j], color)
        quantity(page, EDGES[2], center - 3, total, scales[4], bold=True)
        if share is not None:
            box(page, EDGES[2] - 53, center + 8, 53, 3, RULE, 1.5)
            if share:
                width = 53 * share
                box(page, EDGES[2] - 53, center + 8, width, 3, DOWN, min(1.5, width / 2))
        label(page, EDGES[3], center + 5, port, 16, PORT, 'Helvetica-Bold', right=True)
        y += height
    return y


def render(sample, units, values):
    pdfmetrics.registerFont(TTFont('CJK', str(PACKAGES / 'DroidSansFallback.ttf')))
    output = BytesIO()
    doc = Canvas(output, pagesize=(WIDTH, HEIGHT), pageCompression=1)
    doc.setTitle('VPN 节点流量')
    doc.setAuthor('Universal VPN')
    pages = pages_for(values[1:])
    at = datetime.fromisoformat(sample)
    for index, entries in enumerate(pages, 1):
        box(doc, 0, 0, WIDTH, HEIGHT, PAPER)
        draw_overview(doc, at, units, values[0], len(values) - 1)
        bottom = draw_accounts(doc, units, entries)
        box(doc, 15, bottom, 360, 0.7, RULE)
        label(doc, 18, bottom + 22, '按合计降序   ·   洛杉矶时间' if entries else '洛杉矶时间', 12, MUTED)
        label(doc, 372, bottom + 22, f'{index} / {len(pages)}', 12, MUTED, 'Helvetica', right=True)
        doc.showPage()
    doc.save()
    return output.getvalue()


if __name__ == '__main__':
    sys.stdout.buffer.write(render(*json.load(sys.stdin.buffer)))
