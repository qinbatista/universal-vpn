"""Render a portrait report from display cells only. Input and output are pipes."""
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
INK, MUTED, BLUE, TEAL = '#142840', '#536780', '#1757C9', '#007C72'
PAPER, LIGHT = '#FFFFFF', '#F2F6FC'
EDGES = (116, 164, 209, 254, 301, 370)


def wrap_name(name):
    """Allow long names to grow vertically without displacing the value columns."""
    glyphs = pdfmetrics.getFont('CJK').face.charToGlyph
    tokens = [char if ord(char) in glyphs else f'U+{ord(char):04X}' for char in name]
    wide = pdfmetrics.stringWidth(''.join(tokens), 'CJK', 14) > 112
    limit = 350 if wide else 59
    lines = ['']
    for token in tokens:
        if lines[-1] and pdfmetrics.stringWidth(lines[-1] + token, 'CJK', 14) > limit:
            lines.append('')
        lines[-1] += token
    return lines, wide


def pages_for(accounts):
    pages = [[]]
    used = 0
    for name, *values in accounts:
        lines, wide = wrap_name(name)
        height = max(51, 17 * len(lines) + (39 if wide else 12))
        if used and used + height > 366:
            pages.append([])
            used = 0
        pages[-1].append((lines, wide, values, height))
        used += height
    return pages


def label(page, x, y, value, size, color=INK, font='CJK', *, right=False):
    page.setFont(font, size)
    page.setFillColor(HexColor(color))
    draw = page.drawRightString if right else page.drawString
    draw(x, HEIGHT - y, value)


def box(page, x, y, width, height, color, radius=0):
    page.setFillColor(HexColor(color))
    page.roundRect(x, HEIGHT - y - height, width, height, radius, stroke=0, fill=1)


def draw_overview(page, sample, units, values, count):
    for i, h in enumerate((8, 15, 23)):
        box(page, 17 + i * 7, 39 - h, 5, h, (TEAL, '#339CDE', BLUE)[i], 2)
    label(page, 44, 37, 'VPN', 20, INK, 'Helvetica-Bold')
    label(page, 90, 36, '节点流量', 19)
    label(page, 371, 34, sample.strftime('%Y-%m-%d  %H:%M'), 13, MUTED, 'Helvetica', right=True)
    box(page, 14, 55, 362, 138, '#112C4B', 15)
    label(page, 31, 97, '总计', 16, '#C9DBF1')
    total = values[5]
    label(page, 75, 100, total, 33, PAPER, 'Helvetica-Bold')
    label(page, 82 + pdfmetrics.stringWidth(total, 'Helvetica-Bold', 33), 99, units[4], 16, PAPER, 'Helvetica')
    label(page, 357, 95, f'{count} 个账号', 13, '#D8E7F7', right=True)
    box(page, 31, 114, 328, 0.6, '#43617B')
    for i, (key, index) in enumerate((('上传', 2), ('下载', 3), ('上传峰值', 0), ('下载峰值', 1))):
        x = (31, 108, 185, 277)[i]
        label(page, x, 139, key, 13, '#73E5CB' if i % 2 == 0 else '#97C8FF')
        value = values[1 + index]
        face = 'CJK' if value == '—' else 'Helvetica-Bold'
        label(page, x, 171, value, 20, PAPER, face)
        label(page, x + pdfmetrics.stringWidth(value, face, 20) + 4, 170, units[index], 11, '#DAE8F8', 'Helvetica')


def draw_accounts(page, units, entries):
    label(page, 19, 228, '姓名', 14)
    label(page, EDGES[-1], 228, '端口', 14, right=True)
    for edge, title, unit, color in zip(EDGES, ('↑峰值', '↓峰值', '上传', '下载', '合计'),
                                        units, (TEAL, BLUE, TEAL, BLUE, INK)):
        label(page, edge, 220, title, 13, color, right=True)
        label(page, edge, 237, unit, 11, MUTED, 'Helvetica', right=True)
    y = 248
    box(page, 15, y - 1, 360, 1, '#D9E4F0')
    for i, (lines, wide, values, height) in enumerate(entries):
        if i % 2 == 0:
            box(page, 12, y, 366, height, LIGHT, 6)
        baseline = y + height - 12 if wide else y + height / 2 + 5
        first = y + 19 if wide else baseline - (len(lines) - 1) * 8.5
        for j, line in enumerate(lines):
            label(page, 18, first + j * 17, line, 14)
        for j, (edge, value) in enumerate(zip(EDGES, values)):
            color = BLUE if j == 4 else MUTED if j == 5 or value == '0' else INK
            font = 'CJK' if value == '—' else 'Helvetica-Bold' if j == 4 else 'Helvetica'
            label(page, edge, baseline, value, 16 if j == 4 else 15, color, font, right=True)
        y += height


def render(sample, units, values):
    pdfmetrics.registerFont(TTFont('CJK', str(PACKAGES / 'DroidSansFallback.ttf')))
    output = BytesIO()
    doc = Canvas(output, pagesize=(WIDTH, HEIGHT), pageCompression=1)
    doc.setTitle('VPN 节点流量')
    doc.setAuthor('Universal VPN')
    pages = pages_for(values[1:])
    at = datetime.fromisoformat(sample)
    for index, entries in enumerate(pages, 1):
        draw_overview(doc, at, units, values[0], len(values) - 1)
        draw_accounts(doc, units, entries)
        box(doc, 16, 618, 358, 0.6, '#D9E4F0')
        label(doc, 18, 639, '按合计降序   ·   洛杉矶时间', 11, MUTED)
        label(doc, 370, 639, f'{index} / {len(pages)}', 12, MUTED, 'Helvetica', right=True)
        doc.showPage()
    doc.save()
    return output.getvalue()


if __name__ == '__main__':
    sys.stdout.buffer.write(render(*json.load(sys.stdin.buffer)))
