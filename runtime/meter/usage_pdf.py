"""Render an in-memory VPN account table with a content-sized last page."""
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

WIDTH, MAX_HEIGHT = 390, 654
TITLE, HEADER, TOTAL, ROW, LINE = 30, 22, 22, 18, 14
NAME_SIZE, NAME_WIDTH = 12.5, 76
PAPER, PANEL, STRIPE, RULE = '#0D1624', '#1B3451', '#132134', '#304560'
WHITE, MUTED, UP, DOWN, PORT = '#F5F9FF', '#AABCD2', '#6AE0C2', '#81BAFF', '#BDD6FF'
# Right edges, column labels, and indexes into the API's display cells and units.
COLUMNS = ((129, '上传', 2, UP), (178, '下载', 3, DOWN), (227, '合计', 4, WHITE),
           (284, '↑峰值', 0, UP), (341, '↓峰值', 1, DOWN))


def wrap_name(name):
    """Use the full row above the numbers for names longer than two short lines."""
    glyphs = pdfmetrics.getFont('CJK').face.charToGlyph
    tokens = [ch if ord(ch) in glyphs else f'U+{ord(ch):04X}' for ch in name]
    widths = [pdfmetrics.stringWidth(token, 'CJK', NAME_SIZE) for token in tokens]
    wide = sum(widths) > 2 * NAME_WIDTH
    limit = WIDTH - 16 if wide else NAME_WIDTH
    lines, used = [''], 0
    for token, width in zip(tokens, widths):
        if used + width > limit:
            lines.append('')
            used = 0
        lines[-1] += token
        used += width
    return lines, wide


def pages_for(accounts):
    """Keep each account intact and give wrapped names only their extra lines."""
    pages = [[]]
    used = TITLE + HEADER + TOTAL
    for name, *values in accounts:
        lines, wide = wrap_name(name)
        height = ROW + LINE * (len(lines) if wide else len(lines) - 1)
        if used + height > MAX_HEIGHT:
            pages.append([])
            used = TITLE + HEADER + TOTAL
        pages[-1].append((lines, wide, values, height))
        used += height
    return pages


def label(page, x, y, value, size, color=WHITE, font='CJK', *, right=False):
    page.setFont(font, size)
    page.setFillColor(HexColor(color))
    draw = page.drawRightString if right else page.drawString
    draw(x, y, value)


def band(page, top, height, color):
    page.setFillColor(HexColor(color))
    page.rect(0, top - height, WIDTH, height, stroke=0, fill=1)


def draw_header(page, top, count, index, pages):
    label(page, 8, top - 21, 'VPN', 16, WHITE, 'Helvetica-Bold')
    label(page, 45, top - 21, '节点流量', 16)
    detail = f'{count} 个账号'
    if pages > 1:
        detail += f'   ·   {index}/{pages}'
    label(page, WIDTH - 8, top - 20, detail, 12, MUTED, right=True)
    top -= TITLE
    band(page, top, 0.6, RULE)
    label(page, 8, top - 15, '姓名', 12, MUTED)
    for edge, title, _, color in COLUMNS:
        label(page, edge - 3, top - 15, title, 12, color, right=True)
    label(page, WIDTH - 8, top - 15, '端口', 12, MUTED, right=True)


def draw_values(page, y, values, units, *, overview=False):
    # Older workers send six cells. Newer rows include their own scales and share.
    scales = values[6] if len(values) > 6 else units
    for edge, _, column, tint in COLUMNS:
        value = values[column]
        rate = column < 2
        number_edge = edge - (24 if rate else 17)
        if value == '—':
            label(page, number_edge, y, value, 12, MUTED, right=True)
            continue
        face = 'Helvetica-Bold' if overview or column == 4 else 'Helvetica'
        color = MUTED if value == '0' and not overview else tint if rate else WHITE
        size = min(13, 22 / pdfmetrics.stringWidth(value, face, 1))
        label(page, number_edge, y, value, size, color, face, right=True)
        label(page, number_edge + 1.5, y, scales[column], 9.5, MUTED, 'Helvetica')
    port = values[5]
    label(page, WIDTH - 8, y, port, 13, PORT, 'CJK' if port == '—' else 'Helvetica', right=True)


def draw_accounts(page, top, units, overview, entries):
    band(page, top, TOTAL, PANEL)
    label(page, 8, top - 15.5, overview[0], 13)
    draw_values(page, top - 15.5, overview[1:], units, overview=True)
    top -= TOTAL
    for i, (lines, wide, values, height) in enumerate(entries):
        if i % 2:
            band(page, top, height, STRIPE)
        for j, line in enumerate(lines):
            label(page, 8, top - 13.5 - j * LINE, line, NAME_SIZE)
        center = top - height + ROW / 2 if wide else top - height / 2
        draw_values(page, center - 4.5, values, units)
        top -= height


def render(sample, units, values):
    pdfmetrics.registerFont(TTFont('CJK', str(PACKAGES / 'DroidSansFallback.ttf')))
    output = BytesIO()
    doc = Canvas(output, pagesize=(WIDTH, MAX_HEIGHT), pageCompression=1)
    doc.setTitle('VPN 节点流量')
    doc.setAuthor('Universal VPN')
    doc.setSubject(sample)
    pages = pages_for(values[1:])
    for index, entries in enumerate(pages, 1):
        height = TITLE + HEADER + TOTAL + sum(row[3] for row in entries)
        doc.setPageSize((WIDTH, height))
        band(doc, height, height, PAPER)
        draw_header(doc, height, len(values) - 1, index, len(pages))
        draw_accounts(doc, height - TITLE - HEADER, units, values[0], entries)
        doc.showPage()
    doc.save()
    return output.getvalue()


if __name__ == '__main__':
    sys.stdout.buffer.write(render(*json.load(sys.stdin.buffer)))
