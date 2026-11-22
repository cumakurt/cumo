# SPDX-License-Identifier: AGPL-3.0-only
"""Read bounded Word paragraphs and Excel cell text from an in-memory package."""
import io
import json
import re
import signal
import sys
from xml.etree import ElementTree as ET
from zipfile import ZipFile

PACKAGE_LIMIT = 8 * 1024 * 1024
XML_LIMIT = 2 * 1024 * 1024
TOTAL_XML_LIMIT = 4 * 1024 * 1024
TEXT_LIMIT = 64 * 1024
WORD = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
SHEET = '{http://schemas.openxmlformats.org/spreadsheetml/2006/main}'


def document_text(package, kind):
    remaining_xml = TOTAL_XML_LIMIT
    remaining_text = TEXT_LIMIT
    segments = []
    with ZipFile(io.BytesIO(package)) as archive:
        names = archive.namelist()
        if len(names) > 512 or len(names) != len(set(names)):
            raise ValueError('Office package entry limits exceeded')

        def xml(name):
            nonlocal remaining_xml
            info = archive.getinfo(name)
            limit = min(XML_LIMIT, remaining_xml)
            if info.file_size > limit or info.flag_bits & 1:
                raise ValueError('Office XML exceeds limits or is encrypted')
            with archive.open(info) as stream:
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise ValueError('Office XML exceeds limits')
            remaining_xml -= len(raw)
            text = raw.decode('utf-8-sig')
            if '\0' in text or '<!DOCTYPE' in text or '<!ENTITY' in text:
                raise ValueError('Unsupported Office XML')
            return ET.fromstring(text)

        def append(lines):
            nonlocal remaining_text
            collected = []
            for line in lines:
                if not remaining_text:
                    break
                raw = line.encode('utf-8')[:remaining_text]
                remaining_text -= min(remaining_text, len(raw) + 1)
                collected.append(raw.decode('utf-8', errors='ignore'))
            segments.append('\n'.join(collected))

        if kind == 'docx':
            root = xml('word/document.xml')
            append(''.join(t.text or '' for t in p.iter(WORD + 't')) for p in root.iter(WORD + 'p'))
        elif kind == 'xlsx':
            sheets = sorted(name for name in names if re.fullmatch(r'xl/worksheets/sheet[0-9]+\.xml', name))
            if not sheets or len(sheets) > 16:
                raise ValueError('Unsupported worksheet count')
            shared = []
            if 'xl/sharedStrings.xml' in names:
                shared = [''.join(t.text or '' for t in item.iter(SHEET + 't'))
                          for item in xml('xl/sharedStrings.xml').findall(SHEET + 'si')]

            def row_text(row):
                cells = []
                characters = 0
                for cell in row.findall(SHEET + 'c'):
                    kind = cell.get('t')
                    value = cell.findtext(SHEET + 'v') or ''
                    if kind == 'inlineStr':
                        value = ''.join(t.text or '' for t in cell.iter(SHEET + 't'))
                    elif kind == 's':
                        index = int(value)
                        if not 0 <= index < len(shared):
                            raise ValueError('Invalid shared string index')
                        value = shared[index]
                    value = value[:TEXT_LIMIT - characters]
                    cells.append(value)
                    characters += len(value) + 1
                    if characters >= TEXT_LIMIT:
                        break
                return '\t'.join(cells)

            for name in sheets:
                if not remaining_text:
                    break
                append(row_text(row) for row in xml(name).iter(SHEET + 'row'))
        else:
            raise ValueError('Unsupported Office format')
    return segments


if __name__ == '__main__':
    signal.alarm(5)
    try:
        package = sys.stdin.buffer.read(PACKAGE_LIMIT + 1)
        if len(package) > PACKAGE_LIMIT:
            raise ValueError('Office package exceeds limits')
        print(json.dumps(document_text(package, sys.argv[1]), ensure_ascii=False))
    except Exception:
        # Document content and parser diagnostics stay out of logs.
        sys.exit(1)
