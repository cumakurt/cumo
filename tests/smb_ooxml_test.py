# SPDX-License-Identifier: AGPL-3.0-only
import importlib.util
from io import BytesIO
from pathlib import Path
import unittest
from zipfile import ZIP_DEFLATED, ZipFile

source = Path(__file__).resolve().parents[1] / 'src' / 'smb_ooxml.py'
spec = importlib.util.spec_from_file_location('smb_ooxml', source)
ooxml = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ooxml)


def package(parts):
    output = BytesIO()
    with ZipFile(output, 'w', ZIP_DEFLATED) as archive:
        for name, text in parts.items():
            archive.writestr(name, text)
    return output.getvalue()


class OfficePreviewTest(unittest.TestCase):
    def test_word_paragraph_rejoins_runs(self):
        xml = ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               '<w:body><w:p><w:r><w:t>Classification: </w:t></w:r>'
               '<w:r><w:t>Confidential</w:t></w:r></w:p></w:body></w:document>')
        self.assertEqual(ooxml.document_text(package({'word/document.xml': xml}), 'docx'),
                         ['Classification: Confidential'])

    def test_workbook_resolves_shared_and_inline_strings_per_sheet(self):
        ns = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
        shared = f'<sst xmlns="{ns}"><si><t>employee_id</t></si></sst>'
        sheet = (f'<worksheet xmlns="{ns}"><sheetData><row>'
                 '<c t="s"><v>0</v></c><c t="inlineStr"><is><t>salary</t></is></c>'
                 '</row></sheetData></worksheet>')
        parts = {'xl/sharedStrings.xml': shared, 'xl/worksheets/sheet1.xml': sheet,
                 'xl/worksheets/sheet2.xml': sheet}
        self.assertEqual(ooxml.document_text(package(parts), 'xlsx'),
                         ['employee_id\tsalary', 'employee_id\tsalary'])

    def test_rejects_expansion_limit_and_dtd(self):
        for contents in ['x' * (ooxml.XML_LIMIT + 1), '<!DOCTYPE document><document/>']:
            with self.subTest(length=len(contents)), self.assertRaises(ValueError):
                ooxml.document_text(package({'word/document.xml': contents}), 'docx')


if __name__ == '__main__':
    unittest.main()
