"""The file inspection: what a received file is and what it can do when opened."""
import os
import random
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from ciphershare.engines.credentials import Credentials
from ciphershare.engines.engine_registry import EngineRegistry
from ciphershare.algorithm import Algorithm
from ciphershare.ciphers import ClassicalSettings
from ciphershare.inspection import (AntivirusResult, DefenderScanner, FileInspector, FileNameInspector,
                                    FileTypeDetector, InspectionReport, Severity)
from ciphershare.inspection.compound_file import CompoundFile
from ciphershare.inspection.script_signs import ScriptSigns
from ciphershare.inspection.zip_directory import ZipDirectory
from ciphershare.keys.aes_key import AesKey
from ciphershare.keys.hmac_key import HmacKey

from .samples import Samples


class InspectionTestCase(unittest.TestCase):
    inspector = FileInspector()

    def inspect(self, name, data) -> dict:
        if isinstance(data, str):
            data = data.encode('utf-8')
        return self.inspector.inspect(name, data).to_dict()

    @staticmethod
    def titles(report, severity=None) -> list:
        return [finding['title'] for finding in report['findings']
                if severity is None or finding['severity'] == severity]

    @staticmethod
    def value(report, label):
        for entry in report['properties']:
            if entry['label'] == label:
                return entry['value']
        return None

    def assertFinding(self, report, text, severity=None):
        found = [finding for finding in report['findings'] if text.lower() in finding['title'].lower()]
        self.assertTrue(found, f'no finding containing "{text}" in {self.titles(report)}')
        if severity:
            self.assertEqual(found[0]['severity'], severity, found[0]['title'])
        return found[0]

    def assertNoFinding(self, report, text):
        self.assertFalse([title for title in self.titles(report) if text.lower() in title.lower()])

    def assertReadCleanly(self, report):
        """No inspector gave up part-way through."""
        self.assertNoFinding(report, 'could not be read')


class FileTypeDetectorTests(unittest.TestCase):
    def test_content_decides_the_kind_not_the_name(self):
        detect = FileTypeDetector().detect
        cases = [
            (Samples.program(), 'holiday.jpg', 'pe'),
            (Samples.pdf(), 'x.bin', 'pdf'),
            (Samples.png(), 'x', 'png'),
            (Samples.jpeg(), 'x', 'jpeg'),
            (b'GIF89a' + bytes(20), 'x', 'gif'),
            (Samples.archive({'a.txt': 'hello'}), 'x', 'zip'),
            (Samples.word_document(), 'x.zip', 'word'),
            (Samples.archive({'META-INF/MANIFEST.MF': 'Manifest-Version: 1.0'}), 'x', 'jar'),
            (Samples.compound({'WordDocument': b'text'}), 'x', 'ole'),
            (Samples.compound({'Data': b'x'}), 'setup.msi', 'msi'),
            (Samples.shortcut(r'C:\Windows\notepad.exe'), 'x', 'lnk'),
            (b'{\\rtf1 hello}', 'x', 'rtf'),
            (b'\x7fELF' + bytes(60), 'x', 'elf'),
            (b'Rar!\x1a\x07\x00' + bytes(20), 'x', 'rar'),
            (b'\x1f\x8b\x08' + bytes(20), 'x', 'gzip'),
            (b'<!DOCTYPE html><html></html>', 'x.txt', 'html'),
            (b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>', 'x', 'svg'),
            (b'[InternetShortcut]\r\nURL=https://example.invalid/\r\n', 'x', 'url'),
            (b'Windows Registry Editor Version 5.00\r\n', 'x', 'reg'),
            (b'#!/bin/sh\necho hi\n', 'x', 'shell'),
            (b'@echo off\r\necho hi\r\n', 'notes.txt', 'batch'),
            (b'Write-Host hi\r\n', 'tool.ps1', 'powershell'),
            (b'WScript.Echo("hi")\r\n', 'tool.js', 'jscript'),
            (b'plain words\r\n', 'notes.txt', 'text'),
            (b'plain words\r\n', 'notes', 'text'),
            (os.urandom(4096), 'blob', 'binary'),
            (b'', 'nothing.txt', 'empty'),
        ]
        for data, name, expected in cases:
            with self.subTest(name=name, expected=expected):
                self.assertEqual(detect(data, name).key, expected)

    def test_the_ending_windows_acts_on_ignores_trailing_dots_and_spaces(self):
        self.assertEqual(FileTypeDetector.extension('report.PDF'), '.pdf')
        self.assertEqual(FileTypeDetector.extension('setup.exe. '), '.exe')
        self.assertEqual(FileTypeDetector.extension(r'C:\folder.d\name'), '')
        self.assertEqual(FileTypeDetector.extension('.hidden'), '')

    def test_a_package_and_key_files_are_recognised(self):
        detect = FileTypeDetector().detect
        self.assertEqual(detect(b'{"magic": "CIPHERSHARE", "header": {}}', 'a.cshare.txt').key, 'cshare')
        self.assertEqual(detect(b'{"magic": "CIPHERSHARE-PUBLIC-KEY"}', 'a.cspub').key, 'cspub')
        self.assertEqual(detect(b'{"magic": "CIPHERSHARE-PRIVATE-KEY"}', 'a.cskey').key, 'cskey')


class FileNameTests(InspectionTestCase):
    def test_a_second_fake_ending_is_reported(self):
        report = self.inspect('invoice.pdf.exe', Samples.program())
        self.assertFinding(report, 'name is disguised', Severity.DANGER)
        self.assertEqual(report['verdict'], InspectionReport.DANGER)

    def test_padding_that_hides_the_real_ending_is_reported(self):
        report = self.inspect('statement.pdf' + ' ' * 40 + '.scr', Samples.program())
        self.assertFinding(report, 'name is disguised', Severity.DANGER)

    def test_a_reversing_character_is_reported_and_shown_safely(self):
        report = self.inspect('annual\u202efdp.exe', Samples.program())
        self.assertFinding(report, 'reverses part of it', Severity.DANGER)
        self.assertNotIn('\u202e', report['name'])
        self.assertIn('[U+202E]', report['name'])

    def test_a_program_named_as_a_picture_is_a_disguise(self):
        report = self.inspect('holiday.jpg', Samples.program())
        self.assertFinding(report, 'Disguised: named like a JPEG picture', Severity.DANGER)

    def test_a_harmless_mismatch_is_only_a_note(self):
        report = self.inspect('photo.png', Samples.jpeg())
        self.assertFinding(report, 'Named like a PNG picture', Severity.NOTE)
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)

    def test_ordinary_names_raise_nothing(self):
        names = FileNameInspector()
        for name in ('report.pdf', 'notes.cshare.txt', 'archive.tar.gz', 'my.holiday.photo.jpg', 'setup.exe'):
            with self.subTest(name=name):
                self.assertIsNone(names.disguise(name))
        report = self.inspect('page.txt', b'<html><body>saved page</body></html>')
        self.assertEqual(self.titles(report), [])

    def test_text_named_as_a_program_is_pointed_out(self):
        report = self.inspect('readme.exe', b'just words\n')
        self.assertFinding(report, 'Windows treats as something to run', Severity.WARNING)


class ProgramTests(InspectionTestCase):
    def test_an_ordinary_program_is_caution_with_its_details(self):
        resources = Samples.version_text('CompanyName', 'Example Works') \
            + Samples.version_text('OriginalFilename', 'tool.exe')
        report = self.inspect('tool.exe', Samples.program(resources=resources, signed=True))
        self.assertReadCleanly(report)
        self.assertEqual(report['kind']['key'], 'pe')
        self.assertEqual(report['verdict'], InspectionReport.CAUTION)
        self.assertEqual(self.value(report, 'Program type'), '64-bit Windows program')
        self.assertEqual(self.value(report, 'Company named in the file'), 'Example Works')
        self.assertEqual(self.value(report, 'Original file name'), 'tool.exe')
        self.assertIn('14 Nov 2023', self.value(report, 'Build date in the file'))
        self.assertIn('Present', self.value(report, 'Digital signature'))
        self.assertIn('kernel32.dll', self.value(report, 'Windows libraries it uses'))
        self.assertFinding(report, 'This is a program', Severity.WARNING)
        self.assertNoFinding(report, 'digital signature')
        self.assertNoFinding(report, 'Hides which Windows functions')

    def test_abilities_are_read_from_the_functions_it_asks_for(self):
        report = self.inspect('helper.exe', Samples.program(imports={
            'KERNEL32.dll': ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'CreateProcessW'],
            'WININET.dll': ['InternetOpenUrlW', 'InternetReadFile'],
            'ADVAPI32.dll': ['RegSetValueExW'],
            'USER32.dll': ['SetWindowsHookExW']}))
        self.assertReadCleanly(report)
        self.assertFinding(report, 'put its own code into other running programs', Severity.WARNING)
        self.assertFinding(report, 'Can download files from the internet', Severity.NOTE)
        self.assertFinding(report, 'Can connect to the internet', Severity.NOTE)
        self.assertFinding(report, 'Can start other programs', Severity.NOTE)
        self.assertFinding(report, 'Can change Windows settings', Severity.NOTE)
        self.assertFinding(report, 'Can watch the keyboard', Severity.NOTE)
        self.assertFinding(report, 'No digital signature', Severity.NOTE)

    def test_packing_and_hidden_imports_are_reported(self):
        packed = self.inspect('a.exe', Samples.program(code_name='UPX1', code=os.urandom(8192),
                                                       code_flags=0xE0000020, imports={
                                                           'KERNEL32.dll': ['LoadLibraryA', 'GetProcAddress']}))
        self.assertFinding(packed, 'Packed with UPX', Severity.WARNING)
        self.assertFinding(packed, 'Hides which Windows functions it uses', Severity.WARNING)
        scrambled = self.inspect('b.exe', Samples.program(code=os.urandom(8192)))
        self.assertFinding(scrambled, 'looks compressed or encrypted', Severity.WARNING)

    def test_data_attached_after_the_program_is_noted(self):
        report = self.inspect('setup.exe', Samples.program(extra=b'\x01' * 20000, signed=True))
        self.assertFinding(report, '20,000 bytes of extra data', Severity.NOTE)
        self.assertNoFinding(self.inspect('plain.exe', Samples.program(signed=True)), 'extra data')

    def test_a_library_and_a_program_for_another_system(self):
        self.assertEqual(self.value(self.inspect('x.dll', Samples.program(library=True)), 'Program type'),
                         '64-bit Windows library (DLL)')
        report = self.inspect('tool', b'\x7fELF' + bytes(200))
        self.assertFinding(report, 'program for Linux', Severity.WARNING)
        self.assertIn('does not run on Windows', report['opens_as'])


class PdfTests(InspectionTestCase):
    def test_a_plain_document_is_clear_and_its_details_are_read(self):
        report = self.inspect('paper.pdf', Samples.pdf(
            information=b'/Title (Yearly \\(final\\) report) /Author <FEFF0041006E006E> '
                        b'/Producer (Test Writer 1.0) /CreationDate (D:20260105093000+05\'00\')'))
        self.assertReadCleanly(report)
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)
        self.assertEqual(report['findings'], [])
        self.assertEqual(self.value(report, 'PDF version'), '1.7')
        self.assertEqual(self.value(report, 'Pages'), '1')
        self.assertEqual(self.value(report, 'Title'), 'Yearly (final) report')
        self.assertEqual(self.value(report, 'Author'), 'Ann')
        self.assertEqual(self.value(report, 'PDF software'), 'Test Writer 1.0')
        self.assertEqual(self.value(report, 'Created'), '2026-01-05 09:30')

    def test_a_script_that_starts_by_itself(self):
        report = self.inspect('form.pdf', Samples.pdf(
            catalogue=b'/OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >>'))
        self.assertFinding(report, 'Runs a script by itself', Severity.WARNING)
        self.assertEqual(report['verdict'], InspectionReport.CAUTION)

    def test_a_name_written_in_hexadecimal_is_still_found(self):
        report = self.inspect('form.pdf', Samples.pdf(objects=[b'<< /S /J#61vaScript /J#53 (1) >>']))
        self.assertFinding(report, 'Contains a script', Severity.WARNING)

    def test_active_parts_inside_a_compressed_stream_are_found(self):
        hidden = Samples.packed_object(b'<< /S /Launch /F (cmd.exe) >> << /OpenAction 9 0 R >>')
        report = self.inspect('offer.pdf', Samples.pdf(objects=[hidden]))
        self.assertReadCleanly(report)
        self.assertFinding(report, 'Can start a program on your computer', Severity.DANGER)
        self.assertEqual(report['verdict'], InspectionReport.DANGER)

    def test_attachments_links_and_forms(self):
        report = self.inspect('pack.pdf', Samples.pdf(objects=[
            b'<< /Type /EmbeddedFile /Length 0 >>',
            b'<< /S /URI /URI (https://example.invalid/a) >>',
            b'<< /S /URI /URI (http://203.0.113.9/b) >>',
            b'<< /S /SubmitForm /F (https://example.invalid/post) >>']))
        self.assertFinding(report, 'Carries another file inside it', Severity.WARNING)
        self.assertFinding(report, 'send what you type', Severity.WARNING)
        self.assertFinding(report, 'numeric internet address', Severity.WARNING)
        self.assertIn('example.invalid', self.value(report, 'Web links'))

    def test_data_before_and_after_the_document_is_noted(self):
        report = self.inspect('odd.pdf', Samples.pdf(before=b'GARBAGE' * 10, after=b'\x05' * 5000))
        self.assertFinding(report, 'come before the PDF starts', Severity.NOTE)
        self.assertFinding(report, 'follow the end of the document', Severity.NOTE)


class ArchiveTests(InspectionTestCase):
    def test_a_plain_archive_is_listed(self):
        report = self.inspect('notes.zip', Samples.archive({'a.txt': 'one', 'folder/b.txt': 'two'}))
        self.assertReadCleanly(report)
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)
        self.assertEqual(self.value(report, 'Files inside'), '2')
        self.assertIn('folder/b.txt', self.value(report, 'First files'))

    def test_programs_inside_and_disguised_names(self):
        report = self.inspect('docs.zip', Samples.archive({'readme.txt': 'x', 'run.bat': 'echo hi'}))
        self.assertFinding(report, 'Contains 1 program', Severity.WARNING)
        report = self.inspect('docs.zip', Samples.archive({'scan.pdf.exe': Samples.program()}))
        self.assertFinding(report, 'program with a disguised name', Severity.DANGER)

    def test_entries_that_escape_the_folder(self):
        report = self.inspect('pack.zip', Samples.archive({'../../Startup/run.txt': 'x'}))
        self.assertFinding(report, 'outside the folder', Severity.DANGER)

    def test_locked_entries_cannot_be_checked(self):
        report = self.inspect('secret.zip', Samples.archive({'a.doc': 'x'}, locked=True))
        self.assertFinding(report, 'Password-protected', Severity.WARNING)

    def test_an_archive_that_claims_to_expand_enormously(self):
        report = self.inspect('big.zip', Samples.archive({'zeros.bin': b'\x00' * 2000},
                                                         claimed_size=0xF0000000))
        self.assertFinding(report, 'enormous size', Severity.DANGER)

    def test_a_huge_list_of_entries_is_cut_off(self):
        directory = ZipDirectory(Samples.archive({f'f{number}.txt': '' for number in range(5200)}))
        self.assertTrue(directory.truncated)
        self.assertEqual(len(directory.entries), ZipDirectory.MAX_ENTRIES)
        self.assertEqual(directory.read('f1.txt'), b'')

    def test_other_archive_kinds_and_disk_images(self):
        report = self.inspect('files.rar', b'Rar!\x1a\x07\x00' + bytes(40))
        self.assertFinding(report, 'cannot list what is inside', Severity.NOTE)
        image = bytearray(0x8800)
        image[0x8001:0x8006] = b'CD001'
        self.assertFinding(self.inspect('photos.iso', bytes(image)), 'Disk image', Severity.WARNING)


class OfficeTests(InspectionTestCase):
    def test_a_plain_document_shows_who_made_it(self):
        report = self.inspect('minutes.docx', Samples.word_document(
            outside=[('hyperlink', 'https://example.invalid/agenda')]))
        self.assertReadCleanly(report)
        self.assertEqual(report['kind']['key'], 'word')
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)
        self.assertEqual(self.value(report, 'Author'), 'Test Author')
        self.assertEqual(self.value(report, 'Title'), 'Quarterly & yearly')
        self.assertEqual(self.value(report, 'Last saved by'), 'Second Person')
        self.assertEqual(self.value(report, 'Made with'), 'Test Office')
        self.assertEqual(self.value(report, 'Created'), '2026-01-05 09:00 UTC')
        self.assertIn('example.invalid', self.value(report, 'Web links'))

    def test_macros_are_reported(self):
        report = self.inspect('list.docm', Samples.word_document(macro=b'\x00Attribute VB_Name\x00Sub Tidy'))
        self.assertFinding(report, 'Contains macros', Severity.WARNING)
        self.assertEqual(report['verdict'], InspectionReport.CAUTION)

    def test_a_macro_that_starts_itself_and_runs_programs_is_danger(self):
        macro = b'\x01Document_Open\x00' + 'Shell'.encode('utf-16-le') + b'\x00WScript\x00'
        report = self.inspect('invoice.docm', Samples.word_document(macro=macro))
        self.assertFinding(report, 'starts by itself and can run programs', Severity.DANGER)

    def test_a_template_fetched_from_elsewhere_is_danger(self):
        report = self.inspect('cv.docx', Samples.word_document(
            outside=[('attachedTemplate', 'http://203.0.113.9/t.dotm')]))
        self.assertFinding(report, 'Loads outside content by itself', Severity.DANGER)

    def test_a_command_through_a_data_link(self):
        report = self.inspect('table.docx', Samples.word_document(field=b' DDEAUTO c:\\\\x "y" '))
        self.assertFinding(report, 'data link (DDE)', Severity.WARNING)


class OldOfficeTests(InspectionTestCase):
    def test_streams_are_listed_and_read(self):
        container = CompoundFile(Samples.compound({'WordDocument': b'hello', 'Data': b'x' * 6000}))
        self.assertEqual(container.names(), ['WordDocument', 'Data'])
        self.assertEqual(container.read('worddocument')[:5], b'hello')
        self.assertEqual(container.read('Data'), b'x' * 6000)
        self.assertEqual(container.read('Missing'), b'')
        with self.assertRaises(ValueError):
            CompoundFile(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1' + bytes(100))

    def test_a_plain_old_document_shows_its_details(self):
        summary = Samples.summary({2: 'Budget', 4: 'First Author', 8: 'Editor', 18: 'Test Word'})
        report = self.inspect('budget.doc', Samples.compound({'WordDocument': b'text',
                                                              '\x05SummaryInformation': summary}))
        self.assertReadCleanly(report)
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)
        self.assertEqual(self.value(report, 'Format'), 'Word 97-2003 document')
        self.assertEqual(self.value(report, 'Title'), 'Budget')
        self.assertEqual(self.value(report, 'Author'), 'First Author')
        self.assertEqual(self.value(report, 'Last saved by'), 'Editor')

    def test_macros_and_embedded_objects(self):
        report = self.inspect('order.xls', Samples.compound({
            'Workbook': b'cells', '_VBA_PROJECT': b'Workbook_Open\x00CreateObject', 'Equation Native': b'x',
            '\x01Ole10Native': b'y'}))
        self.assertFinding(report, 'Contains macros', Severity.WARNING)
        self.assertFinding(report, 'starts by itself and can run programs', Severity.DANGER)
        self.assertFinding(report, 'Equation Editor object', Severity.WARNING)
        self.assertFinding(report, 'another file packaged inside', Severity.WARNING)

    def test_an_installer_is_a_program(self):
        summary = Samples.summary({3: 'Example Product', 4: 'Example Works'})
        report = self.inspect('setup.msi', Samples.compound({'\x05SummaryInformation': summary}))
        self.assertEqual(self.value(report, 'Format'), 'Windows installer package')
        self.assertEqual(self.value(report, 'Author'), 'Example Works')
        self.assertFinding(report, 'This is a program', Severity.WARNING)

    def test_rich_text_objects(self):
        plain = self.inspect('letter.rtf', b'{\\rtf1\\ansi Dear all}')
        self.assertEqual(plain['findings'], [])
        report = self.inspect('letter.rtf', b'{\\rtf1{\\object\\objemb\\objupdate{\\*\\objdata 0105'
                                            b'4571756174696f6e2e33}}}')
        self.assertFinding(report, 'Equation Editor object', Severity.DANGER)
        self.assertFinding(report, 'loads by itself', Severity.WARNING)


class ScriptTests(InspectionTestCase):
    def test_a_quiet_batch_file_is_caution_only(self):
        report = self.inspect('backup.bat', Samples.quiet_batch())
        self.assertEqual(report['verdict'], InspectionReport.CAUTION)
        self.assertEqual(self.titles(report, Severity.DANGER), [])
        self.assertFinding(report, 'This is a script', Severity.WARNING)

    def test_fetch_and_run_is_danger(self):
        report = self.inspect('update.ps1', Samples.fetch_and_run())
        self.assertFinding(report, 'Downloads something from the internet and runs it', Severity.DANGER)
        self.assertEqual(self.value(report, 'Web addresses in it'), 'example.invalid')

    def test_camouflage_does_not_hide_the_commands(self):
        broken_up = Samples.fetch_and_run().replace('Download', 'Dow`nlo`ad').replace('EX', "E'+'X")
        self.assertIn((Severity.DANGER, 'Downloads something from the internet and runs it'),
                      [(severity, title) for severity, title, _ in ScriptSigns.find(broken_up)])

    def test_each_kind_of_harm_is_named(self):
        cases = [(Samples.remove_backups(), 'Deletes backups or wipes files', Severity.DANGER),
                 (Samples.protection_off(), 'Switches off or weakens antivirus', Severity.DANGER),
                 (Samples.encoded_command(), 'Hides its real commands', Severity.WARNING),
                 (Samples.encoded_command(), 'Runs out of sight', Severity.WARNING),
                 (Samples.encoded_command(), 'script safety setting', Severity.WARNING),
                 ('schtasks /create /tn Updater /tr c:\\x.exe /sc onlogon\r\n', 'every time Windows starts',
                  Severity.WARNING),
                 ('net user helper Passw0rd /add\r\n', 'Creates a user account', Severity.WARNING),
                 ('x = ' + ' & '.join(f'Chr({65 + n})' for n in range(20)) + '\r\n', 'hard to read',
                  Severity.WARNING),
                 ('curl ' + Samples.NUMBER_ADDRESS + ' -o a.txt\r\n', 'numeric internet address',
                  Severity.WARNING)]
        for text, expected, severity in cases:
            with self.subTest(expected=expected):
                self.assertFinding(self.inspect('job.cmd', text), expected, severity)

    def test_commands_in_a_text_file_are_only_a_note(self):
        report = self.inspect('instructions.txt', 'Paste this:\r\n' + Samples.fetch_and_run())
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)
        self.assertFinding(report, 'This text contains script commands', Severity.NOTE)
        prose = self.inspect('readme.txt', 'Use curl to fetch the file, then start the server.\n')
        self.assertEqual(prose['findings'], [])


class WebPageTests(InspectionTestCase):
    def test_a_plain_saved_page(self):
        report = self.inspect('article.html', '<html><body><p>Hello</p></body></html>')
        self.assertEqual(report['findings'], [])
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)

    def test_a_page_that_builds_and_saves_a_file(self):
        report = self.inspect('invoice.html', Samples.self_saving_page())
        self.assertFinding(report, 'Builds a hidden file and saves it', Severity.DANGER)

    def test_a_sign_in_page_sent_as_a_file(self):
        report = self.inspect('account.html', Samples.sign_in_page())
        self.assertFinding(report, 'Asks for a password', Severity.WARNING)
        self.assertFinding(report, 'Sends what you type to another site', Severity.WARNING)
        self.assertFinding(report, 'numeric internet address', Severity.WARNING)
        self.assertEqual(report['verdict'], InspectionReport.CAUTION)

    def test_a_picture_with_a_script(self):
        plain = self.inspect('logo.svg', '<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>')
        self.assertEqual(plain['findings'], [])
        report = self.inspect('logo.svg', '<svg xmlns="http://www.w3.org/2000/svg" onload="go()"><rect/></svg>')
        self.assertFinding(report, 'picture contains a script', Severity.WARNING)


class PictureTests(InspectionTestCase):
    def test_size_and_stored_notes(self):
        report = self.inspect('chart.png', Samples.png(800, 600, notes=[('Software', 'Test Paint 2')]))
        self.assertReadCleanly(report)
        self.assertEqual(report['findings'], [])
        self.assertEqual(self.value(report, 'Picture size'), '800 × 600 pixels')
        self.assertEqual(self.value(report, 'Software'), 'Test Paint 2')

    def test_camera_details_and_location(self):
        report = self.inspect('trip.jpg', Samples.jpeg(Samples.camera_details()))
        self.assertReadCleanly(report)
        self.assertEqual(self.value(report, 'Picture size'), '640 × 480 pixels')
        self.assertEqual(self.value(report, 'Camera make'), 'TestCam')
        self.assertEqual(self.value(report, 'Camera model'), 'Model 7')
        self.assertEqual(self.value(report, 'Location stored in it'), '12.50000° N, 45.25000° E')
        self.assertFinding(report, 'place where the photo was taken', Severity.NOTE)
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)

    def test_a_file_attached_after_the_picture(self):
        archive = Samples.archive({'inside.txt': 'hidden'})
        for name, data in (('a.png', Samples.png(after=archive)), ('a.jpg', Samples.jpeg(after=archive))):
            with self.subTest(name=name):
                self.assertFinding(self.inspect(name, data), 'attached after the picture: ZIP archive',
                                   Severity.WARNING)

    def test_a_program_hidden_inside_a_picture_is_danger(self):
        report = self.inspect('cat.png', Samples.png(after=Samples.program()))
        self.assertFinding(report, 'A Windows program is hidden inside this PNG picture', Severity.DANGER)
        self.assertEqual(report['verdict'], InspectionReport.DANGER)

    def test_an_enormous_picture(self):
        self.assertFinding(self.inspect('wall.png', Samples.png(60000, 60000)), 'Enormous picture')


class ShortcutTests(InspectionTestCase):
    def test_a_shortcut_to_a_document_program(self):
        report = self.inspect('Notes.lnk', Samples.shortcut(r'C:\Windows\notepad.exe', r'C:\notes.txt'))
        self.assertReadCleanly(report)
        self.assertEqual(self.value(report, 'Runs'), r'C:\Windows\notepad.exe')
        self.assertEqual(self.value(report, 'With the commands'), r'C:\notes.txt')
        self.assertEqual(self.titles(report, Severity.DANGER), [])
        self.assertEqual(report['verdict'], InspectionReport.CAUTION)

    def test_a_shortcut_that_runs_hidden_commands(self):
        report = self.inspect('Invoice.pdf.lnk', Samples.shortcut(
            r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
            '-w hidden -c "' + Samples.fetch_and_run().replace('\r\n', '; ') + '"',
            icon=r'C:\Program Files\Reader\reader.dll', window=7))
        self.assertFinding(report, 'runs hidden commands instead of opening a file', Severity.DANGER)
        self.assertFinding(report, 'name is disguised', Severity.DANGER)
        self.assertFinding(report, 'icon is borrowed', Severity.NOTE)
        self.assertEqual(self.value(report, 'Window'), 'Starts minimised, out of the way')

    def test_internet_shortcuts(self):
        web = self.inspect('Site.url', b'[InternetShortcut]\r\nURL=https://example.invalid/\r\n')
        self.assertFinding(web, 'Opens a web address', Severity.NOTE)
        share = self.inspect('Site.url', b'[InternetShortcut]\r\nURL=file://203.0.113.9/share/a.exe\r\n'
                                         b'IconFile=\\\\203.0.113.9\\share\\i.ico\r\n')
        self.assertFinding(share, 'does not open a normal web page', Severity.DANGER)
        self.assertFinding(share, 'Fetches its icon from another computer', Severity.WARNING)


class PackageTests(InspectionTestCase):
    def package(self, name) -> bytes:
        engine = EngineRegistry().get(Algorithm.AES)
        package, _ = engine.encrypt(b'the content', name, Credentials(aes_key=AesKey.generate()))
        return package.to_bytes()

    def test_a_package_says_what_it_holds_and_that_it_is_unchecked(self):
        report = self.inspect('notes.txt.cshare.txt', self.package('notes.txt'))
        self.assertReadCleanly(report)
        self.assertEqual(report['kind']['key'], 'cshare')
        self.assertEqual(self.value(report, 'File inside (as the package says)'), 'notes.txt')
        self.assertEqual(self.value(report, 'Encryption'), 'AES-256-GCM')
        self.assertRegex(self.value(report, 'Package created'), r'^\d{4}-\d\d-\d\d \d\d:\d\d UTC$')
        self.assertFinding(report, 'encrypted and has not been checked yet', Severity.NOTE)
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)

    def test_a_teaching_cipher_is_named_as_weak(self):
        package, _ = EngineRegistry().get(Algorithm.CAESAR).encrypt(
            b'the content', 'notes.txt',
            Credentials(hmac_key=HmacKey.generate(), settings=ClassicalSettings.random()))
        report = self.inspect('notes.txt.cshare.txt', package.to_bytes())
        self.assertIn('teaching cipher', self.value(report, 'Encryption'))

    def test_a_program_or_a_disguised_name_inside_is_reported(self):
        self.assertFinding(self.inspect('a.cshare', self.package('setup.exe')),
                           'file inside is a program', Severity.WARNING)
        self.assertFinding(self.inspect('a.cshare', self.package('photo.jpg.scr')),
                           'file inside has a disguised name', Severity.DANGER)

    def test_a_damaged_package_and_a_private_key_file(self):
        self.assertFinding(self.inspect('a.cshare', b'{"magic": "CIPHERSHARE", "header": 5}'), 'damaged')
        report = self.inspect('mine.cskey', b'{"magic": "CIPHERSHARE-PRIVATE-KEY"}')
        self.assertFinding(report, 'This is a private key file', Severity.WARNING)


class GeneralTests(InspectionTestCase):
    def test_the_antivirus_test_file_is_recognised(self):
        report = self.inspect('test.com', Samples.antivirus_test_text())
        self.assertFinding(report, 'standard antivirus test file', Severity.DANGER)
        self.assertEqual(report['verdict'], InspectionReport.DANGER)

    def test_dates_are_written_for_people(self):
        for written, shown in (('2026-01-05T09:00:00Z', '2026-01-05 09:00 UTC'),
                               ('2026-01-05T09:00:00+05:00', '2026-01-05 09:00 UTC+05:00'),
                               ('2026-01-05T09:00:00', '2026-01-05 09:00'), ('2026-01-05', '2026-01-05'),
                               ('last week', 'last week'), ('', ''), (None, 'None'), ('T', 'T')):
            with self.subTest(written=written):
                self.assertEqual(InspectionReport.when(written), shown)

    def test_the_report_carries_the_basic_facts(self):
        data = b'hello world\n'
        report = self.inspect('hello.txt', data)
        self.assertEqual(report['size'], len(data))
        self.assertEqual(report['sha256'], 'a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447')
        self.assertEqual(report['kind'], {'key': 'text', 'label': 'text file', 'category': 'text'})
        self.assertEqual(report['verdict'], InspectionReport.CLEAR)
        self.assertIn('does not run', report['opens_as'])
        self.assertLess(report['entropy'], 4)

    def test_unknown_and_empty_content(self):
        self.assertFinding(self.inspect('data.bin', os.urandom(8192)), 'Looks encrypted or compressed')
        self.assertFinding(self.inspect('data.bin', b'\x01\x02\x03' * 400 + b'\x00' * 50), 'Unrecognised kind')
        self.assertFinding(self.inspect('nothing.txt', b''), 'The file is empty')

    def test_text_taken_from_a_file_is_made_safe_to_show(self):
        self.assertEqual(InspectionReport.clean('a\x00b\x1b[31m\u202ec'), 'a b [31m[U+202E]c')
        self.assertEqual(len(InspectionReport.clean('x' * 5000)), InspectionReport.MAX_VALUE_CHARS)

    def test_damaged_and_hostile_files_never_stop_the_inspection(self):
        chooser = random.Random(20261224)
        samples = [('a.exe', Samples.program()), ('a.pdf', Samples.pdf()), ('a.docx', Samples.word_document()),
                   ('a.zip', Samples.archive({'a.txt': 'x'})), ('a.png', Samples.png()),
                   ('a.jpg', Samples.jpeg(Samples.camera_details())),
                   ('a.lnk', Samples.shortcut(r'C:\a.exe', 'x', 'y')),
                   ('a.doc', Samples.compound({'WordDocument': b'x', '\x05SummaryInformation':
                                               Samples.summary({4: 'A'})})),
                   ('a.gif', b'GIF89a' + bytes(30)), ('a.webp', b'RIFF\x10\x00\x00\x00WEBPVP8X' + bytes(30)),
                   ('a.bmp', b'BM' + bytes(40))]
        for name, data in samples:
            for _ in range(60):
                broken = bytearray(data)
                for _ in range(chooser.randint(1, 12)):
                    broken[chooser.randrange(len(broken))] = chooser.randrange(256)
                cut = chooser.randint(1, len(broken)) if chooser.random() < 0.5 else len(broken)
                report = self.inspector.inspect(name, bytes(broken[:cut])).to_dict()
                self.assertIn(report['verdict'], ('danger', 'caution', 'clear'))

    def test_a_failing_inspector_becomes_a_note(self):
        class Broken:
            def handles(self, kind):
                return True

            def inspect(self, data, report):
                raise RuntimeError('boom')

        report = FileInspector([Broken()]).inspect('a.txt', b'words').to_dict()
        self.assertEqual(self.titles(report), ['Part of this file could not be read'])


class DefenderScannerTests(unittest.TestCase):
    CLEAN = 'Scan starting...\nScan finished.\nScanning C:\\t\\file.txt found no threats.\n'
    # Recorded from a real scan of the standard antivirus test file (exit code 2).
    FOUND = ('Scan starting...\nScan finished.\nScanning C:\\t\\file.com found 1 threats.\n\n'
             '<===========================LIST OF DETECTED THREATS==========================>\n'
             '----------------------------- Threat information ------------------------------\n'
             'Threat                  : Virus:DOS/EICAR_Test_File\n'
             'Resources               : 1 total\n'
             '    file                : C:\\t\\file.com\n'
             '-------------------------------------------------------------------------------\n\n')
    FAILED = 'Scan starting...\nCmdTool: Failed with hr = 0x80508023. Check the log for more information\n'

    def scanner(self):
        return DefenderScanner(program=Path(__file__))      # any existing file stands in for the scanner

    def test_reading_the_scanner_s_answers(self):
        scanner = self.scanner()
        self.assertEqual(scanner.read(0, self.CLEAN, True, 0).status, AntivirusResult.CLEAN)
        found = scanner.read(2, self.FOUND, True, 0)
        self.assertTrue(found.found_threat)
        self.assertEqual(found.threats, ['Virus:DOS/EICAR_Test_File'])
        failed = scanner.read(2, self.FAILED, True, 0)
        self.assertEqual(failed.status, AntivirusResult.FAILED)
        self.assertIn('0x80508023', failed.detail)
        removed = scanner.read(2, self.FAILED, False, 0)
        self.assertEqual((removed.status, removed.threats),
                         (AntivirusResult.THREAT, ['removed by real-time protection']))
        self.assertEqual(scanner.read(0, 'something unexpected', True, 0).status, AntivirusResult.FAILED)

    def test_the_file_is_scanned_under_a_neutral_name_and_then_deleted(self):
        seen = {}

        def run(command, **options):
            copy = Path(command[command.index('-File') + 1])
            seen.update(command=command, name=copy.name, content=copy.read_bytes(), folder=copy.parent,
                        options=options)
            return subprocess.CompletedProcess(command, 0, self.CLEAN, '')

        with mock.patch('ciphershare.inspection.defender_scanner.subprocess.run', run):
            result = self.scanner().scan('Private Family Photo.JPG', b'picture bytes')
        self.assertEqual(result.status, AntivirusResult.CLEAN)
        self.assertEqual(result.to_dict()['engine'], 'Microsoft Defender')
        self.assertEqual(seen['name'], 'file.JPG')
        self.assertEqual(seen['content'], b'picture bytes')
        self.assertFalse(seen['folder'].exists())
        self.assertEqual(seen['command'][1:4], ['-Scan', '-ScanType', '3'])
        self.assertIn('-DisableRemediation', seen['command'])
        self.assertEqual(seen['options']['timeout'], DefenderScanner.TIMEOUT_SECONDS)

    def test_an_unusual_ending_is_left_off_the_scanned_copy(self):
        names = []

        def run(command, **options):
            names.append(Path(command[command.index('-File') + 1]).name)
            return subprocess.CompletedProcess(command, 0, self.CLEAN, '')

        with mock.patch('ciphershare.inspection.defender_scanner.subprocess.run', run):
            for name in ('a.b c', 'evil.exe;calc', '..\\..\\x', 'noending', 'x.' + 'y' * 30):
                self.scanner().scan(name, b'x')
        self.assertEqual(names, ['file', 'file', 'file', 'file', 'file'])

    def test_a_detection_a_timeout_and_a_blocked_write(self):
        def found(command, **options):
            return subprocess.CompletedProcess(command, 2, self.FOUND, '')

        def slow(command, **options):
            raise subprocess.TimeoutExpired(command, 1)

        with mock.patch('ciphershare.inspection.defender_scanner.subprocess.run', found):
            self.assertTrue(self.scanner().scan('a.exe', b'x').found_threat)
        with mock.patch('ciphershare.inspection.defender_scanner.subprocess.run', slow):
            self.assertEqual(self.scanner().scan('a.exe', b'x').status, AntivirusResult.FAILED)
        blocked = OSError('blocked')
        blocked.winerror = 225
        with mock.patch('pathlib.Path.write_bytes', side_effect=blocked):
            result = self.scanner().scan('a.exe', b'x')
        self.assertEqual((result.status, result.threats),
                         (AntivirusResult.THREAT, ['blocked by real-time protection']))

    def test_switched_off_or_missing(self):
        off = DefenderScanner(program=Path(__file__), enabled=False)
        self.assertFalse(off.available)
        self.assertEqual(off.scan('a.txt', b'x').status, AntivirusResult.UNAVAILABLE)
        missing = DefenderScanner(program=Path(__file__).with_name('no-such-scanner.exe'))
        self.assertFalse(missing.available)
        self.assertEqual(missing.scan('a.txt', b'x').status, AntivirusResult.UNAVAILABLE)

    @unittest.skipUnless(DefenderScanner().available, 'Microsoft Defender is not on this computer')
    def test_a_real_scan_of_a_harmless_file(self):
        result = DefenderScanner().scan('note.txt', b'A harmless line of text.\n')
        self.assertEqual(result.status, AntivirusResult.CLEAN, result.detail)
        self.assertEqual(result.threats, [])

    @unittest.skipUnless(os.environ.get('CIPHERSHARE_REAL_DETECTION_TEST') == '1' and DefenderScanner().available,
                         'set CIPHERSHARE_REAL_DETECTION_TEST=1 to hand Microsoft Defender its test file')
    def test_a_real_detection_of_the_antivirus_test_file(self):
        # Off unless asked for: on some computers real-time protection shows a warning for this file.
        result = DefenderScanner().scan('test.com', Samples.antivirus_test_text())
        self.assertTrue(result.found_threat, result.to_dict())
        self.assertTrue(result.threats)


if __name__ == '__main__':
    unittest.main()
