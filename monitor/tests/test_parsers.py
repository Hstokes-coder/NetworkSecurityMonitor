"""CSV parsing and file-level validation."""

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories


class ParserTests(TestCase):
    def test_valid_file_imports_all_rows(self):
        upload = import_log_csv(csv_file(GOOD_ROW * 3))
        self.assertEqual(upload.status, LogUpload.Status.PROCESSED)
        self.assertEqual((upload.total_rows, upload.imported_rows, upload.rejected_rows), (3, 3, 0))
        event = upload.events.first()
        self.assertEqual((event.src_ip, event.dst_port, event.protocol, event.action), (LAB_SRC, 443, 'TCP', 'ALLOW'))
        self.assertEqual(event.timestamp.utcoffset().total_seconds(), 0)

    def test_sample_lab_files_import(self):
        sample_dir = BASE_DIR / 'sample_data'
        good = import_log_csv(SimpleUploadedFile('lab_network_logs.csv', (sample_dir / 'lab_network_logs.csv').read_bytes()))
        self.assertEqual(good.status, LogUpload.Status.PROCESSED)
        self.assertGreater(good.imported_rows, 300)
        bad = import_log_csv(SimpleUploadedFile('errors.csv', (sample_dir / 'lab_network_logs_with_errors.csv').read_bytes()))
        self.assertEqual(bad.status, LogUpload.Status.PARTIAL)
        self.assertEqual((bad.imported_rows, bad.rejected_rows), (2, 5))

    def test_invalid_rows_reported_with_line_numbers(self):
        body = (GOOD_ROW
                + '2026-12-01T09:00:00Z,10.0.0.999,1,192.0.2.20,443,TCP,ALLOW,1\n'
                + 'not-a-date,203.0.113.10,1,192.0.2.20,443,TCP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,70000,TCP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,²,TCP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,443,SCTP,ALLOW,1\n'
                + '2026-12-01T09:00:00Z,203.0.113.10,1,192.0.2.20,443,TCP,ALLOW,99999999999999999999\n')
        upload = import_log_csv(csv_file(body))
        self.assertEqual(upload.status, LogUpload.Status.PARTIAL)
        self.assertEqual((upload.imported_rows, upload.rejected_rows), (1, 6))
        self.assertTrue(upload.errors[0].startswith('Line 3: invalid src_ip'))
        self.assertIn('Line 4: invalid timestamp', upload.errors[1])
        self.assertIn('dst_port must be', upload.errors[2])

    def test_all_rows_invalid_marks_failed(self):
        upload = import_log_csv(csv_file('bad,bad,1,bad,1,TCP,ALLOW,1\n'))
        self.assertEqual(upload.status, LogUpload.Status.FAILED)
        self.assertEqual(upload.events.count(), 0)

    def test_aliases_optional_fields_and_case_insensitive_header(self):
        header = 'Timestamp, SRC_IP ,dst_ip,dst_port,Protocol,Action\n'
        upload = import_log_csv(csv_file('2026-12-01 09:00:00,203.0.113.10,192.0.2.20,53,udp,accept\n', header=header))
        event = upload.events.get()
        self.assertEqual((event.protocol, event.action, event.src_port, event.bytes_sent), ('UDP', 'ALLOW', None, 0))
        self.assertEqual(event.timestamp.utcoffset().total_seconds(), 0)  # naive → UTC

    def test_utf8_bom_and_blank_lines_tolerated(self):
        data = ('﻿' + HEADER + GOOD_ROW + '\n,,,,,,,\n').encode('utf-8')
        upload = import_log_csv(SimpleUploadedFile('excel.csv', data))
        self.assertEqual(upload.total_rows, 1)

    def test_file_level_rejections(self):
        cases = {
            'wrong extension': (csv_file(GOOD_ROW, name='lab.xlsx'), 'Only .csv'),
            'missing columns': (csv_file('x,y\n', header='timestamp,src_ip\n'), 'Missing required column(s): dst_ip'),
            'empty file': (SimpleUploadedFile('e.csv', b''), 'empty'),
            'header only': (csv_file(''), 'no data rows'),
            'not utf-8': (SimpleUploadedFile('l.csv', HEADER.encode() + b'\xff\xfe\x00bad'), 'UTF-8'),
            'binary': (SimpleUploadedFile('l.csv', HEADER.encode() + b'\x00\x01'), 'binary'),
        }
        for label, (upload_file, message) in cases.items():
            with self.subTest(label):
                with self.assertRaisesMessage(LogImportError, message):
                    import_log_csv(upload_file)
        self.assertEqual(LogUpload.objects.count(), 0)

    @override_settings(MAX_LOG_UPLOAD_SIZE=100)
    def test_oversized_file_rejected(self):
        with self.assertRaisesMessage(LogImportError, 'too large'):
            import_log_csv(csv_file(GOOD_ROW * 5))

    def test_duplicate_file_rejected(self):
        import_log_csv(csv_file(GOOD_ROW, name='first.csv'))
        with self.assertRaisesMessage(LogImportError, 'already imported as "first.csv"'):
            import_log_csv(csv_file(GOOD_ROW, name='renamed.csv'))

    def test_path_components_stripped_from_filename(self):
        upload = import_log_csv(csv_file(GOOD_ROW, name='../../etc/lab.csv'))
        self.assertEqual(upload.original_filename, 'lab.csv')

    def test_error_list_is_capped(self):
        result = parse_csv_text(HEADER + 'bad,row,1,x,1,TCP,ALLOW,1\n' * 80)
        self.assertEqual(len(result.errors), 80)
        upload = import_log_csv(csv_file('bad,row,1,x,1,TCP,ALLOW,1\n' * 80))
        self.assertEqual(len(upload.errors), LogUpload.MAX_STORED_ERRORS)
        self.assertEqual(upload.rejected_rows, 80)
