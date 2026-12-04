"""Authentication, authorization (roles), uploads through the web form, and finding updates."""

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories

PROTECTED_GET = ['dashboard', 'logs', 'upload_logs', 'findings', 'ip_reputation', 'reports']


class AuthenticationTests(TestCase):
    def setUp(self):
        self.user = make_user('analyst', ANALYST)

    def test_anonymous_users_redirected_to_login(self):
        finding = Finding.objects.create(title='t', description='')
        urls = [reverse(f'monitor:{n}') for n in PROTECTED_GET]
        urls.append(reverse('monitor:finding_detail', args=[finding.pk]))
        for url in urls:
            with self.subTest(url=url):
                response = self.client.get(url)
                self.assertRedirects(response, f"{reverse('login')}?next={url}", fetch_redirect_response=False)

    def test_anonymous_post_cannot_change_finding_or_upload(self):
        finding = Finding.objects.create(title='t', description='')
        self.client.post(reverse('monitor:finding_update_status', args=[finding.pk]),
                         {'status': 'resolved', 'note': 'x'})
        self.client.post(reverse('monitor:upload_logs'), {'file': csv_file(GOOD_ROW), 'authorized': 'on'})
        finding.refresh_from_db()
        self.assertEqual(finding.status, 'open')
        self.assertEqual(LogUpload.objects.count(), 0)

    def test_login_page_is_public_and_themed(self):
        response = self.client.get(reverse('login'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Authorized personnel only')

    def test_valid_login_redirects_to_dashboard(self):
        response = self.client.post(reverse('login'), {'username': 'analyst', 'password': TEST_PASSWORD})
        self.assertRedirects(response, reverse('monitor:dashboard'))

    def test_invalid_login_rejected(self):
        response = self.client.post(reverse('login'), {'username': 'analyst', 'password': 'wrong-password'})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'Please enter a correct username and password')
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_inactive_user_cannot_log_in(self):
        make_user('disabled', ANALYST, is_active=False)
        self.client.post(reverse('login'), {'username': 'disabled', 'password': TEST_PASSWORD})
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_login_ignores_external_next_redirect(self):
        response = self.client.post(reverse('login') + '?next=https://evil.example.com/',
                                    {'username': 'analyst', 'password': TEST_PASSWORD,
                                     'next': 'https://evil.example.com/'})
        self.assertRedirects(response, reverse('monitor:dashboard'))

    def test_logout_requires_post_and_ends_session(self):
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse('logout')).status_code, 405)
        response = self.client.post(reverse('logout'))
        self.assertRedirects(response, reverse('login'))
        self.assertNotIn('_auth_user_id', self.client.session)
        self.assertEqual(self.client.get(reverse('monitor:dashboard')).status_code, 302)

    def test_csrf_enforced_on_state_changes(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        finding = Finding.objects.create(title='t', description='')
        response = client.post(reverse('monitor:finding_update_status', args=[finding.pk]),
                               {'status': 'resolved', 'note': 'no token'})
        self.assertEqual(response.status_code, 403)
        finding.refresh_from_db()
        self.assertEqual(finding.status, 'open')

    def test_session_cookie_settings(self):
        self.assertTrue(settings.SESSION_COOKIE_HTTPONLY)
        self.assertTrue(settings.SESSION_EXPIRE_AT_BROWSER_CLOSE)
        self.assertLessEqual(settings.SESSION_COOKIE_AGE, 8 * 60 * 60)


class RolePermissionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.finding = Finding.objects.create(title='t', description='')

    def status_code(self, user, name, *args, method='get', data=None):
        self.client.force_login(user)
        url = reverse(f'monitor:{name}', args=args)
        return getattr(self.client, method)(url, data or {}).status_code

    def test_roles_have_expected_permissions(self):
        perms = {g.name: set(g.permissions.values_list('codename', flat=True)) for g in Group.objects.all()}
        self.assertNotIn('add_logupload', perms[VIEWER])
        self.assertNotIn('change_finding', perms[VIEWER])
        self.assertIn('add_logupload', perms[ANALYST])
        self.assertIn('change_finding', perms[ANALYST])
        self.assertNotIn('confirm_attack', perms[ANALYST])
        self.assertIn('confirm_attack', perms[LEAD_ANALYST])
        self.assertTrue(all('delete_' not in p for role in perms.values() for p in role))

    def test_user_without_role_is_forbidden(self):
        user = make_user('norole')
        for name in ['dashboard', 'logs', 'findings', 'upload_logs']:
            with self.subTest(page=name):
                self.assertEqual(self.status_code(user, name), 403)
        self.assertEqual(self.status_code(user, 'finding_detail', self.finding.pk), 403)
        response = self.client.get(reverse('monitor:findings'))
        self.assertContains(response, 'Ask an administrator', status_code=403)

    def test_viewer_can_read_but_not_change(self):
        viewer = make_user('viewer', VIEWER)
        self.assertEqual(self.status_code(viewer, 'findings'), 200)
        self.assertEqual(self.status_code(viewer, 'logs'), 200)
        self.assertEqual(self.status_code(viewer, 'upload_logs'), 403)
        self.assertEqual(self.status_code(viewer, 'finding_update_status', self.finding.pk, method='post',
                                          data={'status': 'resolved', 'note': 'x'}), 403)
        self.assertEqual(self.status_code(viewer, 'finding_update_verdict', self.finding.pk, method='post',
                                          data={'verdict': 'confirmed', 'note': 'x'}), 403)
        self.finding.refresh_from_db()
        self.assertEqual((self.finding.status, self.finding.verdict), ('open', 'suspected'))

    def test_analyst_cannot_confirm_attack(self):
        analyst = make_user('analyst', ANALYST)
        self.assertEqual(self.status_code(analyst, 'finding_update_verdict', self.finding.pk, method='post',
                                          data={'verdict': 'confirmed', 'note': 'x'}), 403)

    def test_evidence_hidden_without_event_permission(self):
        user = make_user('limited')
        user.user_permissions.add(Permission.objects.get(codename='view_finding'))
        self.client.force_login(user)
        response = self.client.get(reverse('monitor:finding_detail', args=[self.finding.pk]))
        self.assertContains(response, "don't have permission to view raw network events")

    def test_update_endpoints_reject_get(self):
        lead = make_user('lead', LEAD_ANALYST)
        self.assertEqual(self.status_code(lead, 'finding_update_status', self.finding.pk), 405)
        self.assertEqual(self.status_code(lead, 'finding_update_verdict', self.finding.pk), 405)


class UploadFormTests(TestCase):
    def setUp(self):
        self.analyst = make_user('analyst', ANALYST)
        self.client.force_login(self.analyst)
        self.url = reverse('monitor:upload_logs')

    def post(self, upload_file, authorized=True):
        data = {'file': upload_file}
        if authorized:
            data['authorized'] = 'on'
        return self.client.post(self.url, data)

    def test_valid_upload_parses_detects_and_records_uploader(self):
        response = self.post(sample_file(), )
        self.assertRedirects(response, reverse('monitor:logs'))
        upload = LogUpload.objects.get()
        self.assertEqual(upload.uploaded_by, self.analyst)
        self.assertEqual(upload.findings.count(), 5)
        messages_shown = [str(m) for m in response.wsgi_request._messages]
        self.assertIn('5 new findings', messages_shown[0])

    def test_partial_upload_warns_about_rejected_rows(self):
        response = self.post(sample_file('lab_network_logs_with_errors.csv'), )
        self.assertEqual(response.status_code, 302)
        page = self.client.get(reverse('monitor:logs'))
        self.assertContains(page, '5 row(s) were rejected')
        self.assertContains(page, 'Line 3: invalid src_ip')

    def assert_rejected(self, response, message):
        self.assertEqual(response.status_code, 400)
        self.assertContains(response, message, status_code=400)
        self.assertEqual(LogUpload.objects.count(), 0)

    def test_wrong_extension_rejected(self):
        self.assert_rejected(self.post(csv_file(GOOD_ROW, name='lab.exe')), 'Only .csv files are accepted')

    def test_missing_file_rejected(self):
        self.assert_rejected(self.client.post(self.url, {'authorized': 'on'}), 'This field is required')

    def test_empty_file_rejected(self):
        self.assert_rejected(self.post(SimpleUploadedFile('e.csv', b'')), 'The submitted file is empty')

    def test_missing_columns_rejected(self):
        self.assert_rejected(self.post(csv_file('a,b\n', header='timestamp,src_ip\n')), 'Missing required column')

    def test_binary_content_rejected(self):
        self.assert_rejected(self.post(SimpleUploadedFile('l.csv', b'\x89PNG\r\n\x1a\n\x00\x00')), 'UTF-8')

    def test_authorization_confirmation_required(self):
        self.assert_rejected(self.post(csv_file(GOOD_ROW), authorized=False), 'This confirmation is required')

    @override_settings(MAX_LOG_UPLOAD_SIZE=200)
    def test_oversized_file_stopped_while_streaming(self):
        response = self.post(csv_file(GOOD_ROW * 20))  # ~1.6 KB > 200 bytes
        self.assert_rejected(response, 'File is too large')
        self.assertTrue(response.wsgi_request.upload_too_large)

    def test_duplicate_upload_rejected(self):
        self.post(csv_file(GOOD_ROW, name='first.csv'))
        response = self.post(csv_file(GOOD_ROW, name='again.csv'))
        self.assertContains(response, 'already imported', status_code=400)
        self.assertEqual(LogUpload.objects.count(), 1)

    def test_uploaded_content_is_html_escaped(self):
        # A malicious value lands in the row error and must render as text, not HTML.
        self.post(csv_file('2026-12-01T09:00:00Z,<script>alert(1)</script>,1,192.0.2.20,443,TCP,ALLOW,1\n'))
        response = self.client.get(reverse('monitor:logs'))
        self.assertNotContains(response, '<script>alert(1)</script>')
        self.assertContains(response, '&lt;script&gt;')


class FindingUpdateTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.analyst = make_user('analyst', ANALYST)
        cls.lead = make_user('lead', LEAD_ANALYST)

    def setUp(self):
        self.finding = Finding.objects.create(title='Possible port scan', description='', source_ip=SCANNER)

    def post_status(self, user, status, note='Reviewed linked events'):
        self.client.force_login(user)
        return self.client.post(reverse('monitor:finding_update_status', args=[self.finding.pk]),
                                {'status': status, 'note': note})

    def post_verdict(self, user, verdict, note='Matches known attacker infrastructure'):
        self.client.force_login(user)
        return self.client.post(reverse('monitor:finding_update_verdict', args=[self.finding.pk]),
                                {'verdict': verdict, 'note': note})

    def test_analyst_changes_status_with_audit_record(self):
        response = self.post_status(self.analyst, 'investigating', 'Checking firewall rules')
        self.assertRedirects(response, reverse('monitor:finding_detail', args=[self.finding.pk]))
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, 'investigating')
        change = self.finding.status_history.get()
        self.assertEqual((change.changed_by, change.old_status, change.new_status, change.note),
                         (self.analyst, 'open', 'investigating', 'Checking firewall rules'))
        self.assertIsNotNone(change.changed_at)
        page = self.client.get(reverse('monitor:finding_detail', args=[self.finding.pk]))
        self.assertContains(page, 'Checking firewall rules')
        self.assertContains(page, 'Open → Investigating')

    def test_explanation_required(self):
        response = self.post_status(self.analyst, 'resolved', note='')
        self.assertContains(response, 'An explanation is required', status_code=400)
        self.assertEqual(self.finding.status_history.count(), 0)

    def test_invalid_status_rejected(self):
        response = self.post_status(self.analyst, 'deleted')
        self.assertEqual(response.status_code, 400)
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, 'open')

    def test_unchanged_status_rejected(self):
        response = self.post_status(self.analyst, 'open')
        self.assertContains(response, 'already has this status', status_code=400)

    def test_analyst_marks_false_positive(self):
        self.post_status(self.analyst, 'false_positive', 'Authorized vulnerability scan')
        self.finding.refresh_from_db()
        self.assertEqual(self.finding.status, 'false_positive')
        self.assertIsNotNone(self.finding.resolved_at)

    def test_lead_confirms_attack_with_audit_record(self):
        response = self.post_verdict(self.lead, 'confirmed')
        self.assertEqual(response.status_code, 302)
        self.finding.refresh_from_db()
        self.assertTrue(self.finding.is_confirmed)
        change = self.finding.status_history.get()
        self.assertEqual((change.changed_by, change.old_verdict, change.new_verdict),
                         (self.lead, 'suspected', 'confirmed'))
        page = self.client.get(reverse('monitor:finding_detail', args=[self.finding.pk]))
        self.assertContains(page, 'Confirmed attack.')
        self.assertContains(page, 'Withdraw confirmation')

    def test_false_positive_withdraws_confirmation_in_ui(self):
        self.post_verdict(self.lead, 'confirmed')
        self.post_status(self.lead, 'false_positive', 'Turned out to be our own scanner')
        self.finding.refresh_from_db()
        self.assertEqual((self.finding.status, self.finding.verdict), ('false_positive', 'suspected'))

    def test_cannot_confirm_false_positive(self):
        self.post_status(self.lead, 'false_positive')
        response = self.post_verdict(self.lead, 'confirmed')
        self.assertContains(response, 'cannot be confirmed', status_code=400)

    def test_lead_can_withdraw_confirmation(self):
        self.post_verdict(self.lead, 'confirmed')
        self.post_verdict(self.lead, 'suspected', 'New evidence points to a misconfiguration')
        self.finding.refresh_from_db()
        self.assertFalse(self.finding.is_confirmed)
        self.assertEqual(self.finding.status_history.count(), 2)
