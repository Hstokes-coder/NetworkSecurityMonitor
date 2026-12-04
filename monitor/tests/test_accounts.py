"""Self-service account requests, administrator approval, and privilege-escalation defences."""

from django.core.cache import cache

from monitor import accounts
from monitor.models import AccountRequest

from .helpers import *  # noqa: F401,F403 - shared imports, constants and factories

STRONG_PW = 'Correct-Horse-Battery-42'


def registration(**overrides):
    data = {'username': 'new.analyst', 'email': 'new.analyst@example.edu', 'first_name': 'Ada', 'last_name': 'Byron',
            'password1': STRONG_PW, 'password2': STRONG_PW, 'reason': 'INF601 team member', 'authorized': 'on'}
    data.update(overrides)
    return data


class RegistrationTestCase(TestCase):
    url = reverse('register')

    def setUp(self):
        cache.clear()

    def register(self, ip='192.0.2.50', **overrides):
        return self.client.post(self.url, registration(**overrides), REMOTE_ADDR=ip)


class RegistrationTests(RegistrationTestCase):
    def test_page_is_public_and_linked_from_login(self):
        self.assertContains(self.client.get(self.url), 'Request an account')
        self.assertContains(self.client.get(reverse('login')), f'href="{self.url}"')

    def test_valid_request_creates_inactive_roleless_user_and_pending_request(self):
        response = self.register()
        self.assertRedirects(response, reverse('register_done'))
        user = get_user_model().objects.get(username='new.analyst')
        self.assertFalse(user.is_active or user.is_staff or user.is_superuser)
        self.assertFalse(user.groups.exists() or user.user_permissions.exists())
        self.assertTrue(user.check_password(STRONG_PW))
        req = user.account_request
        self.assertEqual((req.status, req.reason, req.requester_ip), ('pending', 'INF601 team member', '192.0.2.50'))

    def test_escalation_fields_in_post_are_ignored(self):
        self.register(is_staff='on', is_superuser='on', is_active='on', groups=Group.objects.get(name=LEAD_ANALYST).pk,
                      role=LEAD_ANALYST, user_permissions='1', status='approved')
        user = get_user_model().objects.get(username='new.analyst')
        self.assertFalse(user.is_active or user.is_staff or user.is_superuser)
        self.assertFalse(user.groups.exists() or user.user_permissions.exists())
        self.assertEqual(user.account_request.status, 'pending')

    def test_password_validation(self):
        cases = {
            'too short': ('Sh0rt-pw!', 'at least 12 characters'),
            'common': ('password1234', 'too common'),
            'numeric': ('840294710583', 'entirely numeric'),
            'similar to username': ('new.analyst.2026', 'too similar'),
        }
        for label, (pw, message) in cases.items():
            with self.subTest(label):
                response = self.register(password1=pw, password2=pw)
                self.assertContains(response, message, status_code=400)
        self.assertContains(self.register(password2='Different-Password-99'), 'didn’t match', status_code=400)
        self.assertFalse(get_user_model().objects.filter(username='new.analyst').exists())

    def test_reserved_and_duplicate_usernames_case_insensitive(self):
        make_user('existing')
        for name in ['admin', 'ADMINISTRATOR', 'mcp-agent', 'MCP-Agent', 'root', 'Existing']:
            with self.subTest(name):
                response = self.register(username=name, email=f'{name.lower()}@example.edu')
                self.assertEqual(response.status_code, 400)
        self.assertEqual(AccountRequest.objects.count(), 0)

    def test_duplicate_email_case_insensitive(self):
        make_user('someone', email='Taken@Example.edu')
        self.assertContains(self.register(email='taken@example.EDU'), 'already uses this email', status_code=400)

    def test_authorization_checkbox_required(self):
        data = registration(); data.pop('authorized')
        response = self.client.post(self.url, data, REMOTE_ADDR='192.0.2.50')
        self.assertContains(response, 'This confirmation is required', status_code=400)

    def test_honeypot_discards_bot_submission_silently(self):
        response = self.register(website='http://spam.example')
        self.assertRedirects(response, reverse('register_done'))
        self.assertFalse(get_user_model().objects.filter(username='new.analyst').exists())

    def test_signed_in_user_redirected_away(self):
        self.client.force_login(make_user('viewer', VIEWER))
        self.assertRedirects(self.client.get(self.url), reverse('monitor:dashboard'))

    def test_csrf_enforced(self):
        response = Client(enforce_csrf_checks=True).post(self.url, registration())
        self.assertEqual(response.status_code, 403)
        self.assertEqual(AccountRequest.objects.count(), 0)


class RegistrationRateLimitTests(RegistrationTestCase):
    @override_settings(REGISTRATION_MAX_ACCOUNTS_PER_DAY=2)
    def test_account_requests_per_ip_per_day(self):
        for i in range(2):
            self.assertEqual(self.register(username=f'user{i}', email=f'user{i}@example.edu').status_code, 302)
        response = self.register(username='user9', email='user9@example.edu')
        self.assertContains(response, 'Too many account requests', status_code=429)
        # A different network is unaffected.
        self.assertEqual(self.register(ip='198.51.100.8', username='user9', email='user9@example.edu').status_code, 302)
        self.assertEqual(AccountRequest.objects.count(), 3)

    @override_settings(REGISTRATION_MAX_ATTEMPTS_PER_HOUR=3)
    def test_attempts_per_ip_per_hour_include_invalid_submissions(self):
        for _ in range(3):
            self.assertEqual(self.register(password2='mismatch-password-x').status_code, 400)
        self.assertEqual(self.register().status_code, 429)  # even a valid one is refused now
        self.assertEqual(AccountRequest.objects.count(), 0)

    @override_settings(REGISTRATION_MAX_PENDING=1)
    def test_site_wide_pending_cap(self):
        self.register(username='first', email='first@example.edu')
        response = self.register(ip='198.51.100.9', username='second', email='second@example.edu')
        self.assertContains(response, 'temporarily closed', status_code=400)
        self.assertEqual(AccountRequest.objects.count(), 1)


class PendingLoginTests(RegistrationTestCase):
    def setUp(self):
        super().setUp()
        self.register()

    def login(self, password=STRONG_PW):
        return self.client.post(reverse('login'), {'username': 'new.analyst', 'password': password},
                                REMOTE_ADDR='192.0.2.50')

    def test_pending_user_told_awaiting_approval_and_not_logged_in(self):
        self.assertContains(self.login(), 'awaiting administrator approval')
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_wrong_password_gets_generic_error_not_status(self):
        response = self.login('Wrong-Password-123')
        self.assertContains(response, 'Please enter a correct username and password')
        self.assertNotContains(response, 'awaiting')

    def test_rejected_user_told_not_approved(self):
        req = AccountRequest.objects.get()
        accounts.reject(req.pk, reviewer=make_user('admin1', is_superuser=True), note='Unknown applicant')
        self.assertContains(self.login(), 'was not approved')
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_approved_user_can_sign_in_and_use_role(self):
        req = AccountRequest.objects.get()
        accounts.approve(req.pk, reviewer=make_user('admin1', is_superuser=True), role=VIEWER)
        self.assertRedirects(self.login(), reverse('monitor:dashboard'))
        self.assertEqual(self.client.get(reverse('monitor:findings')).status_code, 200)
        self.assertEqual(self.client.get(reverse('monitor:upload_logs')).status_code, 403)  # Viewer can't upload


class ApprovalTests(RegistrationTestCase):
    def setUp(self):
        super().setUp()
        self.register()
        self.req = AccountRequest.objects.get()
        self.admin = make_user('admin1', is_superuser=True, is_staff=True)
        self.page = reverse('monitor:account_requests')
        self.decide = reverse('monitor:account_request_decide', args=[self.req.pk])

    def post_decision(self, user, **data):
        self.client.force_login(user)
        return self.client.post(self.decide, data)

    def test_only_administrators_can_review(self):
        self.assertEqual(self.client.get(self.page).status_code, 302)  # anonymous → login
        for role in [VIEWER, ANALYST, LEAD_ANALYST]:
            with self.subTest(role=role):
                user = make_user(f'u-{role}', role)
                self.client.force_login(user)
                self.assertEqual(self.client.get(self.page).status_code, 403)
                self.assertEqual(self.client.post(self.decide, {'decision': 'approve', 'role': ANALYST}).status_code, 403)
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, 'pending')

    def test_no_role_group_holds_the_approval_permission(self):
        for group in Group.objects.all():
            self.assertFalse(group.permissions.filter(codename='approve_accountrequest').exists(), group.name)

    def test_admin_sees_pending_request_and_nav_badge(self):
        self.client.force_login(self.admin)
        response = self.client.get(self.page)
        self.assertContains(response, 'new.analyst')
        self.assertContains(response, 'INF601 team member')
        self.assertContains(self.client.get(reverse('monitor:dashboard')), 'class="nav-badge"')

    def test_approve_as_analyst(self):
        response = self.post_decision(self.admin, decision='approve', role=ANALYST, note='Course team')
        self.assertRedirects(response, self.page)
        user = get_user_model().objects.get(username='new.analyst')
        self.assertTrue(user.is_active)
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertEqual(list(user.groups.values_list('name', flat=True)), [ANALYST])
        self.req.refresh_from_db()
        self.assertEqual((self.req.status, self.req.assigned_role, self.req.reviewed_by, self.req.review_note),
                         ('approved', ANALYST, self.admin, 'Course team'))
        self.assertIsNotNone(self.req.reviewed_at)

    def test_privileged_roles_cannot_be_assigned(self):
        for role in [LEAD_ANALYST, 'Administrator', 'superuser', '']:
            with self.subTest(role=role):
                self.post_decision(self.admin, decision='approve', role=role)
        user = get_user_model().objects.get(username='new.analyst')
        self.assertFalse(user.is_active)
        self.assertFalse(user.groups.exists())
        with self.assertRaises(accounts.AccountRequestError):
            accounts.approve(self.req.pk, reviewer=self.admin, role=LEAD_ANALYST)

    def test_approval_strips_any_privileges_added_while_pending(self):
        user = self.req.user
        user.is_staff = user.is_superuser = True
        user.save()
        user.user_permissions.add(Permission.objects.get(codename='confirm_attack'))
        user.groups.add(Group.objects.get(name=LEAD_ANALYST))
        accounts.approve(self.req.pk, reviewer=self.admin, role=VIEWER)
        user.refresh_from_db()
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertFalse(user.user_permissions.exists())
        self.assertEqual(list(user.groups.values_list('name', flat=True)), [VIEWER])

    def test_reject_requires_note_and_keeps_account_inactive(self):
        self.post_decision(self.admin, decision='reject', note='')
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, 'pending')
        self.post_decision(self.admin, decision='reject', note='Not a course member')
        self.req.refresh_from_db()
        self.assertEqual((self.req.status, self.req.review_note), ('rejected', 'Not a course member'))
        self.assertFalse(self.req.user.is_active)

    def test_decided_requests_cannot_be_changed(self):
        self.post_decision(self.admin, decision='reject', note='No')
        response = self.post_decision(self.admin, decision='approve', role=ANALYST)
        self.assertRedirects(response, self.page)
        self.assertFalse(get_user_model().objects.get(username='new.analyst').is_active)
        with self.assertRaisesMessage(accounts.AccountRequestError, 'already rejected'):
            accounts.approve(self.req.pk, reviewer=self.admin, role=ANALYST)

    def test_existing_accounts_cannot_be_targeted(self):
        # Users created by an administrator have no AccountRequest, so there is no ID to approve them through.
        make_user('regular', VIEWER)
        with self.assertRaisesMessage(accounts.AccountRequestError, 'not found'):
            accounts.approve(999999, reviewer=self.admin, role=ANALYST)

    def test_decision_endpoint_rejects_get(self):
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(self.decide).status_code, 405)

    def test_django_admin_is_read_only_for_requests(self):
        self.client.force_login(self.admin)
        change = reverse('admin:monitor_accountrequest_change', args=[self.req.pk])
        self.client.post(change, {'status': 'approved', 'assigned_role': LEAD_ANALYST})
        self.req.refresh_from_db()
        self.assertEqual(self.req.status, 'pending')
        self.assertEqual(self.client.get(reverse('admin:monitor_accountrequest_add')).status_code, 403)
