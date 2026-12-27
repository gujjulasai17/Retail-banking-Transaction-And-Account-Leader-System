from unittest.mock import patch

from django.http import HttpResponse
from django.test import RequestFactory, SimpleTestCase

from . import views


class TestSession(dict):

    def cycle_key(self):
        pass


class LoginViewTests(SimpleTestCase):

    def setUp(self):
        self.factory = RequestFactory()

    def test_login_page_offers_customer_banker_and_admin_roles(self):
        response = self.client.get('/login/')

        self.assertContains(response, 'value="customer"')
        self.assertContains(response, 'value="bank"')
        self.assertContains(response, 'value="admin"')

    def make_request(self, role):
        request = self.factory.post('/login/', {
            'email': 'user@example.com',
            'password': 'password',
            'role': role,
        })
        request.session = TestSession()
        return request

    def make_user(self, role):
        return type('User', (), {
            'user_id': 1,
            'full_name': 'Test User',
            'password_hash': 'hashed-password',
            'status': 'active',
            'role': role,
        })()

    def test_login_redirects_to_dashboard_for_selected_role(self):
        request = self.make_request('bank')
        user = self.make_user('bank')

        with (
            patch.object(views.Login.objects, 'filter') as filter_users,
            patch.object(views.bcrypt, 'checkpw', return_value=True),
        ):
            filter_users.return_value.first.return_value = user
            response = views.login_view(request)

        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.url, '/bank/dashboard/')
        self.assertEqual(request.session['user_role'], 'bank')

    def test_login_rejects_account_with_different_selected_role(self):
        request = self.make_request('bank')
        request._messages = []
        user = self.make_user('customer')

        with (
            patch.object(views.Login.objects, 'filter') as filter_users,
            patch.object(views.bcrypt, 'checkpw', return_value=True),
            patch.object(views.messages, 'error'),
            patch.object(views, 'render', return_value=HttpResponse()),
        ):
            filter_users.return_value.first.return_value = user
            response = views.login_view(request)

        self.assertEqual(response.status_code, 200)
        self.assertNotIn('user_id', request.session)
