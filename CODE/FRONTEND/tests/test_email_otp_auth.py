"""Automated end-to-end tests for AEGIS-IoT 4-step Email OTP registration & login."""

import os
import re
import sys
import unittest
from datetime import datetime, timedelta
from unittest.mock import patch

FRONTEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if FRONTEND_DIR not in sys.path:
    sys.path.insert(0, FRONTEND_DIR)

import app as aegis_app


class FakeSMTP:
    """In-memory SMTP stub capturing MIME emails sent via smtplib.SMTP."""

    sent_messages = []
    fail_send = False

    def __init__(self, host, port, timeout=12):
        self.host = host
        self.port = port
        self.timeout = timeout

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def ehlo(self):
        return (250, b'ok')

    def starttls(self):
        return (220, b'ready')

    def login(self, user, password):
        return (235, b'ok')

    def send_message(self, msg):
        if FakeSMTP.fail_send:
            raise aegis_app.smtplib.SMTPException('Simulated SMTP error')
        FakeSMTP.sent_messages.append({
            'subject': msg['Subject'],
            'to': msg['To'],
            'html': msg.get_body(preferencelist=('html',)).get_content(),
        })


class TestAegisFourStepOtpAuth(unittest.TestCase):
    """Verify 4-step OTP registration, password creation, login, and existing features."""

    RAW_EMAIL = '  Aegis.Workflow.Test@Gmail.COM  '
    NORM_EMAIL = 'aegis.workflow.test@gmail.com'
    ALT_UNVERIFIED = 'aegis.unverified.test@gmail.com'
    VALID_PWD = 'StrongPass#2026'

    def setUp(self):
        FakeSMTP.sent_messages.clear()
        FakeSMTP.fail_send = False
        with aegis_app._RATE_LIMIT_LOCK:
            aegis_app._RATE_LIMIT_BUCKETS.clear()

        aegis_app.init_db()
        self._cleanup()

        self.env_patch = patch.dict(os.environ, {
            'MAIL_SERVER': 'smtp.gmail.com',
            'MAIL_PORT': '587',
            'MAIL_USE_TLS': 'True',
            'MAIL_USERNAME': 'sender.test@gmail.com',
            'MAIL_PASSWORD': 'test_app_password_16c',
            'MAIL_DEFAULT_SENDER': 'sender.test@gmail.com',
        })
        self.env_patch.start()
        self.smtp_patch = patch('app.smtplib.SMTP', FakeSMTP)
        self.smtp_patch.start()
        self.client = aegis_app.app.test_client()

    def tearDown(self):
        self.smtp_patch.stop()
        self.env_patch.stop()
        self._cleanup()

    def _cleanup(self):
        conn = aegis_app.get_db_connection()
        cur = conn.cursor()
        for em in (self.NORM_EMAIL, self.ALT_UNVERIFIED):
            cur.execute("DELETE FROM email_otps WHERE LOWER(email) = LOWER(%s)", (em,))
            cur.execute("DELETE FROM users WHERE LOWER(email) = LOWER(%s)", (em,))
        cur.execute("DELETE FROM prediction_logs WHERE user_email = 'GUEST' AND created_at >= DATE_SUB(NOW(), INTERVAL 1 MINUTE)")
        conn.commit()
        cur.close()
        conn.close()

    def _csrf(self, html_text):
        m = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', html_text)
        self.assertIsNotNone(m, "CSRF token missing from HTML")
        return m.group(1)

    def _last_otp(self):
        self.assertTrue(FakeSMTP.sent_messages, "Expected SMTP email to be sent")
        m = re.search(r'>\s*(\d{6})\s*<', FakeSMTP.sent_messages[-1]['html'])
        self.assertIsNotNone(m, "6-digit OTP missing in HTML email")
        return m.group(1)

    def _submit_email(self, email=None):
        csrf = self._csrf(self.client.get('/register').get_data(as_text=True))
        return self.client.post('/register', data={
            'csrf_token': csrf,
            'email': email if email is not None else self.RAW_EMAIL,
        }, follow_redirects=False)

    def test_01_full_four_step_registration_and_login(self):
        """Steps 1->2->3->4 create verified user, clear OTP data, redirect to login, and allow login."""
        # Step 1: Enter email -> redirects to /verify-otp
        r1 = self._submit_email()
        self.assertEqual(r1.status_code, 302)
        self.assertIn('/verify-otp', r1.location)
        otp = self._last_otp()

        # Cannot skip OTP verification to reach /create-password
        skip_r = self.client.get('/create-password', follow_redirects=False)
        self.assertEqual(skip_r.status_code, 302)
        self.assertIn('/verify-otp', skip_r.location)

        # OTP never exposed on HTML page
        v_html = self.client.get('/verify-otp').get_data(as_text=True)
        self.assertNotIn(otp, v_html)

        # Step 2: Verify OTP -> redirects to /create-password
        csrf2 = self._csrf(v_html)
        r2 = self.client.post('/verify-otp', data={'csrf_token': csrf2, 'otp': otp}, follow_redirects=False)
        self.assertEqual(r2.status_code, 302)
        self.assertIn('/create-password', r2.location)

        # User not created in users yet until password step completes
        conn = aegis_app.get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE LOWER(email) = LOWER(%s)", (self.NORM_EMAIL,))
        self.assertIsNone(cur.fetchone())
        cur.close()
        conn.close()

        # Step 3: Password validation (<8 chars, mismatch)
        p_html = self.client.get('/create-password').get_data(as_text=True)
        csrf3 = self._csrf(p_html)
        short_r = self.client.post('/create-password', data={
            'csrf_token': csrf3, 'password': 'short', 'confirm_password': 'short'
        })
        self.assertEqual(short_r.status_code, 400)
        self.assertIn('at least 8 characters', short_r.get_data(as_text=True))

        mismatch_r = self.client.post('/create-password', data={
            'csrf_token': csrf3, 'password': self.VALID_PWD, 'confirm_password': 'DifferentPassword1'
        })
        self.assertEqual(mismatch_r.status_code, 400)
        self.assertIn('Passwords do not match', mismatch_r.get_data(as_text=True))

        # Step 4: Valid password creates account, clears email_otps, redirects to /login with message
        r4 = self.client.post('/create-password', data={
            'csrf_token': csrf3, 'password': self.VALID_PWD, 'confirm_password': self.VALID_PWD
        }, follow_redirects=False)
        self.assertEqual(r4.status_code, 302)
        self.assertIn('/login', r4.location)

        login_page = self.client.get('/login').get_data(as_text=True)
        self.assertIn('Account created successfully. Please login.', login_page)

        # Verify MySQL state: users created with email_verified=1, email_otps deleted
        conn = aegis_app.get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT email, password, email_verified FROM users WHERE LOWER(email) = LOWER(%s)", (self.NORM_EMAIL,))
        u = cur.fetchone()
        cur.execute("SELECT id FROM email_otps WHERE LOWER(email) = LOWER(%s)", (self.NORM_EMAIL,))
        pending = cur.fetchone()
        cur.close()
        conn.close()
        self.assertIsNotNone(u)
        self.assertEqual(u['email'], self.NORM_EMAIL)
        self.assertEqual(int(u['email_verified']), 1)
        self.assertNotEqual(u['password'], self.VALID_PWD)
        self.assertIsNone(pending)

        # Login succeeds & grants access to /home
        csrf_l = self._csrf(login_page)
        r_ok = self.client.post('/login', data={
            'csrf_token': csrf_l, 'email': 'AEGIS.WORKFLOW.TEST@GMAIL.COM', 'password': self.VALID_PWD
        }, follow_redirects=False)
        self.assertEqual(r_ok.status_code, 302)
        self.assertIn('/home', r_ok.location)
        self.assertEqual(self.client.get('/home').status_code, 200)

    def test_02_duplicate_email_and_pending_refresh(self):
        """Existing verified email shows 'Email already exists. Please login.'; pending unverified refreshes cleanly."""
        # Pending unverified email requested twice refreshes OTP without creating duplicates
        self.assertEqual(self._submit_email().status_code, 302)
        first_otp = self._last_otp()
        self.assertEqual(self._submit_email('  aegis.workflow.test@gmail.com ').status_code, 302)
        second_otp = self._last_otp()

        conn = aegis_app.get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) FROM email_otps WHERE LOWER(email) = LOWER(%s)", (self.NORM_EMAIL,))
        self.assertEqual(cur.fetchone()[0], 1)
        cur.close()
        conn.close()

        # Complete registration using latest OTP
        csrf2 = self._csrf(self.client.get('/verify-otp').get_data(as_text=True))
        if first_otp != second_otp:
            self.assertEqual(self.client.post('/verify-otp', data={'csrf_token': csrf2, 'otp': first_otp}).status_code, 400)
        self.assertEqual(self.client.post('/verify-otp', data={'csrf_token': csrf2, 'otp': second_otp}).status_code, 302)
        csrf3 = self._csrf(self.client.get('/create-password').get_data(as_text=True))
        self.assertEqual(self.client.post('/create-password', data={
            'csrf_token': csrf3, 'password': self.VALID_PWD, 'confirm_password': self.VALID_PWD
        }).status_code, 302)

        # Registering same email again (any case/spacing) immediately rejects on Step 1
        dup = self._submit_email('  AEGIS.WORKFLOW.TEST@GMAIL.COM ')
        self.assertEqual(dup.status_code, 409)
        self.assertIn('Email already exists. Please login.', dup.get_data(as_text=True))

    def test_03_expired_invalid_attempts_and_resend_cooldown(self):
        """Expired OTP, attempt limits, and resend cooldown work as specified."""
        self._submit_email()
        otp = self._last_otp()
        csrf = self._csrf(self.client.get('/verify-otp').get_data(as_text=True))

        # Resend within 60s cooldown blocked
        early = self.client.post('/resend-otp', data={'csrf_token': csrf})
        self.assertEqual(early.status_code, 429)
        self.assertIn('Please wait', early.get_data(as_text=True))

        # Expired OTP rejected
        conn = aegis_app.get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "UPDATE email_otps SET otp_expires_at = %s WHERE LOWER(email) = LOWER(%s)",
            ((datetime.utcnow() - timedelta(minutes=6)).strftime('%Y-%m-%d %H:%M:%S'), self.NORM_EMAIL)
        )
        conn.commit()
        cur.close()
        conn.close()

        exp_r = self.client.post('/verify-otp', data={'csrf_token': csrf, 'otp': otp})
        self.assertEqual(exp_r.status_code, 400)
        self.assertIn('OTP expired', exp_r.get_data(as_text=True))

        # Advance last_sent_at & resend works
        conn = aegis_app.get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "UPDATE email_otps SET last_sent_at = %s WHERE LOWER(email) = LOWER(%s)",
            ((datetime.utcnow() - timedelta(seconds=65)).strftime('%Y-%m-%d %H:%M:%S'), self.NORM_EMAIL)
        )
        conn.commit()
        cur.close()
        conn.close()

        res_ok = self.client.post('/resend-otp', data={'csrf_token': csrf})
        self.assertEqual(res_ok.status_code, 200)
        new_otp = self._last_otp()
        wrong = '000000' if new_otp != '000000' else '111111'

        # 5 wrong attempts invalidate the pending registration
        for idx in range(5):
            r_bad = self.client.post('/verify-otp', data={'csrf_token': csrf, 'otp': wrong})
            self.assertEqual(r_bad.status_code, 400)
            if idx == 4:
                self.assertIn('Too many invalid OTP attempts', r_bad.get_data(as_text=True))

    def test_04_login_errors_unverified_block_and_existing_features(self):
        """Test login not-found, wrong password, unverified block, logout, and /prediction."""
        csrf_l = self._csrf(self.client.get('/login').get_data(as_text=True))

        # Account not found
        r_nf = self.client.post('/login', data={'csrf_token': csrf_l, 'email': 'missing_user@gmail.com', 'password': 'abc'})
        self.assertEqual(r_nf.status_code, 404)
        self.assertIn('Account not found. Please register.', r_nf.get_data(as_text=True))

        # Unverified account cannot log in
        conn = aegis_app.get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (name, email, password, role, email_verified) VALUES (%s, %s, %s, 'Analyst', 0)",
            ('Unverified', self.ALT_UNVERIFIED, aegis_app.generate_password_hash(self.VALID_PWD))
        )
        conn.commit()
        cur.close()
        conn.close()

        r_unv = self.client.post('/login', data={
            'csrf_token': csrf_l, 'email': self.ALT_UNVERIFIED, 'password': self.VALID_PWD
        })
        self.assertEqual(r_unv.status_code, 403)
        self.assertIn('not verified', r_unv.get_data(as_text=True).lower())

        # Incorrect password on verified account (register first)
        self._submit_email()
        otp = self._last_otp()
        csrf_v = self._csrf(self.client.get('/verify-otp').get_data(as_text=True))
        self.client.post('/verify-otp', data={'csrf_token': csrf_v, 'otp': otp})
        csrf_p = self._csrf(self.client.get('/create-password').get_data(as_text=True))
        self.client.post('/create-password', data={
            'csrf_token': csrf_p, 'password': self.VALID_PWD, 'confirm_password': self.VALID_PWD
        })

        csrf_l2 = self._csrf(self.client.get('/login').get_data(as_text=True))
        r_badp = self.client.post('/login', data={
            'csrf_token': csrf_l2, 'email': self.NORM_EMAIL, 'password': 'WrongPassword!'
        })
        self.assertEqual(r_badp.status_code, 401)
        self.assertIn('Incorrect password. Please try again.', r_badp.get_data(as_text=True))

        # Logout protects /home
        self.client.post('/login', data={'csrf_token': csrf_l2, 'email': self.NORM_EMAIL, 'password': self.VALID_PWD})
        self.assertEqual(self.client.get('/home').status_code, 200)
        self.client.get('/logout')
        self.assertEqual(self.client.get('/home', follow_redirects=False).status_code, 302)

        # Existing prediction & pages still work
        for route in ('/', '/index2', '/about', '/knowledge-hub', '/model', '/ip-inspect', '/health'):
            self.assertEqual(self.client.get(route).status_code, 200)
        pred_get = self.client.get('/prediction')
        csrf_pred = self._csrf(pred_get.get_data(as_text=True))
        pred_post = self.client.post('/prediction', data={
            'csrf_token': csrf_pred,
            'flow_duration': '75.837', 'Header_Length': '74.452', 'Protocol_Type': '77.099',
            'rst_count': '83.764', 'Tot_sum': '73.776', 'Min': '77.320',
            'Max': '77.739', 'AVG': '74.027', 'Tot_size': '83.294',
            'IAT': '62.903', 'Magnitue': '89.264', 'Variance': '84.550',
        })
        self.assertEqual(pred_post.status_code, 200)
        self.assertIn('DDoS-HTTP_Flood', pred_post.get_data(as_text=True))


if __name__ == '__main__':
    unittest.main(verbosity=2)
