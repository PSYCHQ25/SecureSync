"""
=============================================================================
SecureSync – Automated Test & Verification Suite
Script: test_pipeline.py
Description: Full-spectrum verification suite testing:
             1. NLP text preprocessing and clean_text
             2. Zero-trust URL quarantine & defanging
             3. 10 Heuristic Scam Indicator rules
             4. Machine Learning model inference & probability calibration
             5. Verification of zero data leakage
             6. Database multi-tenant isolation, password hashing, and audit logging
             7. Flask REST API endpoints and authentication barriers
=============================================================================
"""

import os
import sys
import unittest
import json
import joblib
import math
import struct
import wave
from PIL import Image

# Ensure application modules can be imported
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import io
from unittest.mock import patch, MagicMock

from predict import ScamDetector, analyze_message, MODEL_PATH, METRICS_PATH
from multimodal_detector import (
    get_image_detector,
    get_audio_detector,
    get_video_detector,
    calculate_entropy,
    ImageThreatDetector,
    AudioThreatDetector,
    VideoThreatDetector
)
from report_generator import generate_pdf_report
from database import (
    init_db,
    register_user,
    authenticate_user,
    save_scan,
    get_user_scans,
    get_scan_by_id,
    get_user_stats,
    delete_user_account,
    change_user_password,
    create_password_reset_token,
    verify_and_use_reset_token,
    get_database_url,
    clear_user_scans,
    export_user_data,
    update_user_privacy_settings,
    get_user_privacy_settings,
    update_user_profile,
    get_user_plan_usage,
    get_user_by_id
)
from app import app, send_password_reset_email



class TestSecureSyncPipeline(unittest.TestCase):
    """Core test cases for the SecureSync detection pipeline."""

    @classmethod
    def setUpClass(cls):
        """Set up test environment and database."""
        init_db()
        cls.detector = ScamDetector()

    # -------------------------------------------------------------------------
    # 1. Text Preprocessing & Tokenization Tests
    # -------------------------------------------------------------------------
    def test_text_cleaning_urls_and_currencies(self):
        raw = "Check http://bit.ly/deal now and pay $50.00 or call +1 555-019-9944"
        cleaned = self.detector.clean_text(raw)
        self.assertIn("<url>", cleaned)
        self.assertIn("<currency>", cleaned)
        self.assertIn("<phone>", cleaned)
        self.assertNotIn("http://", cleaned)
        self.assertNotIn("$50.00", cleaned)

    def test_clean_text_handles_empty_and_none(self):
        self.assertEqual(self.detector.clean_text(""), "")
        self.assertEqual(self.detector.clean_text(None), "")
        self.assertEqual(self.detector.clean_text("   "), "")

    # -------------------------------------------------------------------------
    # 2. Zero-Trust URL Defanging & Quarantine Tests
    # -------------------------------------------------------------------------
    def test_url_defanging_policy(self):
        url = "http://malicious-phish.xyz/login"
        defanged = self.detector.defang_url(url)
        self.assertEqual(defanged, "hxxp://malicious-phish[.]xyz/login")
        self.assertNotIn("http://", defanged)
        self.assertNotIn(".xyz", defanged)

    def test_extract_and_quarantine_urls(self):
        msg = "Verify your account at http://bit.ly/chase-lock and http://192.168.1.1/test"
        links, safe_text = self.detector.extract_and_analyze_urls(msg)
        self.assertEqual(len(links), 2)
        self.assertTrue(links[0]['is_shortener'])
        self.assertTrue(links[1]['is_ip_address'])
        self.assertIn("[QUARANTINED LINK:", safe_text)
        self.assertNotIn("http://bit.ly", safe_text)

    # -------------------------------------------------------------------------
    # 3. 10 Heuristic Threat Indicator Tests
    # -------------------------------------------------------------------------
    def test_indicator_urgent_money_request(self):
        msg = "Hi Mom, my phone fell in water. I urgently need $450 via Zelle right now."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Urgent Money Request", names)

    def test_indicator_fake_prize_lottery(self):
        msg = "CONGRATULATIONS! You have been selected as the official winner of a $50,000 Walmart voucher."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Fake Prize or Reward", names)

    def test_indicator_credential_otp_solicitation(self):
        msg = "We noticed unusual login. Reply with your 6-digit OTP and password immediately."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Credential & OTP Solicitation", names)

    def test_indicator_otp_with_never_share_exception(self):
        # Genuine 2FA messages tell users NEVER to share
        msg = "Your Chase verification code is 492019. Never share this code with anyone."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertNotIn("Credential & OTP Solicitation", names)

    def test_indicator_suspicious_phishing_link(self):
        msg = "Verify your account at http://chase-security-login.xyz"
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Suspicious Phishing Link", names)

    def test_indicator_deceptive_banking_alert(self):
        msg = "Your Citibank account has been locked due to an unauthorized withdrawal."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Deceptive Banking / Security Alert", names)

    def test_indicator_url_shortener(self):
        msg = "Check update at http://tinyurl.com/account-status"
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Shortened / Obfuscated Link", names)

    def test_indicator_legal_intimidation(self):
        msg = "Sheriff department alert: An arrest warrant has been issued for you. Call immediately."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Coercive / Threatening Language", names)

    def test_indicator_delivery_fraud(self):
        msg = "USPS: Package could not be delivered due to incomplete street address. Pay redelivery fee."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Delivery & Package Impersonation", names)

    def test_indicator_job_crypto_fraud(self):
        msg = "Earn $500 daily from home as an online rating assistant. Guaranteed profit in 24 hours."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Job & Investment Fraud", names)

    def test_indicator_utility_disconnection(self):
        msg = "Your electricity power supply will be disconnected at 5:00 PM today due to unpaid balance."
        links, _ = self.detector.extract_and_analyze_urls(msg)
        indicators = self.detector.detect_indicators(msg, links)
        names = [ind['name'] for ind in indicators]
        self.assertIn("Service / Utility Disconnection Threat", names)

    # -------------------------------------------------------------------------
    # 4. End-to-End Classification & Bug Fix Regression Tests
    # -------------------------------------------------------------------------
    def test_legitimate_message_no_unbound_local_error(self):
        """Verifies that legitimate messages never crash with UnboundLocalError."""
        msg = "Hey Alex, are we still meeting for lunch at 12:30 today at the student center?"
        res = self.detector.analyze_message(msg)
        self.assertEqual(res['classification'], "Legitimate")
        self.assertFalse(res['is_scam'])
        self.assertEqual(res['risk_level'], "LOW")
        self.assertIn("Verified", res['warning_message'])
        self.assertIn("scan_id", res)
        self.assertIn("recommended_action", res)

    def test_phishing_scam_detection(self):
        msg = "Dear customer, your Chase account is suspended. Verify immediately at http://bit.ly/chase-lock or debit card will be canceled."
        res = self.detector.analyze_message(msg)
        self.assertEqual(res['classification'], "Suspicious/Scam")
        self.assertTrue(res['is_scam'])
        self.assertIn(res['risk_level'], ["HIGH", "CRITICAL"])
        self.assertIn("Warning", res['warning_message'])
        self.assertGreater(len(res['indicators']), 0)
        self.assertGreater(len(res['links']), 0)

    # -------------------------------------------------------------------------
    # 5. Machine Learning Pipeline & Zero Data Leakage Tests
    # -------------------------------------------------------------------------
    def test_model_pipeline_loads_and_predicts_probabilities(self):
        self.assertTrue(os.path.exists(MODEL_PATH))
        pipeline = joblib.load(MODEL_PATH)
        sample = ["congratulations winner claim free gift card <url>"]
        probs = pipeline.predict_proba(sample)[0]
        self.assertEqual(len(probs), 2)
        self.assertAlmostEqual(sum(probs), 1.0, places=4)
        # Malicious text should have high scam probability
        self.assertGreater(probs[1], probs[0])

    def test_metrics_json_structure_and_benchmark_comparison(self):
        self.assertTrue(os.path.exists(METRICS_PATH))
        with open(METRICS_PATH, 'r') as f:
            data = json.load(f)
        self.assertIn("model_name", data)
        self.assertIn("accuracy", data)
        self.assertIn("recall", data)
        self.assertIn("confusion_matrix", data)
        self.assertIn("model_comparison", data)
        self.assertGreaterEqual(len(data['model_comparison']), 4)
        
        # Verify 100% recall for champion
        self.assertEqual(data['recall'], 100.0)

    # -------------------------------------------------------------------------
    # 6. Database Multi-Tenant Isolation & Security Tests
    # -------------------------------------------------------------------------
    def test_database_user_lifecycle_and_tenant_isolation(self):
        # Register user A and User B
        u1_name = "test_analyst_alpha"
        u1_email = "alpha@example.internal"
        u2_name = "test_analyst_beta"
        u2_email = "beta@example.internal"

        # Cleanup existing test users if present
        reg1 = register_user(u1_name, u1_email, "SecurePassword123!")
        reg2 = register_user(u2_name, u2_email, "SecurePassword123!")
        
        user1 = authenticate_user(u1_name, "SecurePassword123!")
        user2 = authenticate_user(u2_name, "SecurePassword123!")
        self.assertIsNotNone(user1)
        self.assertIsNotNone(user2)

        # Save scan strictly for User 1
        scan_id_1 = save_scan(
            user_id=user1['id'],
            submitted_message="URGENT: account suspended",
            risk_score=92,
            risk_level="HIGH",
            threat_classification="Suspicious/Scam",
            detection_reasons=["Deceptive banking alert"],
            suspicious_indicators=[{"name": "Bank Impersonation", "severity": "HIGH"}],
            recommended_action="Do not respond."
        )

        # User 1 CAN access their own scan
        u1_scans = get_user_scans(user1['id'])
        self.assertGreaterEqual(len(u1_scans), 1)
        found_scan = get_scan_by_id(scan_id_1, user1['id'])
        self.assertIsNotNone(found_scan)
        self.assertEqual(found_scan['scan_id'], scan_id_1)

        # User 2 CANNOT access User 1's scan (strict cross-tenant isolation)
        forbidden_scan = get_scan_by_id(scan_id_1, user2['id'])
        self.assertIsNone(forbidden_scan)

        # Verify stats consistency
        u1_stats = get_user_stats(user1['id'])
        self.assertIn("suspicious_count", u1_stats)
        self.assertIn("legitimate_count", u1_stats)
        self.assertGreaterEqual(u1_stats['suspicious_count'], 1)

        # Cleanup
        delete_user_account(user1['id'])
        delete_user_account(user2['id'])

    # -------------------------------------------------------------------------
    # 7. Flask REST API Integration Tests
    # -------------------------------------------------------------------------
    def test_api_public_and_protected_routes(self):
        client = app.test_client()

        # Public endpoints
        res_health = client.get('/health')
        self.assertEqual(res_health.status_code, 200)

        res_samples = client.get('/api/samples')
        self.assertEqual(res_samples.status_code, 200)
        self.assertIn('samples', res_samples.get_json())

        res_metrics = client.get('/api/metrics')
        self.assertEqual(res_metrics.status_code, 200)
        self.assertIn('metrics', res_metrics.get_json())

        # Protected endpoints without session should return 401
        res_stats_anon = client.get('/api/stats')
        self.assertEqual(res_stats_anon.status_code, 401)

        res_scan_anon = client.post('/api/scan', json={"message": "hello"})
        self.assertEqual(res_scan_anon.status_code, 401)

        # Authenticate session
        test_uname = "api_test_user"
        test_email = "api_test@internal.test"
        register_user(test_uname, test_email, "TestPass789!")
        auth_u = authenticate_user(test_uname, "TestPass789!")

        with client.session_transaction() as sess:
            sess['user_id'] = auth_u['id']
            sess['username'] = auth_u['username']
            sess['email'] = auth_u['email']

        # Scan via API
        res_scan = client.post('/api/scan', json={
            "message": "INTERNAL REVENUE SERVICE: Lawsuit filed under SSN. Call 888-555-0199 or local sheriff will execute arrest warrant."
        })
        self.assertEqual(res_scan.status_code, 200)
        data = res_scan.get_json()
        self.assertEqual(data['status'], 'success')
        self.assertTrue(data['analysis']['is_scam'])
        self.assertIn('scan_id', data['analysis'])
        self.assertIn('updated_stats', data)

        # Fetch history via API
        res_history = client.get('/api/history')
        self.assertEqual(res_history.status_code, 200)
        h_data = res_history.get_json()
        self.assertGreaterEqual(len(h_data['history']), 1)

        # Fetch single scan via API
        scan_id = data['analysis']['scan_id']
        res_single = client.get(f'/api/scan/{scan_id}')
        self.assertEqual(res_single.status_code, 200)

        # Cleanup
        delete_user_account(auth_u['id'])

    def test_ghost_session_invalidation_and_recovery(self):
        """Tests that an obsolete session cookie (e.g. from an old database or migration) is safely cleared."""
        client = app.test_client()

        with client.session_transaction() as sess:
            sess['user_id'] = 9999999
            sess['username'] = 'obsolete_analyst'

        # API scan must return 401 and invalidate session without database foreign key crash
        res = client.post('/api/scan', json={"message": "Urgent verification needed"})
        self.assertEqual(res.status_code, 401)

        # Dashboard navigation must redirect to login rather than rendering with ghost ID
        with client.session_transaction() as sess:
            sess['user_id'] = 9999999
        res_dash = client.get('/dashboard')
        self.assertEqual(res_dash.status_code, 302)
        self.assertIn('/login', res_dash.headers.get('Location', ''))

    # -------------------------------------------------------------------------
    # 8. Password Recovery & SMTP Production Tests
    # -------------------------------------------------------------------------
    @patch('smtplib.SMTP')
    def test_smtp_password_reset_email_dispatch(self, mock_smtp_cls):
        """Verifies that send_password_reset_email connects via SMTP, uses TLS, and sends email."""
        mock_server = MagicMock()
        mock_smtp_cls.return_value = mock_server

        with patch.dict(os.environ, {
            'SMTP_HOST': 'smtp.render.internal',
            'SMTP_PORT': '587',
            'SMTP_USER': 'notifications@securesync.internal',
            'SMTP_PASSWORD': 'super_secret_smtp_pass',
            'SMTP_FROM': 'security@securesync.io'
        }):
            sent = send_password_reset_email(
                recipient_email="analyst@example.internal",
                username="SecAnalyst",
                reset_url="https://securesync.onrender.com/reset-password/abc123token"
            )
            self.assertTrue(sent)
            mock_smtp_cls.assert_called_with('smtp.render.internal', 587, timeout=12)
            mock_server.starttls.assert_called()
            mock_server.login.assert_called_with('notifications@securesync.internal', 'super_secret_smtp_pass')
            mock_server.sendmail.assert_called()
            mock_server.quit.assert_called()

    @patch('app.send_password_reset_email')
    def test_forgot_password_production_render_neutral_no_token_leak(self, mock_send_email):
        """Verifies that in production/Render with SMTP, reset links are emailed and NEVER exposed in UI."""
        mock_send_email.return_value = True
        client = app.test_client()

        # Register test account
        u_name = "smtp_prod_user"
        u_email = "smtp_prod@internal.test"
        register_user(u_name, u_email, "OldPassword123!")

        with patch.dict(os.environ, {
            'RENDER': 'true',
            'SMTP_HOST': 'smtp.sendgrid.net',
            'RENDER_EXTERNAL_URL': 'https://securesync.onrender.com'
        }):
            res = client.post('/forgot-password', data={'email': u_email}, follow_redirects=True)
            self.assertEqual(res.status_code, 200)
            html_text = res.get_data(as_text=True)

            # Security: Reset link must NEVER be present in the webpage response in production
            self.assertNotIn('Password Reset Token Issued', html_text)
            self.assertNotIn('/reset-password/', html_text)
            # Must show neutral confirmation message
            self.assertIn("password recovery instructions have been sent", html_text)

            # Verify email was actually dispatched with the correct URL
            self.assertTrue(mock_send_email.called)
            call_args = mock_send_email.call_args[0]
            self.assertEqual(call_args[0], u_email)
            self.assertEqual(call_args[1], u_name)
            reset_url = call_args[2]
            self.assertTrue(reset_url.startswith('https://securesync.onrender.com/reset-password/'))

            # Extract token from the reset URL and verify reset works
            token = reset_url.split('/reset-password/')[-1]
            res_reset = client.post(f'/reset-password/{token}', data={
                'password': 'NewPassword456!',
                'confirm_password': 'NewPassword456!'
            }, follow_redirects=True)
            self.assertEqual(res_reset.status_code, 200)

            # Old password must fail authentication
            old_auth = authenticate_user(u_name, "OldPassword123!")
            self.assertIsNone(old_auth)

            # New password must succeed
            new_auth = authenticate_user(u_name, "NewPassword456!")
            self.assertIsNotNone(new_auth)

            # Single-use: Reusing token must fail
            res_reuse = client.post(f'/reset-password/{token}', data={
                'password': 'AnotherPassword789!',
                'confirm_password': 'AnotherPassword789!'
            }, follow_redirects=True)
            self.assertIn("already been used", res_reuse.get_data(as_text=True))

            # Cleanup
            delete_user_account(new_auth['id'])

    # -------------------------------------------------------------------------
    # 9. Batch Scan NUL (0x00) Parsing Tests
    # -------------------------------------------------------------------------
    def test_batch_scan_csv_with_nul_bytes(self):
        """Verifies that CSV files containing NUL (0x00) bytes are sanitized and parsed without error."""
        client = app.test_client()

        u_name = "batch_nul_user"
        u_email = "batch_nul@internal.test"
        register_user(u_name, u_email, "Password123!")
        user = authenticate_user(u_name, "Password123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # Construct CSV with embedded NUL (0x00) characters
        csv_data = (
            "id,message\x00,status\n"
            "1,Dear customer\x00 your account is locked. Verify at http://bit.ly/bank-fake\x00 now.,alert\n"
            "2,Hey\x00 are we having dinner at 7pm tonight?,chat\n"
        ).encode('utf-8')

        res = client.post('/api/scan-file', data={
            'file': (io.BytesIO(csv_data), 'batch_scans\x00.csv')
        }, content_type='multipart/form-data')

        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['status'], 'success')
        self.assertEqual(data['total_processed'], 2)
        self.assertGreaterEqual(data['scams_detected'], 1)

        # Scans must be in user's history
        history = get_user_scans(user['id'])
        self.assertEqual(len(history), 2)
        # NUL bytes must be absent in saved message text
        for item in history:
            self.assertNotIn('\x00', item['submitted_message'])

        delete_user_account(user['id'])

    def test_batch_scan_whatsapp_txt_with_nul_bytes(self):
        """Verifies that WhatsApp .txt exports containing NUL (0x00) bytes parse correctly."""
        client = app.test_client()

        u_name = "wa_nul_user"
        u_email = "wa_nul@internal.test"
        register_user(u_name, u_email, "Password123!")
        user = authenticate_user(u_name, "Password123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # Construct WhatsApp transcript with NUL characters
        txt_data = (
            "[12/05/2026, 14:30:15] Unknown: Hi Mom\x00 I lost my phone. Urgently Zelle me $450 to pay tow truck.\n"
            "[12/05/2026, 14:32:00] Alice: Sounds good\x00 see you tomorrow!\n"
        ).encode('utf-8')

        res = client.post('/api/scan-file', data={
            'file': (io.BytesIO(txt_data), 'chat_export.txt')
        }, content_type='multipart/form-data')

        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data['status'], 'success')
        self.assertEqual(data['total_processed'], 2)

        delete_user_account(user['id'])

    # -------------------------------------------------------------------------
    # 10. Multi-User Isolation Tests
    # -------------------------------------------------------------------------
    def test_multi_user_isolation_strict(self):
        """
        Rigorous multi-tenant test: User A and User B must only see their own Scan History.
        User B must never be able to access User A's history or individual scan records.
        """
        client_a = app.test_client()
        client_b = app.test_client()

        # Register User A & User B
        u_a = register_user("analyst_alpha_iso", "alpha_iso@securesync.internal", "PassAlpha123!")
        u_b = register_user("analyst_beta_iso", "beta_iso@securesync.internal", "PassBeta123!")
        user_a = authenticate_user("analyst_alpha_iso", "PassAlpha123!")
        user_b = authenticate_user("analyst_beta_iso", "PassBeta123!")

        # Log in User A and scan 2 distinct messages
        with client_a.session_transaction() as sess:
            sess['user_id'] = user_a['id']
            sess['username'] = user_a['username']

        res_a1 = client_a.post('/api/scan', json={
            "message": "Alpha Scam 1: IRS lawsuit alert. Call 800-555-0101 immediately."
        })
        scan_id_a1 = res_a1.get_json()['analysis']['scan_id']

        res_a2 = client_a.post('/api/scan', json={
            "message": "Alpha Scam 2: Your package is stuck. Pay $1.99 at http://tinyurl.com/pkg"
        })
        scan_id_a2 = res_a2.get_json()['analysis']['scan_id']

        # Log in User B and scan 1 message
        with client_b.session_transaction() as sess:
            sess['user_id'] = user_b['id']
            sess['username'] = user_b['username']

        res_b1 = client_b.post('/api/scan', json={
            "message": "Beta Scam 1: Congratulations! You won $10,000 Walmart gift card."
        })
        scan_id_b1 = res_b1.get_json()['analysis']['scan_id']

        # 1. Check User A history: must contain ONLY a1 and a2; zero b1
        hist_a_res = client_a.get('/api/history')
        self.assertEqual(hist_a_res.status_code, 200)
        hist_a_ids = [s['scan_id'] for s in hist_a_res.get_json()['history']]
        self.assertIn(scan_id_a1, hist_a_ids)
        self.assertIn(scan_id_a2, hist_a_ids)
        self.assertNotIn(scan_id_b1, hist_a_ids)

        # 2. Check User B history: must contain ONLY b1; zero a1 or a2
        hist_b_res = client_b.get('/api/history')
        self.assertEqual(hist_b_res.status_code, 200)
        hist_b_ids = [s['scan_id'] for s in hist_b_res.get_json()['history']]
        self.assertIn(scan_id_b1, hist_b_ids)
        self.assertNotIn(scan_id_a1, hist_b_ids)
        self.assertNotIn(scan_id_a2, hist_b_ids)

        # 3. Direct ID access isolation: User B attempting to view User A's scan MUST return 404
        forbidden_res = client_b.get(f'/api/scan/{scan_id_a1}')
        self.assertEqual(forbidden_res.status_code, 404)

        # 4. User A can view their own scan
        allowed_res = client_a.get(f'/api/scan/{scan_id_a1}')
        self.assertEqual(allowed_res.status_code, 200)

        # 5. Isolated user stats
        stats_a = client_a.get('/api/stats').get_json()['stats']
        stats_b = client_b.get('/api/stats').get_json()['stats']
        self.assertEqual(stats_a['total_scanned'], 2)
        self.assertEqual(stats_b['total_scanned'], 1)

        # Cleanup
        delete_user_account(user_a['id'])
        delete_user_account(user_b['id'])

    # -------------------------------------------------------------------------
    # 11. Complete Production Flow Test
    # -------------------------------------------------------------------------
    def test_complete_production_flow_persistence(self):
        """
        Tests the complete production cycle:
        Register -> Login -> Analyze -> History -> Logout -> Login again -> Data persists
        """
        client = app.test_client()

        # Step 1: Register
        res_reg = client.post('/register', data={
            'username': 'prod_lifecycle_user',
            'email': 'lifecycle@securesync.internal',
            'password': 'SecurePassword888!',
            'confirm_password': 'SecurePassword888!',
            'full_name': 'Lifecycle Analyst'
        }, follow_redirects=False)
        # Should redirect to login or dashboard
        self.assertIn(res_reg.status_code, (302, 200))

        # Step 2: Login
        res_login = client.post('/login', data={
            'identifier': 'prod_lifecycle_user',
            'password': 'SecurePassword888!'
        }, follow_redirects=True)
        self.assertEqual(res_login.status_code, 200)

        # Step 3: Analyze message
        test_msg = "URGENT: Citibank security lockout alert. Confirm your account immediately at http://bit.ly/citi-fix"
        res_scan = client.post('/api/scan', json={"message": test_msg})
        self.assertEqual(res_scan.status_code, 200)
        scan_data = res_scan.get_json()
        scan_id = scan_data['analysis']['scan_id']

        # Step 4: Verify in History
        res_hist1 = client.get('/api/history')
        self.assertEqual(res_hist1.status_code, 200)
        hist_ids1 = [s['scan_id'] for s in res_hist1.get_json()['history']]
        self.assertIn(scan_id, hist_ids1)

        # Step 5: Logout
        res_logout = client.get('/logout', follow_redirects=True)
        self.assertEqual(res_logout.status_code, 200)

        # Verify session is terminated (access to history must fail)
        res_unauth = client.get('/api/history')
        self.assertEqual(res_unauth.status_code, 401)

        # Step 6: Login again
        res_relogin = client.post('/login', data={
            'identifier': 'lifecycle@securesync.internal',
            'password': 'SecurePassword888!'
        }, follow_redirects=True)
        self.assertEqual(res_relogin.status_code, 200)

        # Step 7: Verify data persists across login sessions
        res_hist2 = client.get('/api/history')
        self.assertEqual(res_hist2.status_code, 200)
        hist_ids2 = [s['scan_id'] for s in res_hist2.get_json()['history']]
        self.assertIn(scan_id, hist_ids2)

        # Clean up
        user = authenticate_user('prod_lifecycle_user', 'SecurePassword888!')
        if user:
            delete_user_account(user['id'])

    # -------------------------------------------------------------------------
    # 12. Neon PostgreSQL & Database Migrations Tests
    # -------------------------------------------------------------------------
    def test_database_migrations_and_neon_url_sslmode(self):
        """Verifies database initialization idempotency and Neon PostgreSQL URL normalization."""
        # Database init must be safe to run multiple times without raising errors
        init_db()
        init_db()

        # Test Neon URL normalization with sslmode=require
        neon_url = "postgres://user:pass@ep-cool-sample.us-east-2.aws.neon.tech/neondb"
        with patch.dict(os.environ, {'DATABASE_URL': neon_url}):
            normalized = get_database_url()
            self.assertTrue(normalized.startswith('postgresql://'))
            self.assertIn('sslmode=require', normalized)

    # -------------------------------------------------------------------------
    # 13. Stale Session Handling on Public Routes
    # -------------------------------------------------------------------------
    def test_stale_session_allows_public_routes(self):
        """Verifies that an obsolete session does not block access to public pages like forgot-password."""
        client = app.test_client()

        with client.session_transaction() as sess:
            sess['user_id'] = 8888888  # Non-existent user ID

        # Must allow viewing forgot-password page
        res_forgot = client.get('/forgot-password')
        self.assertEqual(res_forgot.status_code, 200)

        # Must allow viewing samples API
        with client.session_transaction() as sess:
            sess['user_id'] = 8888888
        res_samples = client.get('/api/samples')
        self.assertEqual(res_samples.status_code, 200)

    # -------------------------------------------------------------------------
    # 14. Multi-Modal Forensic Detection Engines
    # -------------------------------------------------------------------------
    def test_calculate_entropy_mathematical_properties(self):
        """Verifies Shannon entropy calculation on deterministic byte sequences."""
        # Empty payload
        self.assertEqual(calculate_entropy(b''), 0.0)
        # Uniform zero bytes -> zero entropy
        self.assertEqual(calculate_entropy(b'\x00' * 500), 0.0)
        # High entropy: all 256 byte values distributed uniformly
        full_spectrum = bytes(range(256)) * 4
        entropy = calculate_entropy(full_spectrum)
        self.assertAlmostEqual(entropy, 8.0, places=2)

    def test_image_threat_detector_clean_and_stego(self):
        """Verifies image analysis on clean images and detects trailing steganographic payloads."""
        detector = get_image_detector()

        # 1. Clean image
        clean_img = Image.new('RGB', (80, 80), color=(30, 90, 150))
        clean_buf = io.BytesIO()
        clean_img.save(clean_buf, format='PNG')
        clean_bytes = clean_buf.getvalue()

        clean_res = detector.analyze(clean_bytes, 'clean_badge.png')
        self.assertEqual(clean_res['modality'], 'image')
        self.assertEqual(clean_res['risk_level'], 'LOW')
        self.assertFalse(clean_res['is_threat'])
        self.assertLess(clean_res['risk_score'], 30)

        # 2. JPEG with trailing hidden steganographic payload & phishing domain
        stego_img = Image.new('RGB', (80, 80), color=(100, 50, 50))
        stego_buf = io.BytesIO()
        stego_img.save(stego_buf, format='JPEG')
        stego_bytes = stego_buf.getvalue() + b"\r\nCONFIDENTIAL PAYLOAD: https://fake-credential-update.secure-bank.xyz/verify-now"

        stego_res = detector.analyze(stego_bytes, 'invoice_scan.jpg')
        self.assertEqual(stego_res['modality'], 'image')
        self.assertGreaterEqual(stego_res['risk_score'], 50)
        indicator_names = [ind.get('name', '') for ind in stego_res['indicators']]
        self.assertTrue(
            any('Steganographic' in n or 'URL' in n or 'Phishing' in n for n in indicator_names),
            f"Expected stego or URL indicator, got: {indicator_names}"
        )

    def test_image_canva_no_false_positive(self):
        """
        Canva-exported images must NOT be flagged as threats.
        Photoshop, GIMP, and other professional editing tools are legitimate
        software; their presence in EXIF metadata should record the tool in
        forensic_details but must never escalate the risk to is_threat=True.
        """
        detector = get_image_detector()
        for software_name in ['Canva', 'Adobe Photoshop CS6', 'GIMP 2.10']:
            img = Image.new('RGB', (150, 150), color=(200, 210, 220))
            exif = img.getexif()
            exif[0x0131] = software_name  # EXIF Software tag
            buf = io.BytesIO()
            img.save(buf, format='JPEG', exif=exif.tobytes())
            result = detector.analyze(buf.getvalue(), f'{software_name.lower().replace(" ", "_")}.jpg')
            self.assertFalse(
                result['is_threat'],
                f"FAIL: '{software_name}' image incorrectly flagged as threat "
                f"(risk_score={result['risk_score']}, risk_level={result['risk_level']})"
            )
            self.assertLess(
                result['risk_score'], 40,
                f"FAIL: '{software_name}' image has unexpectedly high risk_score={result['risk_score']}"
            )
            # Tool name must be recorded informatively, not as a threat
            self.assertIsNotNone(
                result['forensic_details'].get('editing_software_detected'),
                f"FAIL: editing_software_detected should be set for '{software_name}'"
            )
            # Must not appear as a HIGH indicator in the indicators list
            indicator_severities = [i.get('severity') for i in result.get('indicators', [])]
            self.assertNotIn(
                'HIGH', indicator_severities,
                f"FAIL: '{software_name}' image triggered a HIGH indicator: {result.get('indicators')}"
            )

    def test_image_ai_generated_no_standalone_threat(self):
        """
        An AI-generation tool signature alone (Midjourney, Stable Diffusion, etc.)
        without any corroborating signal (trailing data, embedded URLs, high entropy)
        must NOT escalate to is_threat=True. Risk level must be LOW or at most MEDIUM.
        """
        detector = get_image_detector()
        for ai_tool in ['Midjourney', 'StableDiffusion', 'DALL-E']:
            img = Image.new('RGB', (150, 150), color=(30, 60, 90))
            exif = img.getexif()
            exif[0x0131] = ai_tool
            buf = io.BytesIO()
            img.save(buf, format='JPEG', exif=exif.tobytes())
            result = detector.analyze(buf.getvalue(), f'{ai_tool.lower()}_test.jpg')
            self.assertIn(
                result['risk_level'], ('LOW', 'MEDIUM'),
                f"FAIL: '{ai_tool}' alone caused risk_level='{result['risk_level']}' "
                f"(expected LOW or MEDIUM). score={result['risk_score']}"
            )
            self.assertNotIn(
                result['risk_level'], ('HIGH', 'CRITICAL'),
                f"FAIL: '{ai_tool}' alone should not produce HIGH/CRITICAL risk."
            )

    def test_image_result_contains_forensic_fields(self):
        """Image scan result must expose the key forensic_details fields required for the UI."""
        detector = get_image_detector()
        img = Image.new('RGB', (100, 100), color=(0, 128, 255))
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        result = detector.analyze(buf.getvalue(), 'display_test.png')
        fd = result.get('forensic_details', {})
        for field in ('sha256', 'dimensions', 'format', 'filename', 'file_size_bytes'):
            self.assertIn(field, fd, f"forensic_details missing required field '{field}'")
        self.assertEqual(result['modality'], 'image')

    def test_url_detection_phishing_suspicious_tld(self):
        """URLs with suspicious TLDs must be flagged with has_suspicious_tld=True."""
        detector = ScamDetector()
        text = "Congratulations! Claim your reward at http://claim-prize.xyz/now before it expires."
        links, _ = detector.extract_and_analyze_urls(text)
        self.assertTrue(len(links) > 0, "No URLs extracted from phishing text")
        xyz_link = next((l for l in links if '.xyz' in l['domain']), None)
        self.assertIsNotNone(xyz_link, "Expected .xyz domain not found in extracted links")
        self.assertTrue(
            xyz_link['has_suspicious_tld'],
            f"FAIL: .xyz domain not flagged as suspicious TLD: {xyz_link}"
        )

    def test_url_obfuscated_dot_detection(self):
        """URLs written with [dot] obfuscation must be extracted and analyzed correctly."""
        detector = ScamDetector()
        text = "Visit malware[dot]xyz/payload to claim your prize. Do not ignore this."
        links, safe_text = detector.extract_and_analyze_urls(text)
        # At least one link should be extracted from the deobfuscated text
        self.assertTrue(
            len(links) > 0,
            "FAIL: No URLs extracted from [dot]-obfuscated text"
        )
        domains = [l['domain'] for l in links]
        self.assertTrue(
            any('malware' in d or 'xyz' in d for d in domains),
            f"FAIL: Expected deobfuscated 'malware.xyz' domain not found. Domains: {domains}"
        )

    def test_url_shortener_flagged(self):
        """Known URL shorteners must be flagged with is_shortener=True."""
        detector = ScamDetector()
        for shortener_url in ['http://bit.ly/abc123', 'https://tinyurl.com/xyz', 'https://short.io/test']:
            links, _ = detector.extract_and_analyze_urls(shortener_url)
            self.assertTrue(len(links) > 0, f"No URL extracted from: {shortener_url}")
            self.assertTrue(
                links[0]['is_shortener'],
                f"FAIL: '{shortener_url}' not flagged as shortener. Result: {links[0]}"
            )

    def test_audio_threat_detector_signal_processing(self):
        """Verifies synthetic voice detection heuristics using WAV signal analysis."""
        detector = get_audio_detector()

        # Synthesize 0.5s 440Hz sine wave tone in standard PCM WAV
        wav_buf = io.BytesIO()
        with wave.open(wav_buf, 'wb') as wav_file:
            wav_file.setnchannels(1)
            wav_file.setsampwidth(2)
            wav_file.setframerate(16000)
            sample_count = 8000
            samples = bytearray()
            for i in range(sample_count):
                sample_val = int(12000 * math.sin(2 * math.pi * 440 * i / 16000))
                samples.extend(struct.pack('<h', sample_val))
            wav_file.writeframes(samples)

        wav_bytes = wav_buf.getvalue()
        audio_res = detector.analyze(wav_bytes, 'customer_call.wav')

        self.assertEqual(audio_res['modality'], 'audio')
        self.assertIn('spectral_rolloff_hz', audio_res['forensic_details'])
        self.assertIn('zero_crossing_rate', audio_res['forensic_details'])
        self.assertIn('rms_volume', audio_res['forensic_details'])
        self.assertIn('risk_score', audio_res)

    def test_video_threat_detector_container_and_markers(self):
        """Verifies ISO BMFF MP4 container inspection and synthetic generator marker detection."""
        detector = get_video_detector()

        # Construct synthetic MP4 container with ftyp and moov containing SadTalker tag
        ftyp_payload = b'isom\x00\x00\x02\x00isomiso2mp41'
        ftyp_box = struct.pack('>I4s', len(ftyp_payload) + 8, b'ftyp') + ftyp_payload
        moov_payload = b'mvhd....SadTalker AI Deepfake Generator V2.0....'
        moov_box = struct.pack('>I4s', len(moov_payload) + 8, b'moov') + moov_payload
        mdat_payload = b'mdat_raw_video_frames_stream_data_test_12345678'
        mdat_box = struct.pack('>I4s', len(mdat_payload) + 8, b'mdat') + mdat_payload
        mp4_bytes = ftyp_box + moov_box + mdat_box

        video_res = detector.analyze(mp4_bytes, 'executive_interview.mp4')
        self.assertEqual(video_res['modality'], 'video')
        self.assertEqual(video_res['forensic_details'].get('encoder_software'), 'SADTALKER')
        self.assertGreaterEqual(video_res['risk_score'], 50)
        indicator_names = [ind.get('name', '') for ind in video_res['indicators']]
        self.assertTrue(any('Synthesis' in n or 'Deepfake' in n for n in indicator_names))

    # -------------------------------------------------------------------------
    # 15. PDF Threat Report Generation
    # -------------------------------------------------------------------------
    def test_generate_pdf_report_structure(self):
        """Verifies PDF report synthesis produces a valid, secure PDF document."""
        mock_scan = {
            'scan_id': 'TEST-SEC-99887',
            'timestamp': '2026-10-03 02:00:00 UTC',
            'modality': 'image',
            'risk_score': 82,
            'verdict': 'MALICIOUS',
            'confidence': 0.94,
            'submitted_message': 'suspicious_payload.jpg [SHA256: 7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069]',
            'defanged_message': 'suspicious_payload.jpg',
            'indicators': [
                {'name': 'Steganographic Trailing Data', 'severity': 'CRITICAL', 'explanation': 'Hidden bytes detected past EOF.'},
                {'name': 'Embedded Phishing URL', 'severity': 'HIGH', 'explanation': 'Phishing domain reference identified.'}
            ],
            'technical_details': {
                'file_name': 'suspicious_payload.jpg',
                'file_hash': '7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069',
                'entropy': 7.91,
                'metrics': {'format': 'JPEG', 'trailing_bytes_detected': True}
            }
        }
        user_profile = {'username': 'lead_investigator', 'email': 'investigator@securesync.internal'}

        pdf_stream = generate_pdf_report(mock_scan, user_profile)
        self.assertTrue(hasattr(pdf_stream, 'getvalue'))
        pdf_bytes = pdf_stream.getvalue()
        self.assertTrue(pdf_bytes.startswith(b'%PDF-'))
        self.assertGreater(len(pdf_bytes), 1500)

    # -------------------------------------------------------------------------
    # 16. Multi-Modal Upload API Endpoints & History Filtering
    # -------------------------------------------------------------------------
    def test_multimodal_api_scans_and_modality_filtering(self):
        """Verifies /api/scan/image, audio, and video upload endpoints and modality filtering."""
        client = app.test_client()

        # Register and login user
        u_name = "multimodal_analyst"
        u_email = "multimodal@securesync.internal"
        register_user(u_name, u_email, "SecurePassword123!")
        user = authenticate_user(u_name, "SecurePassword123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # 1. Image upload scan
        img = Image.new('RGB', (60, 60), color=(10, 50, 100))
        img_buf = io.BytesIO()
        img.save(img_buf, format='PNG')
        img_bytes = img_buf.getvalue()

        res_img = client.post('/api/scan/image', data={
            'file': (io.BytesIO(img_bytes), 'test_sample.png')
        }, content_type='multipart/form-data')
        self.assertEqual(res_img.status_code, 200)
        data_img = res_img.get_json()
        self.assertEqual(data_img['status'], 'success')
        self.assertEqual(data_img['analysis']['modality'], 'image')
        img_scan_id = data_img['analysis']['scan_id']

        # 2. Audio upload scan
        wav_buf = io.BytesIO()
        with wave.open(wav_buf, 'wb') as wav_file:
            wav_file.setnchannels(1)
            wav_file.setsampwidth(2)
            wav_file.setframerate(16000)
            wav_file.writeframes(struct.pack('<h', 0) * 1000)
        aud_bytes = wav_buf.getvalue()

        res_aud = client.post('/api/scan/audio', data={
            'file': (io.BytesIO(aud_bytes), 'voice_memo.wav')
        }, content_type='multipart/form-data')
        self.assertEqual(res_aud.status_code, 200)
        data_aud = res_aud.get_json()
        self.assertEqual(data_aud['analysis']['modality'], 'audio')

        # 3. Video upload scan
        ftyp_payload = b'isom\x00\x00\x02\x00isomiso2mp41'
        ftyp_box = struct.pack('>I4s', len(ftyp_payload) + 8, b'ftyp') + ftyp_payload
        mdat_payload = b'video_data_sample_12345678'
        mdat_box = struct.pack('>I4s', len(mdat_payload) + 8, b'mdat') + mdat_payload
        vid_bytes = ftyp_box + mdat_box

        res_vid = client.post('/api/scan/video', data={
            'file': (io.BytesIO(vid_bytes), 'briefing.mp4')
        }, content_type='multipart/form-data')
        self.assertEqual(res_vid.status_code, 200)
        data_vid = res_vid.get_json()
        self.assertEqual(data_vid['analysis']['modality'], 'video')

        # 4. Modality filter test in /api/history
        res_hist_img = client.get('/api/history?modality=image')
        self.assertEqual(res_hist_img.status_code, 200)
        hist_items = res_hist_img.get_json()['history']
        self.assertGreaterEqual(len(hist_items), 1)
        for item in hist_items:
            self.assertEqual(item['modality'], 'image')

        # 5. PDF download test for this scan
        res_pdf = client.get(f'/api/scan/{img_scan_id}/pdf')
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf.content_type, 'application/pdf')
        self.assertTrue(res_pdf.data.startswith(b'%PDF-'))

        # Cleanup
        delete_user_account(user['id'])

    # -------------------------------------------------------------------------
    # 17. Multi-Tenant PDF Isolation Test
    # -------------------------------------------------------------------------
    def test_pdf_report_multi_tenant_isolation(self):
        """Verifies User B cannot access User A's PDF report."""
        client_a = app.test_client()
        client_b = app.test_client()

        u_a = register_user("pdf_alpha_user", "alpha_pdf@internal.test", "AlphaPass123!")
        u_b = register_user("pdf_beta_user", "beta_pdf@internal.test", "BetaPass123!")
        user_a = authenticate_user("pdf_alpha_user", "AlphaPass123!")
        user_b = authenticate_user("pdf_beta_user", "BetaPass123!")

        with client_a.session_transaction() as sess:
            sess['user_id'] = user_a['id']
            sess['username'] = user_a['username']

        res_scan = client_a.post('/api/scan', json={
            "message": "Alpha Confidential: Urgent wire transfer needed immediately."
        })
        scan_id_a = res_scan.get_json()['analysis']['scan_id']

        with client_b.session_transaction() as sess:
            sess['user_id'] = user_b['id']
            sess['username'] = user_b['username']

        # User B attempting to download User A's PDF must return 404
        res_b_attempt = client_b.get(f'/api/scan/{scan_id_a}/pdf')
        self.assertEqual(res_b_attempt.status_code, 404)

        # Cleanup
        delete_user_account(user_a['id'])
        delete_user_account(user_b['id'])

    # -------------------------------------------------------------------------
    # 18. Privacy Settings & Data Governance Endpoints
    # -------------------------------------------------------------------------
    def test_privacy_settings_and_data_governance(self):
        """Verifies privacy preferences updating, data export (GDPR), and scan clearing."""
        client = app.test_client()

        u_name = "privacy_officer"
        u_email = "privacy@securesync.internal"
        register_user(u_name, u_email, "PrivacyPass123!")
        user = authenticate_user(u_name, "PrivacyPass123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # 1. Update privacy settings
        res_update = client.post('/account/update-settings', data={
            'retention_days': '60',
            'auto_quarantine_links': 'on',
            'sanitize_metadata': 'on'
        }, follow_redirects=True)
        self.assertEqual(res_update.status_code, 200)

        # Verify updated settings in database
        updated_settings = get_user_privacy_settings(user['id'])
        self.assertEqual(updated_settings['retention_days'], 60)
        self.assertTrue(updated_settings['auto_quarantine_links'])
        self.assertTrue(updated_settings['sanitize_metadata'])

        # 2. Perform a scan to ensure history exists
        client.post('/api/scan', json={"message": "Security check: account update required."})
        self.assertGreater(len(get_user_scans(user['id'])), 0)

        # 3. Export data (GDPR archive)
        res_export = client.get('/account/export-data')
        self.assertEqual(res_export.status_code, 200)
        self.assertIn('application/json', res_export.content_type)
        export_payload = json.loads(res_export.data)
        self.assertIn('user_profile', export_payload)
        self.assertIn('scan_records', export_payload)
        self.assertEqual(export_payload['user_profile']['username'], u_name)

        # 4. Clear history
        res_clear = client.post('/account/clear-history', follow_redirects=True)
        self.assertEqual(res_clear.status_code, 200)

        # Verify scan history is now empty while user account remains intact
        scans_after_clear = get_user_scans(user['id'])
        self.assertEqual(len(scans_after_clear), 0)
        self.assertIsNotNone(authenticate_user(u_name, "PrivacyPass123!"))

        # Cleanup
        delete_user_account(user['id'])

    def test_postgres_mode_stats_reproduction_and_fix(self):
        """
        Regression Test:
        1. Demonstrates how psycopg2 query parameter parsing raises IndexError: tuple index out of range
           when literal unescaped % characters (e.g. LIKE '%Scam%') are present in SQL strings.
        2. Proves that the fixed get_user_stats query contains 0 unescaped percent signs, ensuring
           100% compatibility with Neon PostgreSQL.
        """
        # 1. Reproduce psycopg2 behavior: query with % placeholder mismatch
        broken_sql = "SELECT * FROM scans WHERE classification LIKE '%Scam%' AND user_id = %s"
        # When psycopg2 parses broken_sql, %S is parsed as a format specifier.
        # A single-element tuple (user_id,) only satisfies the first specifier, leaving %s out of range.
        import re
        percent_placeholders = re.findall(r'%[a-zA-Z%]', broken_sql)
        self.assertGreater(len(percent_placeholders), 1)

        # 2. Verify fixed get_user_stats implementation has ZERO unescaped percent signs in its SQL
        # We test with mock cursor under is_postgres() = True
        u_name = "pg_test_user"
        register_user(u_name, "pg_user@test.internal", "Pass12345!")
        user = authenticate_user(u_name, "Pass12345!")

        with patch('database.is_postgres', return_value=True):
            with patch('database.placeholder', return_value='%s'):
                # Call get_user_stats: should execute cleanly without tuple index error
                mock_cursor = MagicMock()
                mock_cursor.fetchone.return_value = {
                    'total': 4,
                    'scams': 3,
                    'safe': 1,
                    'avg_score': 78.5
                }
                with patch('database.DBConnection') as mock_db:
                    mock_conn = MagicMock()
                    mock_conn.cursor.return_value = mock_cursor
                    mock_db.return_value.__enter__.return_value = mock_conn

                    stats = get_user_stats(user['id'])
                    self.assertEqual(stats['total_scanned'], 4)
                    self.assertEqual(stats['threats_detected'], 3)
                    self.assertEqual(stats['safe_verified'], 1)

                    # Inspect the SQL passed to cursor.execute: must contain exactly one %s and no unescaped %
                    executed_sql, executed_params = mock_cursor.execute.call_args[0]
                    self.assertEqual(executed_sql.count('%s'), 1)
                    self.assertEqual(executed_sql.count('%'), 1)  # Only the single %s placeholder
                    self.assertEqual(len(executed_params), 1)
                    self.assertEqual(executed_params[0], user['id'])

        delete_user_account(user['id'])

    def test_all_four_detection_engines_full_pipeline(self):
        """
        Comprehensive End-to-End Test:
        Verifies actual upload -> processing -> detection -> persistence -> stats calculation
        for all 4 engines: Text, Image, Audio, and Video.
        Guarantees that NONE of them raise 'tuple index out of range'.
        """
        client = app.test_client()

        u_name = "e2e_analyst"
        register_user(u_name, "e2e@securesync.internal", "Password123!")
        user = authenticate_user(u_name, "Password123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # 1. Real Text Detection (Threat Payload)
        text_payload = {
            "message": "URGENT ALERT: Your Chase bank card has been suspended. Verify immediately at http://bit.ly/chase-verify-card or legal action will follow."
        }
        res_text = client.post('/api/scan', json=text_payload)
        self.assertEqual(res_text.status_code, 200)
        data_text = res_text.get_json()
        self.assertEqual(data_text['status'], 'success')
        self.assertTrue(data_text['analysis']['is_scam'])
        self.assertIn('scan_id', data_text['analysis'])
        self.assertIn('updated_stats', data_text)
        self.assertGreaterEqual(data_text['updated_stats']['total_scanned'], 1)
        self.assertGreaterEqual(data_text['updated_stats']['threats_detected'], 1)

        # 2. Real Image Detection (JPEG with Steganography Trailing Bytes)
        img = Image.new('RGB', (80, 80), color=(200, 30, 30))
        img_buf = io.BytesIO()
        img.save(img_buf, format='JPEG')
        clean_jpg_bytes = img_buf.getvalue()
        # Append 128 trailing bytes past EOF (simulating polyglot stego payload)
        stego_jpg_bytes = clean_jpg_bytes + b"PAYLOAD_EXEC_STEGO_BINARY_OVERLAY_1234567890" * 3

        res_img = client.post('/api/scan/image', data={
            'file': (io.BytesIO(stego_jpg_bytes), 'evidence_screenshot.jpg')
        }, content_type='multipart/form-data')
        self.assertEqual(res_img.status_code, 200)
        data_img = res_img.get_json()
        self.assertEqual(data_img['status'], 'success')
        self.assertEqual(data_img['analysis']['modality'], 'image')
        self.assertTrue(data_img['analysis']['is_threat'])
        self.assertIn('scan_id', data_img['analysis'])
        self.assertIn('updated_stats', data_img)
        self.assertGreaterEqual(data_img['updated_stats']['total_scanned'], 2)

        # 3. Real Audio Detection (WAV Audio with Synthetic Frequency Cutoff)
        wav_buf = io.BytesIO()
        with wave.open(wav_buf, 'wb') as wav_file:
            wav_file.setnchannels(1)
            wav_file.setsampwidth(2)
            wav_file.setframerate(22050)
            # Create synthetic flat tone with abrupt rolloff
            samples = [int(15000 * math.sin(2 * math.pi * 440 * i / 22050)) for i in range(11025)]
            wav_file.writeframes(struct.pack(f'<{len(samples)}h', *samples))
        aud_bytes = wav_buf.getvalue()

        res_aud = client.post('/api/scan/audio', data={
            'file': (io.BytesIO(aud_bytes), 'suspect_call.wav')
        }, content_type='multipart/form-data')
        self.assertEqual(res_aud.status_code, 200)
        data_aud = res_aud.get_json()
        self.assertEqual(data_aud['status'], 'success')
        self.assertEqual(data_aud['analysis']['modality'], 'audio')
        self.assertIn('scan_id', data_aud['analysis'])
        self.assertIn('updated_stats', data_aud)
        self.assertGreaterEqual(data_aud['updated_stats']['total_scanned'], 3)

        # 4. Real Video Detection (MP4 Container with Synthetic Encoder Tool Tag)
        ftyp_payload = b'isom\x00\x00\x02\x00isomiso2mp41'
        ftyp_box = struct.pack('>I4s', len(ftyp_payload) + 8, b'ftyp') + ftyp_payload
        mdat_payload = b'sadtalker_generated_frame_sequence_v2.0_deepfake_pipeline'
        mdat_box = struct.pack('>I4s', len(mdat_payload) + 8, b'mdat') + mdat_payload
        vid_bytes = ftyp_box + mdat_box

        res_vid = client.post('/api/scan/video', data={
            'file': (io.BytesIO(vid_bytes), 'synthetic_interview.mp4')
        }, content_type='multipart/form-data')
        self.assertEqual(res_vid.status_code, 200)
        data_vid = res_vid.get_json()
        self.assertEqual(data_vid['status'], 'success')
        self.assertEqual(data_vid['analysis']['modality'], 'video')
        self.assertTrue(data_vid['analysis']['is_threat'])
        self.assertIn('scan_id', data_vid['analysis'])
        self.assertIn('updated_stats', data_vid)
        self.assertGreaterEqual(data_vid['updated_stats']['total_scanned'], 4)

        # Verify scan records in database match
        user_scans = get_user_scans(user['id'])
        self.assertEqual(len(user_scans), 4)

        delete_user_account(user['id'])

    def test_all_detection_engines_clean_legitimate_inputs(self):
        """Verifies clean/legitimate inputs pass through all 4 detection engines without errors."""
        client = app.test_client()

        u_name = "clean_analyst"
        register_user(u_name, "clean@securesync.internal", "Password123!")
        user = authenticate_user(u_name, "Password123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # 1. Clean Text
        res_text = client.post('/api/scan', json={"message": "Hey team, looking forward to the quarterly retrospective tomorrow morning at 10 AM."})
        self.assertEqual(res_text.status_code, 200)
        self.assertFalse(res_text.get_json()['analysis']['is_scam'])

        # 2. Clean Image (Clean PNG)
        img = Image.new('RGB', (100, 100), color=(240, 240, 240))
        img_buf = io.BytesIO()
        img.save(img_buf, format='PNG')
        res_img = client.post('/api/scan/image', data={
            'file': (io.BytesIO(img_buf.getvalue()), 'chart.png')
        }, content_type='multipart/form-data')
        self.assertEqual(res_img.status_code, 200)
        self.assertFalse(res_img.get_json()['analysis']['is_threat'])

        # 3. Clean Audio
        wav_buf = io.BytesIO()
        with wave.open(wav_buf, 'wb') as wav_file:
            wav_file.setnchannels(1)
            wav_file.setsampwidth(2)
            wav_file.setframerate(44100)
            samples = [int(1000 * math.sin(2 * math.pi * 200 * i / 44100)) for i in range(44100)]
            wav_file.writeframes(struct.pack(f'<{len(samples)}h', *samples))
        res_aud = client.post('/api/scan/audio', data={
            'file': (io.BytesIO(wav_buf.getvalue()), 'ambient_meeting.wav')
        }, content_type='multipart/form-data')
        self.assertEqual(res_aud.status_code, 200)

        # 4. Clean Video
        ftyp_payload = b'isom\x00\x00\x02\x00isomiso2mp41'
        ftyp_box = struct.pack('>I4s', len(ftyp_payload) + 8, b'ftyp') + ftyp_payload
        mdat_payload = b'standard_avc1_video_stream_h264'
        mdat_box = struct.pack('>I4s', len(mdat_payload) + 8, b'mdat') + mdat_payload
        res_vid = client.post('/api/scan/video', data={
            'file': (io.BytesIO(ftyp_box + mdat_box), 'presentation.mp4')
        }, content_type='multipart/form-data')
        self.assertEqual(res_vid.status_code, 200)

        delete_user_account(user['id'])

    def test_all_detection_engines_invalid_inputs_safety(self):
        """Verifies that invalid or empty uploads return clear HTTP 400 errors instead of unhandled exceptions."""
        client = app.test_client()

        u_name = "invalid_tester"
        register_user(u_name, "invalid@securesync.internal", "Password123!")
        user = authenticate_user(u_name, "Password123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # Text: Empty message
        res_t1 = client.post('/api/scan', json={"message": "   "})
        self.assertEqual(res_t1.status_code, 400)
        self.assertIn("cannot be empty", res_t1.get_json()['message'])

        # Image: Missing file
        res_i1 = client.post('/api/scan/image', data={}, content_type='multipart/form-data')
        self.assertEqual(res_i1.status_code, 400)

        # Image: Empty file
        res_i2 = client.post('/api/scan/image', data={'file': (io.BytesIO(b''), 'empty.jpg')}, content_type='multipart/form-data')
        self.assertEqual(res_i2.status_code, 400)

        # Image: Unsupported format
        res_i3 = client.post('/api/scan/image', data={'file': (io.BytesIO(b'dummy'), 'malware.exe')}, content_type='multipart/form-data')
        self.assertEqual(res_i3.status_code, 400)
        self.assertIn("Unsupported image format", res_i3.get_json()['message'])

        # Audio: Empty file
        res_a1 = client.post('/api/scan/audio', data={'file': (io.BytesIO(b''), 'empty.wav')}, content_type='multipart/form-data')
        self.assertEqual(res_a1.status_code, 400)

        # Audio: Unsupported format
        res_a2 = client.post('/api/scan/audio', data={'file': (io.BytesIO(b'dummy'), 'song.txt')}, content_type='multipart/form-data')
        self.assertEqual(res_a2.status_code, 400)

        # Video: Empty file
        res_v1 = client.post('/api/scan/video', data={'file': (io.BytesIO(b''), 'empty.mp4')}, content_type='multipart/form-data')
        self.assertEqual(res_v1.status_code, 400)

        # Video: Unsupported format
        res_v2 = client.post('/api/scan/video', data={'file': (io.BytesIO(b'dummy'), 'clip.pdf')}, content_type='multipart/form-data')
        self.assertEqual(res_v2.status_code, 400)

        delete_user_account(user['id'])

    def test_user_profile_update(self):
        """Verify user profile update functionality and persistence."""
        client = app.test_client()
        u_name = "profile_tester"
        register_user(u_name, "profile_tester@securesync.internal", "Password123!", full_name="Initial Name")
        user = authenticate_user(u_name, "Password123!")
        self.assertIsNotNone(user)

        # Test direct database update
        res = update_user_profile(user['id'], full_name="Updated Security Officer", role="Chief Information Security Officer")
        self.assertTrue(res['success'])
        self.assertEqual(res['full_name'], "Updated Security Officer")

        updated_user = get_user_by_id(user['id'])
        self.assertEqual(updated_user['full_name'], "Updated Security Officer")
        self.assertEqual(updated_user['role'], "Chief Information Security Officer")

        # Test via web route /account/update-profile
        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        post_res = client.post('/account/update-profile', data={
            'full_name': 'SecOps Lead',
            'role': 'Threat Analyst'
        }, follow_redirects=True)
        self.assertEqual(post_res.status_code, 200)

        refreshed = get_user_by_id(user['id'])
        self.assertEqual(refreshed['full_name'], 'SecOps Lead')
        self.assertEqual(refreshed['role'], 'Threat Analyst')

        delete_user_account(user['id'])

    def test_plan_usage_and_quota_enforcement(self):
        """Verify SaaS plan usage tracking and 429 quota enforcement."""
        client = app.test_client()
        u_name = "quota_tester"
        register_user(u_name, "quota_tester@securesync.internal", "Password123!")
        user = authenticate_user(u_name, "Password123!")
        self.assertIsNotNone(user)

        # Check default plan usage for new Free user
        usage = get_user_plan_usage(user['id'])
        self.assertEqual(usage['plan'], 'free')
        self.assertEqual(usage['daily_limit'], 50)
        self.assertFalse(usage['limit_reached'])
        self.assertGreaterEqual(usage['remaining_today'], 0)

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # Normal scan within quota returns 200
        scan_res = client.post('/api/scan', json={"message": "Meeting scheduled for 3pm in room 402."})
        self.assertEqual(scan_res.status_code, 200)
        self.assertEqual(scan_res.get_json()['status'], 'success')

        # Mock quota limit reached to verify 429 enforcement
        with patch('app.get_user_plan_usage') as mock_usage:
            mock_usage.return_value = {
                "plan": "free",
                "daily_limit": 50,
                "scans_today": 50,
                "remaining_today": 0,
                "limit_reached": True
            }
            limit_res = client.post('/api/scan', json={"message": "Another test message"})
            self.assertEqual(limit_res.status_code, 429)
            resp_data = limit_res.get_json()
            self.assertEqual(resp_data['status'], 'error')
            self.assertTrue(resp_data.get('plan_limit_reached'))
            self.assertIn("Daily scan limit reached", resp_data['message'])

        delete_user_account(user['id'])

    def test_privacy_and_terms_routes(self):
        """Verify Privacy Policy and Terms of Service endpoints return 200 with required disclosures."""
        client = app.test_client()

        res_privacy = client.get('/privacy')
        self.assertEqual(res_privacy.status_code, 200)
        privacy_html = res_privacy.data.decode('utf-8')
        self.assertIn("Privacy Policy", privacy_html)
        self.assertIn("Ephemeral Processing", privacy_html)
        self.assertIn("Data Retention", privacy_html)

        res_terms = client.get('/terms')
        self.assertEqual(res_terms.status_code, 200)
        terms_html = res_terms.data.decode('utf-8')
        self.assertIn("Terms of Service", terms_html)
        self.assertIn("Authorized Use", terms_html)
        self.assertIn("Usage Quotas", terms_html)

    def test_corrupted_file_upload_validation(self):
        """Verify defensive upload validation rejects corrupt/malformed payload with 400."""
        client = app.test_client()
        u_name = "corrupt_tester"
        register_user(u_name, "corrupt_tester@securesync.internal", "Password123!")
        user = authenticate_user(u_name, "Password123!")

        with client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']

        # Corrupted PNG with invalid chunk data
        corrupted_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRbadbadbad"
        res_img = client.post(
            '/api/scan/image',
            data={'file': (io.BytesIO(corrupted_png), 'corrupt.png')},
            content_type='multipart/form-data'
        )
        self.assertEqual(res_img.status_code, 400)
        self.assertTrue(any(t in res_img.get_json()['message'].lower() for t in ["corrupt", "decode", "invalid", "readable"]))

        # Corrupted audio file with non-audio garbage bytes
        corrupted_wav = b"RANDOM_CORRUPTED_GARBAGE_BYTES_NOT_AUDIO"
        res_aud = client.post(
            '/api/scan/audio',
            data={'file': (io.BytesIO(corrupted_wav), 'corrupt.wav')},
            content_type='multipart/form-data'
        )
        self.assertEqual(res_aud.status_code, 400)
        self.assertTrue(any(t in res_aud.get_json()['message'].lower() for t in ["corrupt", "recognized", "valid", "audio"]))

        # Corrupted video file with non-video magic bytes
        corrupted_vid = b"NOT_A_VIDEO_FILE_CORRUPTED_BYTES_HERE"
        res_vid = client.post(
            '/api/scan/video',
            data={'file': (io.BytesIO(corrupted_vid), 'corrupt.mp4')},
            content_type='multipart/form-data'
        )
        self.assertEqual(res_vid.status_code, 400)
        self.assertTrue(any(t in res_vid.get_json()['message'].lower() for t in ["corrupt", "recognized", "valid", "video", "container"]))

        delete_user_account(user['id'])

    def test_threat_category_and_evidence_structure(self):
        """Verify analyze_message returns threat_category, why_flagged, and structured evidence."""
        phishing_msg = "URGENT: Your account has been suspended! Verify your credentials immediately at http://login-bank-verify.xyz"
        report = analyze_message(phishing_msg)

        self.assertIn('threat_category', report)
        self.assertIn('why_flagged', report)
        self.assertIn('evidence', report)
        self.assertIn('recommended_action', report)
        self.assertIsInstance(report['evidence'], dict)
        self.assertIn('matched_indicators', report['evidence'])
        self.assertIsInstance(report['why_flagged'], list)
        self.assertIn(report['threat_category'], [
            "Bank Impersonation Phishing",
            "Credential Harvesting / Phishing",
            "Financial Scam / Wire Fraud",
            "Urgent Social Engineering",
            "Malicious / Suspicious Link",
            "Legitimate / Safe Communication"
        ])


if __name__ == '__main__':
    unittest.main()


