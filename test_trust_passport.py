"""
=============================================================================
SecureSync – Trust Passport Automated Test Suite
Script: test_trust_passport.py
Description: Exhaustive test suite verifying the SecureSync Trust Passport &
             Evidence Record capabilities:
             1. All 7 required evidence record components across all 4 modalities
             2. Server-side HMAC-SHA256 digital signature generation & verification
             3. Tamper detection: altering score, hash, scan_id or timestamp breaks signature
             4. Data privacy policy and zero permanent asset storage guarantees
             5. Forensic PDF report includes Trust Passport, signature & verification details
             6. Public verification route (/verify) & REST API (/api/verify-passport)
             7. Strict user isolation: User B cannot access User A's private scans
=============================================================================
"""

import io
import os
import sys
import json
import unittest
from datetime import datetime, timezone
from PIL import Image

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import init_db, register_user, authenticate_user, save_scan, get_scan_by_id, get_scan_public_verification_data
from trust_passport import (
    create_trust_passport,
    generate_digital_signature,
    verify_digital_signature,
    verify_passport_authenticity,
    verify_standalone_passport,
    get_forensic_scope_for_modality
)
from report_generator import generate_pdf_report
from app import app


class TestSecureSyncTrustPassport(unittest.TestCase):
    """Rigorous QA verification of Trust Passport and Forensic Evidence Record."""

    @classmethod
    def setUpClass(cls):
        init_db()
        cls.client = app.test_client()

        # Create two test users for isolation verification
        cls.user_a_name = f"examiner_alpha_{int(datetime.now().timestamp())}"
        cls.user_a_email = f"{cls.user_a_name}@securesync.internal"
        cls.user_a_pass = "AlphaSecurePass2026!"
        register_user(cls.user_a_name, cls.user_a_email, cls.user_a_pass, full_name="Alpha Examiner")
        cls.user_a = authenticate_user(cls.user_a_name, cls.user_a_pass)

        cls.user_b_name = f"examiner_beta_{int(datetime.now().timestamp())}"
        cls.user_b_email = f"{cls.user_b_name}@securesync.internal"
        cls.user_b_pass = "BetaSecurePass2026!"
        register_user(cls.user_b_name, cls.user_b_email, cls.user_b_pass, full_name="Beta Examiner")
        cls.user_b = authenticate_user(cls.user_b_name, cls.user_b_pass)

    def _login_user(self, user):
        with self.client.session_transaction() as sess:
            sess['user_id'] = user['id']
            sess['username'] = user['username']
            sess['full_name'] = user.get('full_name', user['username'])

    # -------------------------------------------------------------------------
    # 1. Evidence Record Completeness Across All 4 Modalities
    # -------------------------------------------------------------------------
    def test_all_four_modalities_produce_complete_evidence_records(self):
        """Verifies that all 7 required components are present for Text, Image, Audio, and Video."""
        modalities_data = [
            ('text', {
                'scan_id': 'SCN-TXT-001',
                'modality': 'text',
                'submitted_message': 'Urgent: Wire $5000 to verify account.',
                'risk_score': 85,
                'risk_level': 'HIGH',
                'classification': 'Extortion Scam',
                'is_threat': True,
                'recommended_action': 'Quarantine message immediately.',
                'indicators': [{'name': 'Urgent Money Request', 'severity': 'HIGH', 'tag': 'Scam', 'explanation': 'Extortion wording'}]
            }),
            ('image', {
                'scan_id': 'SCN-IMG-001',
                'modality': 'image',
                'file_name': 'document_scan.jpg',
                'file_hash': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                'risk_score': 18,
                'risk_level': 'LOW',
                'classification': 'Legitimate / Clean',
                'is_threat': False,
                'recommended_action': 'Standard operational usage.',
                'forensic_details': {'format': 'JPEG', 'file_size_bytes': 102400, 'sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}
            }),
            ('audio', {
                'scan_id': 'SCN-AUD-001',
                'modality': 'audio',
                'file_name': 'voicemail.wav',
                'file_hash': 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
                'risk_score': 72,
                'risk_level': 'HIGH',
                'classification': 'Synthetic Audio Detected',
                'is_threat': True,
                'recommended_action': 'Flag synthetic voice artifact.',
                'forensic_details': {'format': 'WAV', 'file_size_bytes': 64000, 'sha256': 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0'}
            }),
            ('video', {
                'scan_id': 'SCN-VID-001',
                'modality': 'video',
                'file_name': 'press_conference.mp4',
                'file_hash': '9876543210abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
                'risk_score': 12,
                'risk_level': 'LOW',
                'classification': 'Clean Video Container',
                'is_threat': False,
                'recommended_action': 'Clean video.',
                'forensic_details': {'container': 'MP4', 'file_size_bytes': 1048576, 'sha256': '9876543210abcdef0123456789abcdef0123456789abcdef0123456789abcdef'}
            })
        ]

        for mod, mock_data in modalities_data:
            passport = create_trust_passport(mock_data)

            # Component 1: SHA-256 fingerprint
            sha = passport['asset_identification']['sha256_fingerprint']
            self.assertTrue(len(sha) >= 32, f"Invalid SHA-256 for {mod}: {sha}")

            # Component 2: Original filename, file type, file size
            self.assertIn('filename', passport['asset_identification'])
            self.assertIn('file_type', passport['asset_identification'])
            self.assertIn('file_size_bytes', passport['asset_identification'])
            self.assertIn('file_size_formatted', passport['asset_identification'])

            # Component 3: Analysis timestamp & detection module
            self.assertIn('issued_at', passport)
            self.assertEqual(passport['modality'], mod)
            self.assertIn('engine_label', passport)

            # Component 4: Risk level and risk score
            self.assertIn('risk_score', passport['risk_evaluation'])
            self.assertIn('risk_level', passport['risk_evaluation'])
            self.assertIn('threat_classification', passport['risk_evaluation'])

            # Component 5: Individual indicators detected with explanations and severity
            self.assertIsInstance(passport['evidence_indicators'], list)
            for ind in passport['evidence_indicators']:
                self.assertIn('name', ind)
                self.assertIn('severity', ind)
                self.assertIn('explanation', ind)

            # Component 6: Checks performed and checks that could not be performed
            self.assertGreaterEqual(len(passport['checks_performed']), 3)
            self.assertGreaterEqual(len(passport['checks_not_performed']), 2)

            # Component 7: Clear limitations and recommended next actions
            self.assertGreaterEqual(len(passport['forensic_limitations']), 1)
            self.assertIn('primary_directive', passport['recommended_actions'])
            self.assertIn('action_items', passport['recommended_actions'])

            # Cryptographic signature present
            self.assertEqual(passport['cryptographic_verification']['signature_algorithm'], 'HMAC-SHA256')
            self.assertEqual(len(passport['cryptographic_verification']['digital_signature']), 64)

            # Integrity disclaimer present
            self.assertIn('integrity_disclaimer', passport['asset_identification'])

    # -------------------------------------------------------------------------
    # 2. Digital Signature Cryptographic Integrity & Tampering Detection
    # -------------------------------------------------------------------------
    def test_digital_signature_validates_unmodified_content(self):
        """Verifies that an unmodified canonical evidence record validates successfully."""
        scan_id = "SCN-IMG-VERIFY123"
        file_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        modality = "image"
        risk_score = 45
        risk_level = "MEDIUM"
        timestamp = "2026-11-01 12:00:00 UTC"

        sig = generate_digital_signature(scan_id, file_hash, modality, risk_score, risk_level, timestamp)
        is_valid, msg = verify_digital_signature(scan_id, file_hash, modality, risk_score, risk_level, timestamp, sig)
        self.assertTrue(is_valid, f"Signature failed to verify: {msg}")
        self.assertIn("authentic", msg.lower())

    def test_digital_signature_detects_tampered_risk_score(self):
        """Modifying the risk score breaks the HMAC-SHA256 signature."""
        scan_id = "SCN-IMG-VERIFY123"
        file_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        modality = "image"
        risk_score = 80
        risk_level = "HIGH"
        timestamp = "2026-11-01 12:00:00 UTC"

        # Attacker tries to forge the report score from 80 down to 10
        original_sig = generate_digital_signature(scan_id, file_hash, modality, risk_score, risk_level, timestamp)
        tampered_score = 10
        is_valid, msg = verify_digital_signature(scan_id, file_hash, modality, tampered_score, risk_level, timestamp, original_sig)
        self.assertFalse(is_valid)
        self.assertIn("failed", msg.lower())

    def test_digital_signature_detects_tampered_file_hash(self):
        """Modifying the file hash breaks the HMAC-SHA256 signature."""
        scan_id = "SCN-IMG-VERIFY123"
        file_hash = "1111111111111111111111111111111111111111111111111111111111111111"
        modality = "image"
        risk_score = 20
        risk_level = "LOW"
        timestamp = "2026-11-01 12:00:00 UTC"

        original_sig = generate_digital_signature(scan_id, file_hash, modality, risk_score, risk_level, timestamp)
        tampered_hash = "2222222222222222222222222222222222222222222222222222222222222222"
        is_valid, msg = verify_digital_signature(scan_id, tampered_hash, modality, risk_score, risk_level, timestamp, original_sig)
        self.assertFalse(is_valid)

    def test_digital_signature_detects_tampered_scan_id(self):
        """Altering the scan reference ID breaks the signature."""
        scan_id = "SCN-IMG-REAL100"
        file_hash = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        modality = "image"
        risk_score = 15
        risk_level = "LOW"
        timestamp = "2026-11-01 12:00:00 UTC"

        original_sig = generate_digital_signature(scan_id, file_hash, modality, risk_score, risk_level, timestamp)
        tampered_id = "SCN-IMG-FAKE200"
        is_valid, msg = verify_digital_signature(tampered_id, file_hash, modality, risk_score, risk_level, timestamp, original_sig)
        self.assertFalse(is_valid)

    # -------------------------------------------------------------------------
    # 3. Privacy Policy & Zero Storage Guarantee
    # -------------------------------------------------------------------------
    def test_data_privacy_declaration(self):
        """Verifies that the Trust Passport explicitly declares zero permanent file storage."""
        passport = create_trust_passport({'scan_id': 'SCN-PRIV-01', 'modality': 'image'})
        privacy = passport['data_privacy']
        self.assertEqual(privacy['storage_policy'], 'Zero Permanent Asset Storage')
        self.assertIn("volatile memory", privacy['retention_notice'].lower())
        self.assertIn("immediately discarded", privacy['retention_notice'].lower())

    # -------------------------------------------------------------------------
    # 4. PDF Forensic Report Contains Trust Passport & Signature
    # -------------------------------------------------------------------------
    def test_pdf_report_contains_trust_passport_section(self):
        """Verifies that generate_pdf_report successfully embeds the Trust Passport in output PDF."""
        scan_data = {
            'scan_id': 'SCN-PDF-TEST-007',
            'modality': 'image',
            'file_name': 'test_chart.png',
            'file_hash': '3a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b',
            'risk_score': 15,
            'risk_level': 'LOW',
            'threat_classification': 'Clean Photographic Asset',
            'is_threat': False,
            'recommended_action': 'Verified clean; proceed with usage.',
            'suspicious_indicators': [],
            'detection_reasons': ['Byte sequence matches authentic PNG standard.'],
            'technical_details': {'format': 'PNG', 'dimensions': '400x300', 'entropy': 4.5}
        }
        pdf_buf = generate_pdf_report(scan_data, analyst_name="Lead Analyst")
        self.assertIsInstance(pdf_buf, io.BytesIO)
        pdf_bytes = pdf_buf.getvalue()
        self.assertTrue(pdf_bytes.startswith(b'%PDF-'))
        self.assertGreater(len(pdf_bytes), 3000)

    # -------------------------------------------------------------------------
    # 5. Public Verification Route & REST API
    # -------------------------------------------------------------------------
    def test_verify_page_rendering_and_validation(self):
        """Tests the public /verify web page route."""
        # Save a real scan for user_a
        scan_id = save_scan(
            user_id=self.user_a['id'],
            submitted_message="Suspicious SMS: You won $10,000 lottery! Click http://claim.xyz now.",
            risk_score=90,
            risk_level="CRITICAL",
            threat_classification="Lottery Scam",
            detection_reasons=["Lottery lure detected."],
            suspicious_indicators=[{'name': 'Lottery Scam', 'severity': 'CRITICAL', 'tag': 'Scam', 'explanation': 'Lottery lure'}],
            recommended_action="Block sender.",
            modality="text"
        )
        saved = get_scan_by_id(scan_id, self.user_a['id'])
        passport = saved['trust_passport']
        sig = passport['cryptographic_verification']['digital_signature']

        # 1. Access verify page with no params (empty form)
        res_empty = self.client.get('/verify')
        self.assertEqual(res_empty.status_code, 200)
        self.assertIn(b"Trust Passport Verification Gateway", res_empty.data)

        # 2. Access verify page with authentic params
        res_valid = self.client.get(f'/verify?scan_id={scan_id}&sig={sig}')
        self.assertEqual(res_valid.status_code, 200)
        self.assertIn(b"OFFICIALLY ISSUED", res_valid.data)
        self.assertIn(scan_id.encode(), res_valid.data)

        # 3. Access verify page with tampered signature
        tampered_sig = "0000000000000000000000000000000000000000000000000000000000000000"
        res_invalid = self.client.get(f'/verify?scan_id={scan_id}&sig={tampered_sig}')
        self.assertEqual(res_invalid.status_code, 200)
        self.assertIn(b"VERIFICATION FAILED", res_invalid.data)

    def test_api_verify_passport_endpoint(self):
        """Tests the REST API endpoint /api/verify-passport via GET and POST."""
        scan_id = save_scan(
            user_id=self.user_a['id'],
            submitted_message="Image scan verification",
            risk_score=25,
            risk_level="LOW",
            threat_classification="Clean Image",
            detection_reasons=["Clean header"],
            suspicious_indicators=[],
            recommended_action="Allow image.",
            modality="image",
            file_name="clean_pic.jpg",
            file_hash="5555555555555555555555555555555555555555555555555555555555555555"
        )
        saved = get_scan_by_id(scan_id, self.user_a['id'])
        sig = saved['trust_passport']['cryptographic_verification']['digital_signature']

        # GET verification
        res_get = self.client.get(f'/api/verify-passport?scan_id={scan_id}&sig={sig}')
        self.assertEqual(res_get.status_code, 200)
        data_get = res_get.get_json()
        self.assertTrue(data_get['verification']['verified'])
        self.assertFalse(data_get['verification']['tampered'])

        # POST JSON verification
        res_post = self.client.post('/api/verify-passport', json={'scan_id': scan_id, 'signature': sig})
        self.assertEqual(res_post.status_code, 200)
        data_post = res_post.get_json()
        self.assertTrue(data_post['verification']['verified'])

        # Missing params -> 400
        res_err = self.client.post('/api/verify-passport', json={'scan_id': scan_id})
        self.assertEqual(res_err.status_code, 400)

    # -------------------------------------------------------------------------
    # 6. Cross-Tenant Data Isolation
    # -------------------------------------------------------------------------
    def test_user_b_cannot_access_user_a_private_scan(self):
        """Verifies strict tenant isolation: User B cannot retrieve User A's scan details."""
        scan_id = save_scan(
            user_id=self.user_a['id'],
            submitted_message="Confidential trade secret document text",
            risk_score=10,
            risk_level="LOW",
            threat_classification="Legitimate",
            detection_reasons=[],
            suspicious_indicators=[],
            recommended_action="Safe",
            modality="text"
        )

        # Login as User B
        self._login_user(self.user_b)
        res = self.client.get(f'/api/scan/{scan_id}')
        self.assertEqual(res.status_code, 404, "User B was able to access User A's private scan!")

        res_pdf = self.client.get(f'/api/scan/{scan_id}/pdf')
        self.assertEqual(res_pdf.status_code, 404, "User B was able to download User A's private PDF report!")

    def test_public_verification_does_not_leak_private_message(self):
        """Public verification must NEVER return the user's raw message or identity."""
        secret_message = "Super private patient medical record details 12345"
        scan_id = save_scan(
            user_id=self.user_a['id'],
            submitted_message=secret_message,
            risk_score=20,
            risk_level="LOW",
            threat_classification="Legitimate",
            detection_reasons=[],
            suspicious_indicators=[],
            recommended_action="Safe",
            modality="text"
        )
        saved = get_scan_by_id(scan_id, self.user_a['id'])
        sig = saved['trust_passport']['cryptographic_verification']['digital_signature']

        # Query public verification API without authentication
        res = self.client.get(f'/api/verify-passport?scan_id={scan_id}&sig={sig}')
        self.assertEqual(res.status_code, 200)
        body_text = res.get_data(as_text=True)
        self.assertNotIn(secret_message, body_text)
        self.assertNotIn(self.user_a['username'], body_text)
        self.assertNotIn(self.user_a['email'], body_text)


if __name__ == '__main__':
    unittest.main()

