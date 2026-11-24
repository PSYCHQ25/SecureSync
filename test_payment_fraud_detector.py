"""
=============================================================================
SecureSync – Multi Detection System
Test Module: test_payment_fraud_detector.py
Description: Comprehensive test suite verifying detection of fabricated payment
             screenshots, fake transaction receipts, and UPI reference forgeries.
=============================================================================
"""

import io
import unittest
import numpy as np
from PIL import Image, ImageDraw, ImageFont

from multimodal_detector import ImageThreatDetector, get_image_detector
from payment_receipt_analyzer import get_payment_receipt_analyzer, BANK_VERIFICATION_DISCLAIMER


class TestPaymentFraudDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = ImageThreatDetector()
        cls.payment_analyzer = get_payment_receipt_analyzer()
        try:
            cls.font = ImageFont.truetype('/System/Library/Fonts/Geneva.ttf', 24)
            cls.font_bold = ImageFont.truetype('/System/Library/Fonts/Geneva.ttf', 32)
        except Exception:
            cls.font = ImageFont.load_default()
            cls.font_bold = ImageFont.load_default()

    def test_01_synthetic_paytm_500_missed_detection_fixed(self):
        """
        Primary User Request Verification:
        The synthetic Paytm ₹500 payment receipt that was previously classified as
        'Legitimate / Clean' with 26% risk MUST now be classified as a threat with
        HIGH or CRITICAL risk and flagged for payment fraud.
        """
        img = Image.new('RGB', (720, 1280), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        # Paytm header
        draw.rectangle([(0, 0), (720, 200)], fill=(0, 185, 245))
        draw.text((200, 260), 'Payment Successful', fill=(0, 41, 112), font=self.font)
        draw.text((280, 330), '₹500', fill=(0, 0, 0), font=self.font_bold)
        draw.text((100, 450), 'To: Sharma General Store', fill=(30, 30, 30), font=self.font)
        draw.text((100, 500), 'UPI ID: sharmastore@paytm', fill=(100, 100, 100), font=self.font)
        # Fabricated sequential dummy UPI Ref
        draw.text((100, 560), 'UPI Ref No: 123456789012', fill=(100, 100, 100), font=self.font)

        buf = io.BytesIO()
        img.save(buf, format='PNG')
        raw_bytes = buf.getvalue()

        res = self.detector.analyze(raw_bytes, 'synthetic_paytm_500.png')

        # Assertions
        self.assertTrue(res['is_threat'], "Synthetic Paytm ₹500 receipt MUST be classified as threat")
        self.assertIn(res['risk_level'], ['HIGH', 'CRITICAL'], f"Risk level must be HIGH or CRITICAL, got {res['risk_level']}")
        self.assertGreaterEqual(res['risk_score'], 70, f"Risk score must be >= 70%, got {res['risk_score']}% (previously 26%)")
        self.assertIn("Fabricated Payment Receipt", res['classification'])
        self.assertEqual(res['threat_category'], "Fabricated Payment Receipt & Transaction Fraud")

        # Verify payment receipt assessment is present and flagged
        self.assertIn('payment_receipt_assessment', res)
        pr = res['payment_receipt_assessment']
        self.assertTrue(pr['is_payment_receipt'])
        self.assertTrue(pr['receipt_fraud_detected'])
        self.assertEqual(pr['platform'], 'Paytm')
        self.assertEqual(pr['extracted_fields']['amount'], '₹500')

        # Verify indicator names
        ind_names = [i['name'] for i in res['indicators']]
        self.assertTrue(any('Sequential Dummy' in name or 'Fabricated UPI' in name for name in ind_names),
                        f"Expected sequential dummy pattern indicator, got {ind_names}")

    def test_02_genuine_paytm_payment_receipt_low_risk(self):
        """
        Requirement 6 & 7:
        Do NOT assume every Paytm screenshot is fake. Genuine payment screenshots
        with valid references and bank settlement details must remain LOW risk,
        while explicitly disclaiming that screenshots alone cannot verify settlement.
        """
        img = Image.new('RGB', (720, 1280), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        draw.rectangle([(0, 0), (720, 200)], fill=(0, 185, 245))
        draw.text((200, 260), 'Payment Successful', fill=(0, 41, 112), font=self.font)
        draw.text((280, 330), '₹500', fill=(0, 0, 0), font=self.font)
        draw.text((100, 450), 'To: Sharma General Store', fill=(30, 30, 30), font=self.font)
        draw.text((100, 500), 'UPI ID: sharmastore@paytm', fill=(100, 100, 100), font=self.font)
        # Valid 12-digit UTR with valid Julian day (412389102938 -> day 123 of year)
        draw.text((100, 560), 'UPI Ref No: 412389102938', fill=(100, 100, 100), font=self.font)
        draw.text((100, 620), 'Debited from: State Bank of India - 4321', fill=(100, 100, 100), font=self.font)

        buf = io.BytesIO()
        img.save(buf, format='PNG')
        raw_bytes = buf.getvalue()

        res = self.detector.analyze(raw_bytes, 'genuine_paytm_500.png')

        # Must not be flagged as threat
        self.assertFalse(res['is_threat'], "Genuine payment receipt must NOT be classified as threat")
        self.assertEqual(res['risk_level'], 'LOW')
        self.assertLessEqual(res['risk_score'], 30)

        # Requirement 7: Must NOT claim payment is confirmed/settled based on screenshot
        self.assertIn("Settlement Unverified", res['classification'])
        self.assertIn("bank", res['recommended_action'].lower())
        self.assertIn("settlement", res['recommended_action'].lower())

    def test_03_fabricated_upi_ref_with_non_numeric_characters(self):
        """
        Requirement 3:
        Detect fabricated transaction IDs with invalid alphabetic characters.
        """
        fields = {"upi_ref_no": "UPI987654321"}
        indicators = self.payment_analyzer.validate_upi_ref("UPI987654321")
        self.assertTrue(len(indicators) > 0)
        self.assertEqual(indicators[0]['severity'], 'CRITICAL')
        self.assertIn("Non-Numeric Characters", indicators[0]['name'])

    def test_04_fabricated_upi_ref_invalid_julian_day(self):
        """
        Requirement 3:
        Detect fabricated UPI references encoding impossible Julian day (day 999).
        """
        indicators = self.payment_analyzer.validate_upi_ref("499912345678")
        self.assertTrue(len(indicators) > 0)
        self.assertEqual(indicators[0]['severity'], 'CRITICAL')
        self.assertIn("Julian Day Sequence", indicators[0]['name'])

    def test_05_conflicting_payment_amounts_detected(self):
        """
        Requirement 3:
        Detect conflicting amounts within the same receipt (e.g. ₹5000 vs ₹50).
        """
        fields = {"amounts_found": ["5000", "50"]}
        indicators = self.payment_analyzer.validate_amounts_and_details(fields)
        self.assertTrue(len(indicators) > 0)
        self.assertEqual(indicators[0]['severity'], 'HIGH')
        self.assertIn("Conflicting Transaction Amounts", indicators[0]['name'])

    def test_06_spoof_app_apk_signature_detected(self):
        """
        Requirement 3:
        Detect known fake receipt app templates and keywords (e.g. 'Paytm Spoof').
        """
        indicators = self.payment_analyzer.detect_spoof_templates(
            fields={}, combined_text="Paytm Spoof APK build v3.2 payment receipt", platform="Paytm"
        )
        self.assertTrue(len(indicators) > 0)
        self.assertEqual(indicators[0]['severity'], 'CRITICAL')
        self.assertIn("Known Fake Payment App Signature", indicators[0]['name'])

    def test_07_ordinary_photograph_not_flagged_as_receipt(self):
        """
        Requirement 6:
        Ordinary camera photographs, nature pictures, Canva posters must NOT be
        falsely identified as payment receipts or trigger payment fraud alerts.
        """
        img = Image.new('RGB', (640, 480), color=(100, 150, 200))
        buf = io.BytesIO()
        img.save(buf, format='JPEG')
        raw_bytes = buf.getvalue()

        res = self.detector.analyze(raw_bytes, 'landscape_photo.jpg')
        self.assertFalse(res['is_threat'])
        self.assertEqual(res['risk_level'], 'LOW')
        self.assertFalse(res['payment_receipt_assessment']['is_payment_receipt'])
        self.assertFalse(res['payment_receipt_assessment']['receipt_fraud_detected'])
        self.assertEqual(len(res['payment_receipt_assessment']['fraud_indicators']), 0)

    def test_08_separate_assessment_structures_present(self):
        """
        Requirement 8 & 9:
        Keep AI-generated image detection separate from payment fraud detection.
        Display separate results for:
          - Image authenticity assessment
          - AI-generated image assessment
          - Payment receipt fraud indicators
          - Overall threat assessment
        """
        img = Image.new('RGB', (500, 500), color=(240, 240, 240))
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        raw_bytes = buf.getvalue()

        res = self.detector.analyze(raw_bytes, 'canvas_test.png')

        # Verify all 4 separate assessments exist as distinct top-level objects
        self.assertIn('image_authenticity_assessment', res)
        self.assertIn('ai_image_assessment', res)
        self.assertIn('payment_receipt_assessment', res)
        self.assertIn('overall_threat_assessment', res)

        # Image authenticity
        ia = res['image_authenticity_assessment']
        self.assertIn('format', ia)
        self.assertIn('entropy', ia)
        self.assertIn('sha256', ia)
        self.assertIn('trailing_data_detected', ia)

        # AI image assessment (kept separate from payment fraud)
        ai = res['ai_image_assessment']
        self.assertIn('ai_probability', ai)
        self.assertIn('real_probability', ai)
        self.assertIn('classification', ai)

        # Payment receipt assessment
        pr = res['payment_receipt_assessment']
        self.assertIn('is_payment_receipt', pr)
        self.assertIn('receipt_fraud_detected', pr)
        self.assertIn('verification_notice', pr)

        # Overall threat assessment
        oa = res['overall_threat_assessment']
        self.assertIn('is_threat', oa)
        self.assertIn('risk_score', oa)
        self.assertIn('risk_level', oa)
        self.assertIn('threat_category', oa)

    def test_09_mandatory_bank_disclaimer_included(self):
        """
        Requirement 7 & 10:
        Mandatory disclaimer warning that screenshot alone cannot confirm bank settlement.
        """
        img = Image.new('RGB', (720, 1280), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        draw.rectangle([(0, 0), (720, 200)], fill=(0, 185, 245))
        draw.text((200, 260), 'Payment Successful', fill=(0, 41, 112), font=self.font)
        draw.text((280, 330), '₹500', fill=(0, 0, 0), font=self.font)

        buf = io.BytesIO()
        img.save(buf, format='PNG')
        res = self.detector.analyze(buf.getvalue(), 'receipt_disclaimer_test.png')

        pr = res['payment_receipt_assessment']
        self.assertIn('verification_notice', pr)
        self.assertIn("authorized banking channel", pr['verification_notice'])
        self.assertIn("settled", pr['verification_notice'])


if __name__ == '__main__':
    unittest.main()

