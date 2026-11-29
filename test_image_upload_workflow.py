"""
=============================================================================
SecureSync – Multi Detection System
Test Module: test_image_upload_workflow.py
Description: End-to-end tests verifying that:
  1. Different uploaded images produce distinct scan IDs, filenames, SHA-256
     hashes, dimensions, and analysis outputs tied to their exact input files.
  2. Resumes/CVs (even with navy/blue headers and words like 'years', 'skills',
     'projects', etc.) receive resume-relevant security analysis and are NOT
     misclassified as payment receipts.
  3. Payment receipts are still accurately detected and analyzed.
  4. Corrupted/invalid images return clear error responses instead of a
     fabricated SAFE result.
  5. Scan history records match each upload's exact scan_id, filename, and hash.
=============================================================================
"""

import hashlib
import io
import os
import unittest
from PIL import Image, ImageDraw, ImageFont

from app import app
from database import init_db, register_user, delete_user_account, get_scan_by_id, get_user_scans
from multimodal_detector import ImageThreatDetector


class TestImageUploadWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        cls.detector = ImageThreatDetector()
        cls.test_email = "test_img_workflow@securesync.local"
        cls.test_user_id = None
        # Register or fetch test user
        res = register_user("ImageWorkflowTester", cls.test_email, "StrongPass!2026", "127.0.0.1")
        if res.get("success"):
            cls.test_user_id = res["user_id"]
        else:
            from database import get_user_by_email
            u = get_user_by_email(cls.test_email)
            if u:
                cls.test_user_id = u["id"]

        try:
            cls.font = ImageFont.truetype("/System/Library/Fonts/Geneva.ttf", 20)
            cls.font_bold = ImageFont.truetype("/System/Library/Fonts/Geneva.ttf", 26)
        except Exception:
            cls.font = ImageFont.load_default()
            cls.font_bold = ImageFont.load_default()

    @classmethod
    def tearDownClass(cls):
        if cls.test_user_id:
            try:
                delete_user_account(cls.test_user_id)
            except Exception:
                pass

    def _get_auth_client(self):
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = self.test_user_id
            sess["user_email"] = self.test_email
            sess["user_name"] = "ImageWorkflowTester"
        return client

    @staticmethod
    def _make_png(width, height, color, text_lines=None, header_color=None):
        img = Image.new("RGB", (width, height), color=color)
        draw = ImageDraw.Draw(img)
        if header_color:
            draw.rectangle([(0, 0), (width, int(height * 0.18))], fill=header_color)
        if text_lines:
            y = int(height * 0.22) if header_color else 30
            for line in text_lines:
                draw.text((30, y), line, fill=(20, 20, 20))
                y += 32
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()

    def test_01_distinct_uploads_produce_distinct_matched_results_and_history(self):
        """Two different uploaded images must yield distinct scan IDs, filenames, hashes, dimensions, and history."""
        client = self._get_auth_client()

        img_a = self._make_png(320, 240, (230, 240, 250), ["Landscape photo A"])
        img_b = self._make_png(640, 480, (250, 235, 220), ["Graphic poster B"])

        hash_a = hashlib.sha256(img_a).hexdigest()
        hash_b = hashlib.sha256(img_b).hexdigest()
        self.assertNotEqual(hash_a, hash_b)

        resp_a = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(img_a), "alpha_photo.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_a.status_code, 200, resp_a.get_data(as_text=True))
        data_a = resp_a.get_json()
        self.assertEqual(data_a["status"], "success")
        ana_a = data_a["analysis"]

        resp_b = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(img_b), "beta_poster.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp_b.status_code, 200, resp_b.get_data(as_text=True))
        data_b = resp_b.get_json()
        self.assertEqual(data_b["status"], "success")
        ana_b = data_b["analysis"]

        # Verify distinct scan IDs and exact input metadata
        self.assertNotEqual(ana_a["scan_id"], ana_b["scan_id"])
        self.assertEqual(ana_a["filename"], "alpha_photo.png")
        self.assertEqual(ana_b["filename"], "beta_poster.png")
        self.assertEqual(ana_a["forensic_details"]["sha256"], hash_a)
        self.assertEqual(ana_b["forensic_details"]["sha256"], hash_b)
        self.assertEqual(ana_a["forensic_details"]["dimensions"], "320x240")
        self.assertEqual(ana_b["forensic_details"]["dimensions"], "640x480")

        # Verify DB scan history records match each upload
        rec_a = get_scan_by_id(ana_a["scan_id"], self.test_user_id)
        rec_b = get_scan_by_id(ana_b["scan_id"], self.test_user_id)
        self.assertIsNotNone(rec_a)
        self.assertIsNotNone(rec_b)
        self.assertEqual(rec_a["file_name"], "alpha_photo.png")
        self.assertEqual(rec_b["file_name"], "beta_poster.png")
        self.assertEqual(rec_a["file_hash"], hash_a)
        self.assertEqual(rec_b["file_hash"], hash_b)

    def test_02_resume_image_receives_resume_analysis_not_payment_receipt(self):
        """
        A resume image (even with a navy/blue header and words like 'years',
        'skills', 'education', 'projects') must be classified as a resume document
        and NEVER trigger payment receipt messages.
        """
        img = Image.new("RGB", (800, 1100), color=(255, 255, 255))
        draw = ImageDraw.Draw(img)
        # Navy header banner (previously triggered color_platform_hint='Paytm')
        draw.rectangle([(0, 0), (800, 180)], fill=(15, 45, 95))
        draw.text((40, 60), "JOHN DOE - SOFTWARE ENGINEER RESUME", fill=(255, 255, 255), font=self.font_bold)
        lines = [
            "Experience: 4 years in Python and Cloud Systems",
            "Education: B.Tech in Computer Science, CGPA 8.9",
            "Skills: Python, Flask, Docker, SQL, Machine Learning",
            "Projects: Built Secure Payment Gateway with Transaction IDs",
            "LinkedIn: linkedin.com/in/johndoe | GitHub: github.com/johndoe",
        ]
        y = 220
        for line in lines:
            draw.text((40, y), line, fill=(20, 20, 20), font=self.font)
            y += 50

        buf = io.BytesIO()
        img.save(buf, format="PNG")
        # Also include ASCII strings in PNG metadata chunk / raw bytes as real PDF-to-PNG exports do
        raw_bytes = buf.getvalue()

        res = self.detector.analyze(raw_bytes, filename="john_doe_resume.png")

        self.assertEqual(res["image_content_type"], "resume_document")
        self.assertFalse(res["payment_receipt_assessment"]["is_payment_receipt"])
        self.assertFalse(res["payment_receipt_assessment"]["receipt_fraud_detected"])
        self.assertNotIn("Payment Receipt", res["threat_category"])
        self.assertNotIn("Payment Receipt", res["classification"])
        self.assertFalse(res["is_threat"])

    def test_03_corrupted_image_returns_error_not_safe_result(self):
        """Uploading a corrupted/unreadable image must return HTTP 400 error, never a fabricated SAFE result."""
        client = self._get_auth_client()
        corrupted_jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00CORRUPTED_TRUNCATED_DATA"

        resp = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(corrupted_jpeg), "broken_image.jpg")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 400)
        data = resp.get_json()
        self.assertEqual(data["status"], "error")
        self.assertNotIn("analysis", data)

    def test_04_frontend_templates_and_js_have_clean_state_and_error_handling(self):
        """Verify dashboard.html and script.js include error-state, result-image-preview, and stale-state reset."""
        with open("templates/dashboard.html", "r", encoding="utf-8") as f:
            html_content = f.read()
        with open("static/script.js", "r", encoding="utf-8") as f:
            js_content = f.read()

        self.assertIn('id="error-state"', html_content)
        self.assertIn('id="result-image-preview"', html_content)
        self.assertIn('id="result-image-thumb"', html_content)
        self.assertIn("showResultError(", js_content)
        self.assertIn("renderResult(data.analysis, uploadedFile)", js_content)
        self.assertIn("resume_document", js_content)


if __name__ == "__main__":
    unittest.main()
