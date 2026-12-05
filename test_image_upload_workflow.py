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
            sess["_csrf_token"] = "test-workflow-csrf-token"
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
            headers={"X-CSRF-Token": "test-workflow-csrf-token"},
        )
        self.assertEqual(resp_a.status_code, 200, resp_a.get_data(as_text=True))
        data_a = resp_a.get_json()
        self.assertEqual(data_a["status"], "success")
        ana_a = data_a["analysis"]

        resp_b = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(img_b), "beta_poster.png")},
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": "test-workflow-csrf-token"},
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
            headers={"X-CSRF-Token": "test-workflow-csrf-token"},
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
        self.assertIn('id="simple-category-pill"', html_content)
        self.assertIn('id="simple-hero-conclusion"', html_content)
        self.assertIn('id="detailed-analysis-list"', html_content)
        self.assertIn('id="positive-findings-list"', html_content)
        self.assertIn("showResultError(", js_content)
        self.assertIn("renderResult(data.analysis, uploadedFile)", js_content)
        self.assertIn("resume_document", js_content)

    def test_05_resume_with_currency_symbols_and_blue_header_no_payment_warning(self):
        """Resume containing ₹, INR, Rs, and a navy/purple header must NOT trigger Payment Verification Notice."""
        raw_bytes = self._make_png(
            800, 1000, (255, 255, 255),
            text_lines=[
                "CURRICULUM VITAE - SOFTWARE ENGINEER",
                "Experience: 3 years building distributed infrastructure",
                "Skills: Python, Flask, PostgreSQL, Docker",
                "Projects: E-commerce checkout supporting Rs 5000, INR 12000, ₹999",
                "Education: B.Tech CS, CGPA 8.8 | linkedin.com/in/dev",
            ],
            header_color=(15, 45, 95),
        )
        res = self.detector.analyze(raw_bytes, filename="RESUME.png")
        self.assertEqual(res["image_content_type"], "resume_document")
        self.assertFalse(res["payment_receipt_assessment"]["is_payment_receipt"])
        self.assertFalse(res["is_threat"])

    def test_06_certificate_and_document_screenshot_no_payment_warning(self):
        """Certificates and normal document screenshots must NOT be classified as payment receipts."""
        cert_bytes = self._make_png(
            900, 650, (255, 252, 245),
            text_lines=[
                "CERTIFICATE OF ACHIEVEMENT",
                "This is to certify that Akarshan Sharma",
                "has successfully completed Cybersecurity Engineering",
                "Awarded on 2026-12-05 | Authorized Signature",
            ],
            header_color=(90, 30, 140),  # purple header
        )
        cert_res = self.detector.analyze(cert_bytes, filename="course_certificate.png")
        self.assertEqual(cert_res["image_content_type"], "certificate_document")
        self.assertFalse(cert_res["payment_receipt_assessment"]["is_payment_receipt"])

        doc_bytes = self._make_png(
            800, 600, (248, 250, 252),
            text_lines=[
                "Quarterly Infrastructure Architecture Notes",
                "Distributed services latency dropped by 40% across years",
                "Natural language processing pipeline overview",
            ],
            header_color=(0, 180, 240),  # cyan header
        )
        doc_res = self.detector.analyze(doc_bytes, filename="architecture_notes.png")
        self.assertFalse(doc_res["payment_receipt_assessment"]["is_payment_receipt"])
        self.assertFalse(doc_res["is_threat"])

    def test_07_genuine_payment_qr_phish_and_stego_still_work(self):
        """Verify genuine payment receipt, suspicious QR code, and hidden stego payload detection still work."""
        # 1. Genuine payment receipt (drawn with readable font)
        pay_img = Image.new("RGB", (720, 1280), color=(255, 255, 255))
        pay_draw = ImageDraw.Draw(pay_img)
        pay_draw.rectangle([(0, 0), (720, 200)], fill=(0, 185, 245))
        pay_draw.text((200, 260), "Payment Successful", fill=(0, 41, 112), font=self.font)
        pay_draw.text((280, 330), "₹500", fill=(0, 0, 0), font=self.font_bold)
        pay_draw.text((100, 450), "To: Sharma Store", fill=(30, 30, 30), font=self.font)
        pay_draw.text((100, 500), "UPI ID: sharmastore@paytm", fill=(100, 100, 100), font=self.font)
        pay_draw.text((100, 560), "UPI Ref No: 412389102938", fill=(100, 100, 100), font=self.font)
        pay_draw.text((100, 620), "Debited from: State Bank of India - 4321", fill=(100, 100, 100), font=self.font)
        pay_buf = io.BytesIO()
        pay_img.save(pay_buf, format="PNG")
        pay_res = self.detector.analyze(pay_buf.getvalue(), filename="upi_receipt.png")
        self.assertTrue(pay_res["payment_receipt_assessment"]["is_payment_receipt"])
        self.assertEqual(pay_res["image_content_type"], "payment_receipt")

        # 2. Suspicious QR code (quishing)
        from qr_analyzer import QRCodeAnalyzer
        qr_bytes = QRCodeAnalyzer.generate_qr_image("https://chase-security-verify.top/login")
        qr_res = self.detector.analyze(qr_bytes, filename="suspect_qr.png")
        self.assertTrue(qr_res["forensic_details"]["qr_detected"])
        self.assertTrue(qr_res["is_threat"])

        # 3. Hidden malicious trailing payload (steganography)
        base_img = self._make_png(200, 200, (240, 240, 240), ["Normal cover image"])
        stego_bytes = base_img + b"<?php eval($_POST['cmd']); ?>" * 4
        stego_res = self.detector.analyze(stego_bytes, filename="cover_stego.png")
        self.assertTrue(stego_res["forensic_details"]["trailing_data_detected"])
        self.assertTrue(stego_res["is_threat"])

    def test_08_end_to_end_http_resume_with_salary_dates_and_payment_receipt(self):
        """
        End-to-end /api/scan/image test verifying:
          - A resume with salary figures, ₹ symbols, dates, and blue header returns
            resume_document classification with ZERO payment warnings.
          - An identity document returns identity_document with ZERO payment warnings.
          - A genuine payment screenshot returns payment_receipt classification.
        """
        client = self._get_auth_client()
        headers = {"X-CSRF-Token": "test-workflow-csrf-token"}

        # 1. Resume with salary, ₹, dates, blue header via HTTP upload
        res_img = self._make_png(
            850, 1100, (255, 255, 255),
            text_lines=[
                "AKARSHAN SHARMA - RESUME",
                "Dates: June 2022 - December 2026",
                "Expected CTC: ₹18,00,000 / $120,000",
                "Experience: 4 years in Python, Flask & Cloud",
                "Education: B.Tech Computer Science, CGPA 8.9",
            ],
            header_color=(0, 180, 240),
        )
        r_res = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(res_img), "Akarshan_Resume_2026.png")},
            content_type="multipart/form-data",
            headers=headers,
        )
        self.assertEqual(r_res.status_code, 200, r_res.get_data(as_text=True))
        ana_res = r_res.get_json()["analysis"]
        self.assertEqual(ana_res["image_content_type"], "resume_document")
        self.assertFalse(ana_res["payment_receipt_assessment"]["is_payment_receipt"])
        self.assertIn("Resume / CV", ana_res["threat_category"])

        # 2. Identity document via HTTP upload
        id_img = self._make_png(
            700, 440, (245, 248, 252),
            text_lines=[
                "GOVERNMENT OF INDIA - IDENTITY CARD",
                "Date of Birth: 15/08/2003",
                "Permanent Account Number: ABCDE1234F",
            ],
            header_color=(20, 50, 110),
        )
        r_id = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(id_img), "national_id_card.png")},
            content_type="multipart/form-data",
            headers=headers,
        )
        self.assertEqual(r_id.status_code, 200)
        ana_id = r_id.get_json()["analysis"]
        self.assertEqual(ana_id["image_content_type"], "identity_document")
        self.assertFalse(ana_id["payment_receipt_assessment"]["is_payment_receipt"])

        # 3. Genuine payment screenshot via HTTP upload
        pay_img = Image.new("RGB", (720, 1280), color=(255, 255, 255))
        pay_draw = ImageDraw.Draw(pay_img)
        pay_draw.rectangle([(0, 0), (720, 200)], fill=(0, 185, 245))
        pay_draw.text((200, 260), "Payment Successful", fill=(0, 41, 112), font=self.font)
        pay_draw.text((280, 330), "₹500", fill=(0, 0, 0), font=self.font_bold)
        pay_draw.text((100, 450), "To: Sharma Store", fill=(30, 30, 30), font=self.font)
        pay_draw.text((100, 500), "UPI ID: sharmastore@paytm", fill=(100, 100, 100), font=self.font)
        pay_draw.text((100, 560), "UPI Ref No: 412389102938", fill=(100, 100, 100), font=self.font)
        pay_draw.text((100, 620), "Debited from: State Bank of India - 4321", fill=(100, 100, 100), font=self.font)
        pay_buf = io.BytesIO()
        pay_img.save(pay_buf, format="PNG")
        r_pay = client.post(
            "/api/scan/image",
            data={"file": (io.BytesIO(pay_buf.getvalue()), "genuine_upi.png")},
            content_type="multipart/form-data",
            headers=headers,
        )
        self.assertEqual(r_pay.status_code, 200)
        ana_pay = r_pay.get_json()["analysis"]
        self.assertEqual(ana_pay["image_content_type"], "payment_receipt")
        self.assertTrue(ana_pay["payment_receipt_assessment"]["is_payment_receipt"])

    def test_09_positive_safety_findings_for_safe_text_and_resume(self):
        """Safe text and safe resume scans must include truthful Positive Safety Findings."""
        from explainable_risk import evaluate_explainable_risk
        from predict import analyze_message

        safe_txt = analyze_message("Hey, are we still meeting for lunch at 12:30 today?")
        exp_txt = evaluate_explainable_risk(safe_txt)
        joined_txt = " ".join(exp_txt["checks_passed"]).lower()
        self.assertIn("no phishing", joined_txt)
        self.assertIn("no sensitive credential", joined_txt)
        self.assertIn("no suspicious urls", joined_txt)
        self.assertIn("no unusual urgency", joined_txt)

        resume_bytes = self._make_png(
            800, 1000, (255, 255, 255),
            text_lines=["RESUME", "Education: B.Tech", "Skills: Python"],
        )
        res_img = self.detector.analyze(resume_bytes, filename="my_resume.png")
        exp_img = evaluate_explainable_risk(res_img)
        joined_img = " ".join(exp_img["checks_passed"]).lower()
        self.assertIn("steganography", joined_img)
        self.assertIn("no suspicious embedded urls", joined_img)

    def test_10_generic_payment_verification_notice_permanently_removed(self):
        """Ensure the generic Payment Verification Notice string is completely absent across app files and scan results."""
        banned_phrases = [
            "Payment Verification Notice",
            "This image appears to show a successful payment, but SecureSync cannot confirm whether money was actually transferred",
        ]
        files_to_check = [
            "templates/dashboard.html",
            "static/script.js",
            "app.py",
            "multimodal_detector.py",
            "payment_receipt_analyzer.py",
            "explainable_risk.py",
            "report_generator.py",
        ]
        for path in files_to_check:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            for phrase in banned_phrases:
                self.assertNotIn(phrase, content, f"Found removed notice '{phrase}' in {path}")

        # Verify genuine payment screenshot scan JSON also does not contain the removed message
        pay_img = Image.new("RGB", (720, 1280), color=(255, 255, 255))
        pay_draw = ImageDraw.Draw(pay_img)
        pay_draw.rectangle([(0, 0), (720, 200)], fill=(0, 185, 245))
        pay_draw.text((200, 260), "Payment Successful", fill=(0, 41, 112), font=self.font)
        pay_draw.text((280, 330), "₹500", fill=(0, 0, 0), font=self.font_bold)
        pay_draw.text((100, 450), "To: Sharma Store", fill=(30, 30, 30), font=self.font)
        pay_draw.text((100, 500), "UPI ID: sharmastore@paytm", fill=(100, 100, 100), font=self.font)
        pay_draw.text((100, 560), "UPI Ref No: 412389102938", fill=(100, 100, 100), font=self.font)
        pay_draw.text((100, 620), "Debited from: State Bank of India - 4321", fill=(100, 100, 100), font=self.font)
        pay_buf = io.BytesIO()
        pay_img.save(pay_buf, format="PNG")
        res = self.detector.analyze(pay_buf.getvalue(), filename="upi_ok.png")
        import json
        serialized = json.dumps(res)
        for phrase in banned_phrases:
            self.assertNotIn(phrase, serialized)

    def test_11_pre_scan_file_previews_replace_remove_and_csp_blob_support(self):
        """Verify pre-scan preview controls for Image, Video, Audio, Text, and PDF + blob URL cleanup."""
        with open("templates/dashboard.html", "r", encoding="utf-8") as f:
            html_content = f.read()
        with open("static/script.js", "r", encoding="utf-8") as f:
            js_content = f.read()

        for elem_id in (
            "image-preview-box", "image-preview-thumb", "btn-replace-image", "btn-remove-image",
            "audio-preview-box", "audio-preview-player", "btn-replace-audio", "btn-remove-audio",
            "video-preview-box", "video-preview-player", "btn-replace-video", "btn-remove-video",
            "text-file-preview-box", "text-file-preview-snippet", "pdf-preview-frame",
            "btn-upload-text-file", "btn-replace-text-file", "btn-remove-text-file",
        ):
            self.assertIn(f'id="{elem_id}"', html_content, f"Missing preview element {elem_id}")

        self.assertIn("revokeMediaBlobUrl(", js_content)
        self.assertIn("URL.revokeObjectURL(", js_content)
        self.assertIn("hasAllowedExtension(", js_content)

        # Verify CSP permits blob: for frame-src and object-src (for PDF preview)
        client = self._get_auth_client()
        resp = client.get("/login")
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("frame-src", csp)
        self.assertIn("blob:", csp.split("frame-src")[1].split(";")[0])

        # Verify /api/scan-file still works for .txt document uploads
        txt_resp = client.post(
            "/api/scan-file",
            data={"file": (io.BytesIO(b"Team meeting scheduled at 3 PM tomorrow."), "notes.txt")},
            content_type="multipart/form-data",
            headers={"X-CSRF-Token": "test-workflow-csrf-token"},
        )
        self.assertEqual(txt_resp.status_code, 200, txt_resp.get_data(as_text=True))
        self.assertEqual(txt_resp.get_json()["status"], "success")


if __name__ == "__main__":
    unittest.main()
