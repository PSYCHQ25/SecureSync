"""
test_image_false_positives.py - False-Positive Verification Test Suite for SecureSync

Tests legitimate photographic assets, editing software outputs, AI-generated imagery,
and contrastive threat vectors (stego, phishing, quishing) to verify evidence-based scoring.
"""

import io
import os
import unittest
from PIL import Image, ExifTags
from multimodal_detector import ImageThreatDetector


class TestImageFalsePositives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = ImageThreatDetector()

    def test_01_normal_phone_camera_photograph(self):
        """1. Normal photograph from phone/camera with standard EXIF metadata."""
        img = Image.new("RGB", (640, 480), color=(120, 150, 180))
        exif = img.getexif()
        exif[ExifTags.Base.Make] = "Apple"
        exif[ExifTags.Base.Model] = "iPhone 15 Pro"
        exif[ExifTags.Base.Software] = "17.4.1"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)
        data = buf.getvalue()

        res = self.detector.analyze(data, "iphone_photo.jpg")
        self.assertFalse(res["is_threat"], "Normal phone photo must NOT be classified as threat")
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 35, f"Risk score must be LOW (<35%), got {res['risk_score']}")
        self.assertEqual(res["classification"], "Legitimate / Clean")

    def test_02_screenshot_with_standard_metadata_namespaces(self):
        """2. Standard OS screenshot containing W3C / Adobe metadata schema URLs."""
        img = Image.new("RGBA", (800, 600), color=(240, 240, 245, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        raw_png = buf.getvalue()
        # Inject standard W3C and Adobe RDF/XMP schemas into bytes (the root cause of the evaluation bug)
        schema_bytes = (
            b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
            b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
            b'<rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/"/>'
            b'</rdf:RDF></x:xmpmeta>'
        )
        iend_pos = raw_png.rfind(b'IEND')
        clean_screenshot_bytes = raw_png[:iend_pos] + schema_bytes + raw_png[iend_pos:]

        res = self.detector.analyze(clean_screenshot_bytes, "screenshot_dashboard.png")
        self.assertFalse(res["is_threat"], "Screenshot with XML namespaces must NOT be classified as threat")
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 35)
        self.assertEqual(res["forensic_details"]["embedded_urls_found"], 0, "Metadata schemas must not be counted as quishing links")
        self.assertGreaterEqual(res["forensic_details"]["metadata_schemas_count"], 1)

    def test_03_canva_poster_design(self):
        """3. Canva-designed graphic / marketing poster."""
        img = Image.new("RGB", (800, 800), color=(255, 120, 80))
        exif = img.getexif()
        exif[ExifTags.Base.Software] = "Canva Design Platform"
        exif[ExifTags.Base.Artist] = "Marketing Team"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)

        res = self.detector.analyze(buf.getvalue(), "canva_poster.jpg")
        self.assertFalse(res["is_threat"], "Canva graphic must NOT be classified as threat")
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 35)
        self.assertEqual(res["forensic_details"]["editing_software_detected"], "Canva")

    def test_04_photoshop_edited_photograph(self):
        """4. Professional Adobe Photoshop CC edited image."""
        img = Image.new("RGB", (1024, 768), color=(90, 110, 130))
        exif = img.getexif()
        exif[ExifTags.Base.Software] = "Adobe Photoshop CC 2024"
        exif[ExifTags.Base.ImageDescription] = "Corporate Headshot Retouch"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)

        res = self.detector.analyze(buf.getvalue(), "photoshop_edit.jpg")
        self.assertFalse(res["is_threat"], "Photoshop edit must NOT be classified as threat")
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 35)
        self.assertEqual(res["forensic_details"]["editing_software_detected"], "Photoshop")

    def test_05_camera_ordinary_exif_metadata(self):
        """5. Image with ordinary detailed camera EXIF metadata."""
        img = Image.new("RGB", (400, 400), color=(50, 120, 70))
        exif = img.getexif()
        exif[ExifTags.Base.Make] = "Sony"
        exif[ExifTags.Base.Model] = "ILCE-7M4"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)

        res = self.detector.analyze(buf.getvalue(), "sony_alpha.jpg")
        self.assertFalse(res["is_threat"], "Ordinary EXIF metadata must NOT increase threat status")
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 35)

    def test_06_ai_generated_image_clean(self):
        """6. AI-generated image (Midjourney / Stable Diffusion) without deceptive payload."""
        img = Image.new("RGB", (512, 512), color=(70, 40, 120))
        exif = img.getexif()
        exif[ExifTags.Base.Software] = "Midjourney v6.0 Prompt: futuristic city"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)

        res = self.detector.analyze(buf.getvalue(), "midjourney_concept.jpg")
        self.assertFalse(res["is_threat"], "AI-generated image alone must NOT be classified as threat")
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 35)
        self.assertTrue(any("AI Image Generation" in ind["name"] for ind in res["indicators"]))
        ai_ind = [i for i in res["indicators"] if "AI Image Generation" in i["name"]][0]
        self.assertEqual(ai_ind["severity"], "LOW", "AI tool signature must be informational LOW severity")

    def test_07_image_with_suspicious_url_shortener_needs_review(self):
        """7. Image with embedded suspicious URL shortener (Needs Review tier, not auto-threat)."""
        img = Image.new("RGB", (300, 300), color=(200, 200, 200))
        exif = img.getexif()
        exif[ExifTags.Base.ImageDescription] = "Visit our promotion: http://tinyurl.com/special-deal-2026"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)

        res = self.detector.analyze(buf.getvalue(), "promo_flyer.jpg")
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertFalse(res["is_threat"], "Single uncorroborated shortener should trigger Needs Review, NOT confirmed threat")
        self.assertGreaterEqual(res["risk_score"], 35)
        self.assertLess(res["risk_score"], 60)
        self.assertEqual(res["classification"], "Needs Review / Potential Risk")

    def test_08_image_with_malicious_phishing_link_high_risk(self):
        """8. Image with deceptive quishing / phishing link (High Risk / Threat)."""
        img = Image.new("RGB", (300, 300), color=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        raw = buf.getvalue() + b" Urgent: Account suspended! Login here: https://chase-security-login.top/verify-now "

        res = self.detector.analyze(raw, "phish_notice.png")
        self.assertTrue(res["is_threat"], "Deceptive phishing link must be classified as threat")
        self.assertIn(res["risk_level"], ["HIGH", "CRITICAL"])
        self.assertGreaterEqual(res["risk_score"], 62)
        self.assertTrue(any("Quishing" in ind["name"] for ind in res["indicators"]))

    def test_09_image_with_steganographic_trailing_payload(self):
        """9. Image with genuine trailing steganographic executable payload past EOF."""
        img = Image.new("RGB", (200, 200), color=(10, 20, 30))
        buf = io.BytesIO()
        img.save(buf, format="JPEG")
        stego_raw = buf.getvalue() + b"PAYLOAD_EXEC_STEGO_BINARY_OVERLAY_cmd.exe /c powershell -enc ZGF0YQ=="

        res = self.detector.analyze(stego_raw, "stego_trojan.jpg")
        self.assertTrue(res["is_threat"], "Steganographic executable payload must be classified as threat")
        self.assertEqual(res["risk_level"], "CRITICAL")
        self.assertGreaterEqual(res["risk_score"], 75)
        self.assertTrue(any("Steganographic" in ind["name"] for ind in res["indicators"]))

    def test_10_actual_teacher_legitimate_images(self):
        """10. Test against real local files in workspace (flower.jpg, china.jpg, screenshot)."""
        workspace = os.path.dirname(os.path.abspath(__file__))
        test_files = ["Screenshot 2026-10-25 at 6.26.00 PM.png", "china.jpg", "flower.jpg"]
        for fname in test_files:
            fpath = os.path.join(workspace, fname)
            if os.path.exists(fpath):
                with open(fpath, "rb") as f:
                    content = f.read()
                res = self.detector.analyze(content, fname)
                self.assertFalse(res["is_threat"], f"{fname} must be classified as safe (is_threat=False)")
                self.assertEqual(res["risk_level"], "LOW", f"{fname} risk level must be LOW")
                self.assertLess(res["risk_score"], 35, f"{fname} risk score must be <35%, got {res['risk_score']}")


if __name__ == "__main__":
    unittest.main()
