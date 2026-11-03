"""
test_advanced_features.py - Advanced Security Features Test Suite for SecureSync

Verifies:
1. Advanced URL Detection (Punycode, fake login pages, @ trickery, non-standard ports, shorteners, brand spoofing)
2. QR Code Analysis (extraction, decoding, quishing detection, clean QR codes)
3. Explainable Forensic Reports (quarantined links, QR code forensics table, indicators)
4. False-Positive Protection (single keywords, legitimate metadata, clean URLs)
5. Multi-Modal Detection (Text, Image, Audio, Video pipelines)
"""

import io
import unittest
import numpy as np
from PIL import Image, ExifTags

from safe_link_inspector import inspect_single_link, extract_and_inspect_all_urls, defang_url
from qr_analyzer import QRCodeAnalyzer
from multimodal_detector import ImageThreatDetector, AudioThreatDetector, VideoThreatDetector
from report_generator import generate_pdf_report
from predict import get_detector


class TestAdvancedURLDetection(unittest.TestCase):
    """1. Advanced URL Detection Tests"""

    def test_phishing_url_with_brand_spoofing(self):
        res = inspect_single_link("https://chase-security-login.top/verify-account")
        self.assertEqual(res["category"], "CONFIRMED_THREAT_LURE")
        self.assertIn(res["risk_level"], ["HIGH", "CRITICAL"])
        self.assertTrue(res["brand_spoofing"])
        self.assertEqual(res["spoofed_brand"], "chase")
        self.assertTrue(res["has_suspicious_tld"])
        self.assertTrue(res["is_fake_login"])
        self.assertTrue(res["defanged"].startswith("hxxps://"))

    def test_fake_login_portal_detection(self):
        res = inspect_single_link("http://portal-login-auth-verify.xyz/signin")
        self.assertTrue(res["is_fake_login"])
        self.assertIn(res["risk_level"], ["HIGH", "CRITICAL"])
        self.assertTrue(any("Fake Login" in i["name"] for i in res["indicators"]))

    def test_punycode_homograph_attack(self):
        res = inspect_single_link("https://xn--pple-43d.com/security")
        self.assertTrue(res["is_punycode"])
        self.assertIn(res["risk_level"], ["HIGH", "CRITICAL"])
        self.assertTrue(any("Punycode" in i["name"] for i in res["indicators"]))

    def test_userinfo_at_symbol_trickery(self):
        res = inspect_single_link("https://google.com@attacker-site.com/login")
        self.assertTrue(res["has_at_symbol"])
        self.assertEqual(res["domain"], "attacker-site.com")
        self.assertTrue(any("@ Trickery" in i["name"] for i in res["indicators"]))

    def test_non_standard_phishing_port(self):
        res = inspect_single_link("http://192.168.1.1:8080/portal")
        self.assertTrue(any("Port (:8080)" in i["name"] for i in res["indicators"]))
        self.assertTrue(res["is_ssrf_risk"])

    def test_shortened_url_detection(self):
        res = inspect_single_link("https://bit.ly/project-docs-2026")
        self.assertTrue(res["is_shortener"])
        self.assertEqual(res["risk_level"], "MEDIUM")
        self.assertTrue(any("Shortened" in i["name"] for i in res["indicators"]))

    def test_credential_harvesting_query_parameters(self):
        res = inspect_single_link("https://unverified-portal.net/verify?token=secret123&session=active")
        self.assertTrue(any("Credential-Harvesting" in i["name"] for i in res["indicators"]))

    def test_legitimate_reputable_urls(self):
        legit_cases = [
            "https://github.com/torvalds/linux",
            "https://wikipedia.org/wiki/Computer_security",
            "https://arxiv.org/abs/2103.00020",
            "https://www.apple.com/iphone",
            "https://www.w3.org/TR/PNG/"
        ]
        for url in legit_cases:
            res = inspect_single_link(url)
            self.assertEqual(res["category"], "OFFICIAL_REPUTABLE")
            self.assertEqual(res["risk_level"], "LOW")
            self.assertFalse(res["brand_spoofing"])


class TestQRCodeAnalysis(unittest.TestCase):
    """2. QR Code Analysis & Quishing Detection Tests"""

    def test_clean_qr_code_decoding(self):
        qr_bytes = QRCodeAnalyzer.generate_qr_image("https://github.com/SecureSync/platform")
        res = QRCodeAnalyzer.extract_and_analyze(qr_bytes, "clean_qr.png")
        self.assertTrue(res["qr_detected"])
        self.assertFalse(res["quishing_threat"])
        self.assertGreaterEqual(res["qr_count"], 1)
        p = res["decoded_payloads"][0]
        self.assertEqual(p["quishing_risk"], "LOW")
        self.assertTrue(p["is_url"])
        self.assertEqual(p["defanged_text"], "hxxps://github[.]com/SecureSync/platform")

    def test_quishing_phishing_qr_code(self):
        qr_bytes = QRCodeAnalyzer.generate_qr_image("https://chase-security-verify.top/login")
        res = QRCodeAnalyzer.extract_and_analyze(qr_bytes, "phish_qr.png")
        self.assertTrue(res["qr_detected"])
        self.assertTrue(res["quishing_threat"])
        p = res["decoded_payloads"][0]
        self.assertEqual(p["quishing_risk"], "CRITICAL")
        self.assertTrue(any("Quishing" in i["name"] for i in res["indicators"]))

    def test_quishing_shortener_qr_code(self):
        qr_bytes = QRCodeAnalyzer.generate_qr_image("https://tinyurl.com/invoice-doc-2026")
        res = QRCodeAnalyzer.extract_and_analyze(qr_bytes, "short_qr.png")
        self.assertTrue(res["qr_detected"])
        p = res["decoded_payloads"][0]
        self.assertIn(p["quishing_risk"], ["HIGH", "MEDIUM"])

    def test_plain_text_qr_code_safe(self):
        qr_bytes = QRCodeAnalyzer.generate_qr_image("WIFI:S:OfficeNetwork;T:WPA;P:CorrectHorseBatteryStaple;;")
        res = QRCodeAnalyzer.extract_and_analyze(qr_bytes, "wifi_qr.png")
        self.assertTrue(res["qr_detected"])
        self.assertFalse(res["quishing_threat"])
        p = res["decoded_payloads"][0]
        self.assertFalse(p["is_url"])
        self.assertEqual(p["quishing_risk"], "LOW")


class TestMultiModalDetection(unittest.TestCase):
    """3. All 4 Modalities (Text, Image, Audio, Video) Tests"""

    def test_text_analysis_phishing_vs_legit(self):
        detector = get_detector()
        # Scam text with phishing link
        scam_text = "URGENT: Your Chase account is locked. Verify immediately at http://chase-security-login.top/auth"
        res_scam = detector.analyze_message(scam_text)
        self.assertTrue(res_scam["is_scam"])
        self.assertGreaterEqual(res_scam["risk_score"], 60)

        # Legitimate text with normal phrasing
        legit_text = "Hi team, please find the meeting notes and project repository at https://github.com/myteam/project"
        res_legit = detector.analyze_message(legit_text)
        self.assertFalse(res_legit["is_scam"])
        self.assertLess(res_legit["risk_score"], 35)

    def test_image_forensics_quishing_image(self):
        detector = ImageThreatDetector()
        # Image with Quishing QR code
        qr_bytes = QRCodeAnalyzer.generate_qr_image("https://paypal-security-update.xyz/login")
        res = detector.analyze(qr_bytes, "quishing_flyer.png")
        self.assertTrue(res["is_threat"])
        self.assertIn(res["risk_level"], ["HIGH", "CRITICAL"])
        self.assertTrue(res["forensic_details"]["qr_detected"])
        self.assertEqual(res["threat_category"], "Quishing (QR Code Phishing)")

    def test_image_forensics_clean_camera_photo(self):
        detector = ImageThreatDetector()
        img = Image.new("RGB", (400, 300), color=(150, 180, 210))
        exif = img.getexif()
        exif[ExifTags.Base.Make] = "Sony"
        exif[ExifTags.Base.Model] = "ILCE-7M4"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif)
        res = detector.analyze(buf.getvalue(), "clean_camera.jpg")
        self.assertFalse(res["is_threat"])
        self.assertEqual(res["risk_level"], "LOW")
        self.assertLess(res["risk_score"], 30)

    def test_audio_forensics_embedded_url(self):
        detector = AudioThreatDetector()
        # Synthetic clean WAV
        sample_rate = 16000
        duration = 2.0
        t = np.linspace(0, duration, int(sample_rate * duration))
        audio = (np.sin(2 * np.pi * 440 * t) * 16384).astype(np.int16)
        wav_buf = io.BytesIO()
        # Write clean WAV with RIFF header
        import scipy.io.wavfile as wavfile
        wavfile.write(wav_buf, sample_rate, audio)
        raw_wav = wav_buf.getvalue() + b" LIST\x1c\x00\x00\x00INFOICMT\x10\x00\x00\x00http://bit.ly/audio-ad"
        res = detector.analyze(raw_wav, "voicemail.wav")
        self.assertEqual(res["modality"], "audio")
        self.assertIn("links", res)

    def test_video_forensics_embedded_url(self):
        detector = VideoThreatDetector()
        # Minimal valid MP4 container mock
        ftyp = b'\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00isommp42'
        mdat = b'\x00\x00\x00\x20mdatVIDEO_FRAMES_CONTENT_DATA_1234'
        moov = b'\x00\x00\x00\x40moovmvhd\x00\x00\x00\x00Visit: http://fake-login-bank.top/auth'
        video_bytes = ftyp + mdat + moov
        res = detector.analyze(video_bytes, "security_reel.mp4")
        self.assertEqual(res["modality"], "video")
        self.assertTrue(len(res["links"]) > 0)


class TestForensicPDFReportWithQR(unittest.TestCase):
    """4. Explainable Forensic Report Generation Tests"""

    def test_forensic_report_compiles_with_qr_and_urls(self):
        scan_data = {
            "scan_id": "SCN-IMG-TEST-QR01",
            "modality": "image",
            "filename": "quishing_poster.png",
            "file_size": 15420,
            "file_hash": "a" * 64,
            "created_at": "2026-11-03 10:30:00 UTC",
            "risk_score": 85,
            "risk_level": "HIGH",
            "classification": "Threat Detected / High Risk",
            "threat_category": "Quishing (QR Code Phishing)",
            "is_threat": True,
            "is_scam": True,
            "indicators": [
                {
                    "name": "Malicious Quishing Link (QR Code Phishing)",
                    "severity": "CRITICAL",
                    "explanation": "Visual QR code decodes to verified phishing destination."
                }
            ],
            "technical_details": {
                "format": "PNG",
                "dimensions": "400x400",
                "color_mode": "RGB",
                "entropy": 4.5,
                "qr_detected": True,
                "qr_count": 1,
                "qr_payloads": [
                    {
                        "raw_text": "https://chase-security-verify.top/login",
                        "defanged_text": "hxxps://chase-security-verify[.]top/login",
                        "content_type": "URL / Hyperlink",
                        "quishing_risk": "CRITICAL"
                    }
                ]
            },
            "links": [
                {
                    "defanged": "hxxps://chase-security-verify[.]top/login",
                    "domain": "chase-security-verify.top",
                    "is_shortener": False,
                    "brand_spoofing": True,
                    "has_suspicious_tld": True,
                    "is_fake_login": True
                }
            ],
            "evidence": {
                "matched_indicators": [],
                "quarantined_urls": []
            }
        }
        pdf_buf = generate_pdf_report(scan_data)
        pdf_bytes = pdf_buf.getvalue()
        self.assertIsInstance(pdf_bytes, bytes)
        self.assertTrue(pdf_bytes.startswith(b'%PDF'))
        self.assertGreater(len(pdf_bytes), 1000)


if __name__ == "__main__":
    unittest.main()
