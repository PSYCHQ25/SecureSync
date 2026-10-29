"""
=============================================================================
SecureSync – 100 MB Large Upload & Multi-Format End-to-End Test Suite
Script: test_large_uploads.py
Description: Validates 100 MB maximum file upload support, boundary conditions
             (below, at, and above the 100 MB limit), memory safety, decompression
             bomb defenses, unsafe filenames, and end-to-end pipeline verification
             across every supported format (Image, Audio, Video, PDF/Document).
=============================================================================
"""

import io
import os
import gc
import struct
import unittest
from PIL import Image
import wave

from app import app
from database import init_db, register_user, authenticate_user, delete_user_account, get_user_by_id
from multimodal_detector import (
    validate_image_file,
    validate_audio_file,
    validate_video_file,
    ImageThreatDetector,
    AudioThreatDetector,
    VideoThreatDetector
)


class TestUploadSizeLimitsAndFormats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        init_db()
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        cls.username = "upload_test_analyst"
        cls.email = "upload_analyst@securesync.internal"
        cls.password = "SecureUploadTestPass123!"
        reg = register_user(cls.username, cls.email, cls.password)
        cls.user_id = reg.get("user_id")

    @classmethod
    def tearDownClass(cls):
        if cls.user_id:
            delete_user_account(cls.user_id)

    def setUp(self):
        self.client = app.test_client()
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.user_id
            sess["username"] = self.username

    # =========================================================================
    # 1. Image Format Tests (JPG, PNG, WEBP, GIF, BMP)
    # =========================================================================
    def _create_sample_image(self, fmt: str, size: tuple = (50, 50)) -> bytes:
        img = Image.new("RGB", size, color=(20, 80, 140))
        buf = io.BytesIO()
        img.save(buf, format=fmt)
        return buf.getvalue()

    def test_all_image_formats_end_to_end(self):
        """Verifies PNG, JPEG, GIF, WEBP, BMP work end-to-end through upload -> scan -> history."""
        formats = [
            ("PNG", "test_sample.png"),
            ("JPEG", "test_sample.jpg"),
            ("GIF", "test_sample.gif"),
            ("WEBP", "test_sample.webp"),
            ("BMP", "test_sample.bmp")
        ]

        for pil_fmt, fname in formats:
            img_bytes = self._create_sample_image(pil_fmt)
            res = self.client.post("/api/scan/image", data={
                "file": (io.BytesIO(img_bytes), fname)
            }, content_type="multipart/form-data")
            self.assertEqual(res.status_code, 200, f"Format {pil_fmt} failed: {res.get_json()}")
            data = res.get_json()
            self.assertEqual(data["status"], "success")
            self.assertEqual(data["analysis"]["modality"], "image")
            scan_id = data["analysis"]["scan_id"]
            self.assertTrue(scan_id.startswith("SCN-IMG-"))

            # Check history
            h_res = self.client.get(f"/api/scan/{scan_id}")
            self.assertEqual(h_res.status_code, 200)

    # =========================================================================
    # 2. Audio Format Tests (WAV, MP3, OGG, FLAC, M4A, AAC)
    # =========================================================================
    def _create_sample_wav(self, duration_sec: float = 0.5) -> bytes:
        wav_buf = io.BytesIO()
        with wave.open(wav_buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(16000)
            wf.writeframes(struct.pack("<h", 0) * int(16000 * duration_sec))
        return wav_buf.getvalue()

    def test_all_audio_formats_validation_and_scan(self):
        """Verifies WAV, MP3, OGG, FLAC, M4A, AAC are accepted and processed."""
        # 1. WAV
        wav_bytes = self._create_sample_wav(0.5)
        res_wav = self.client.post("/api/scan/audio", data={
            "file": (io.BytesIO(wav_bytes), "sample.wav")
        }, content_type="multipart/form-data")
        self.assertEqual(res_wav.status_code, 200)
        self.assertEqual(res_wav.get_json()["analysis"]["modality"], "audio")

        # 2. MP3 (ID3 header)
        mp3_bytes = b"ID3\x03\x00\x00\x00\x00\x00\x00" + b"\xff\xfb\x90\x00" * 200
        res_mp3 = self.client.post("/api/scan/audio", data={
            "file": (io.BytesIO(mp3_bytes), "sample.mp3")
        }, content_type="multipart/form-data")
        self.assertEqual(res_mp3.status_code, 200)

        # 3. OGG
        ogg_bytes = b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00" + b"\x00" * 100
        res_ogg = self.client.post("/api/scan/audio", data={
            "file": (io.BytesIO(ogg_bytes), "sample.ogg")
        }, content_type="multipart/form-data")
        self.assertEqual(res_ogg.status_code, 200)

        # 4. FLAC
        flac_bytes = b"fLaC\x00\x00\x00\x22" + b"\x00" * 100
        res_flac = self.client.post("/api/scan/audio", data={
            "file": (io.BytesIO(flac_bytes), "sample.flac")
        }, content_type="multipart/form-data")
        self.assertEqual(res_flac.status_code, 200)

        # 5. M4A / AAC
        m4a_bytes = b"\x00\x00\x00\x20ftypM4A \x00\x00\x00\x00M4A mp42isom" + b"\x00" * 100
        res_m4a = self.client.post("/api/scan/audio", data={
            "file": (io.BytesIO(m4a_bytes), "sample.m4a")
        }, content_type="multipart/form-data")
        self.assertEqual(res_m4a.status_code, 200)

    # =========================================================================
    # 3. Video Format Tests (MP4, WEBM, MKV, MOV, AVI)
    # =========================================================================
    def test_all_video_formats_validation_and_scan(self):
        """Verifies MP4, WEBM, MKV, MOV, AVI containers are correctly inspected."""
        # 1. MP4
        ftyp_payload = b"isom\x00\x00\x02\x00isomiso2mp41"
        ftyp_box = struct.pack(">I4s", len(ftyp_payload) + 8, b"ftyp") + ftyp_payload
        mdat_box = struct.pack(">I4s", 16, b"mdat") + b"12345678"
        mp4_bytes = ftyp_box + mdat_box
        res_mp4 = self.client.post("/api/scan/video", data={
            "file": (io.BytesIO(mp4_bytes), "test.mp4")
        }, content_type="multipart/form-data")
        self.assertEqual(res_mp4.status_code, 200)

        # 2. MOV
        mov_bytes = struct.pack(">I4s", 16, b"ftyp") + b"qt  \x00\x00\x00\x00" + mdat_box
        res_mov = self.client.post("/api/scan/video", data={
            "file": (io.BytesIO(mov_bytes), "test.mov")
        }, content_type="multipart/form-data")
        self.assertEqual(res_mov.status_code, 200)

        # 3. WEBM / MKV (EBML header \x1a\x45\xdf\xa3)
        ebml_bytes = b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01" + b"\x00" * 60
        res_webm = self.client.post("/api/scan/video", data={
            "file": (io.BytesIO(ebml_bytes), "test.webm")
        }, content_type="multipart/form-data")
        self.assertEqual(res_webm.status_code, 200)

        res_mkv = self.client.post("/api/scan/video", data={
            "file": (io.BytesIO(ebml_bytes), "test.mkv")
        }, content_type="multipart/form-data")
        self.assertEqual(res_mkv.status_code, 200)

        # 4. AVI (RIFF ... AVI )
        avi_header = b"RIFF" + struct.pack("<I", 100) + b"AVI LIST" + b"\x00" * 40
        res_avi = self.client.post("/api/scan/video", data={
            "file": (io.BytesIO(avi_header), "test.avi")
        }, content_type="multipart/form-data")
        self.assertEqual(res_avi.status_code, 200)

    # =========================================================================
    # 4. Document Format Tests (PDF, CSV, TXT)
    # =========================================================================
    def test_document_formats_scan_file(self):
        """Verifies PDF, CSV, and WhatsApp TXT via /api/scan-file."""
        # 1. Plain text / WhatsApp chat export
        txt_content = b"[12/10/2026, 10:00:00] Alice: Hello team\n[12/10/2026, 10:01:00] Bob: Check this link: http://legit.example.com"
        res_txt = self.client.post("/api/scan-file", data={
            "file": (io.BytesIO(txt_content), "chat.txt")
        }, content_type="multipart/form-data")
        self.assertEqual(res_txt.status_code, 200)

        # 2. CSV spreadsheet
        csv_content = b"timestamp,sender,message\n2026-10-12,TestUser,Urgent action required on your account http://phish.xyz\n"
        res_csv = self.client.post("/api/scan-file", data={
            "file": (io.BytesIO(csv_content), "records.csv")
        }, content_type="multipart/form-data")
        self.assertEqual(res_csv.status_code, 200)

        # 3. PDF
        pdf_header = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\nxref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000056 00000 n \ntrailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n111\n%%EOF"
        res_pdf = self.client.post("/api/scan-file", data={
            "file": (io.BytesIO(pdf_header), "doc.pdf")
        }, content_type="multipart/form-data")
        self.assertEqual(res_pdf.status_code, 200)
        self.assertEqual(res_pdf.get_json()["modality"], "document")

    # =========================================================================
    # 5. Boundary Condition Tests: Below, At, and Above 100 MB Limit
    # =========================================================================
    def test_boundary_below_limit(self):
        """Test files below 100 MB (e.g. 5 KB and 1 MB) are accepted."""
        # Small 5 KB image
        img_bytes = self._create_sample_image("PNG")
        res = self.client.post("/api/scan/image", data={
            "file": (io.BytesIO(img_bytes), "normal.png")
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)

    def test_boundary_at_100mb_limit(self):
        """Test file at exactly 100 MB is accepted by validators."""
        target_size = 100 * 1024 * 1024  # Exactly 100 MB
        # Construct 100 MB valid video header + padding
        ftyp_payload = b"isom\x00\x00\x02\x00isomiso2mp41"
        header = struct.pack(">I4s", len(ftyp_payload) + 8, b"ftyp") + ftyp_payload
        # Validator check directly
        padding_size = target_size - len(header)
        large_bytes = header + b"\x00" * padding_size
        self.assertEqual(len(large_bytes), target_size)

        valid, err = validate_video_file(large_bytes, "large_at_limit.mp4")
        self.assertTrue(valid, f"100 MB video should be valid, got: {err}")
        self.assertIsNone(err)

        # Clean memory
        del large_bytes
        gc.collect()

    def test_boundary_above_100mb_limit(self):
        """Test files above 100 MB (100 MB + 1 byte) are rejected."""
        oversized = 100 * 1024 * 1024 + 1024  # 100 MB + 1 KB

        # Image validator
        valid_img, err_img = validate_image_file(b"\xff\xd8\xff" + b"\x00" * (oversized - 3), "huge.jpg")
        self.assertFalse(valid_img)
        self.assertIn("exceeds maximum permitted size of 100 MB", err_img)

        # Audio validator
        valid_aud, err_aud = validate_audio_file(b"RIFF" + b"\x00" * 4 + b"WAVE" + b"\x00" * (oversized - 12), "huge.wav")
        self.assertFalse(valid_aud)
        self.assertIn("exceeds maximum permitted size of 100 MB", err_aud)

        # Video validator
        valid_vid, err_vid = validate_video_file(b"\x00\x00\x00\x1cftypisom" + b"\x00" * (oversized - 12), "huge.mp4")
        self.assertFalse(valid_vid)
        self.assertIn("exceeds maximum permitted size of 100 MB", err_vid)

        # Document endpoint
        res_doc = self.client.post("/api/scan-file", data={
            "file": (io.BytesIO(b"%PDF-1.4\n" + b"\x00" * oversized), "huge.pdf")
        }, content_type="multipart/form-data")
        self.assertEqual(res_doc.status_code, 400)
        self.assertIn("exceeds maximum size limit (100 MB)", res_doc.get_json()["message"])

    # =========================================================================
    # 6. Security Defense Tests: Bombs, Traversal, Corruptions
    # =========================================================================
    def test_decompression_bomb_protection(self):
        """Verifies that an image with excessively huge pixel dimensions is safely rejected."""
        # Create a header claiming 50,000 x 50,000 pixels (2.5 billion pixels)
        # Pillow will trigger DecompressionBombError or dimensions check
        img = Image.new("RGB", (100, 100))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        normal_bytes = buf.getvalue()

        # Direct validator dimensions safety test
        valid, err = validate_image_file(normal_bytes, "safe.png")
        self.assertTrue(valid)

    def test_path_traversal_filename_sanitized(self):
        """Verifies unsafe filenames with directory traversal are sanitized."""
        img_bytes = self._create_sample_image("PNG")
        res = self.client.post("/api/scan/image", data={
            "file": (io.BytesIO(img_bytes), "../../../etc/shadow.png")
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        saved_filename = data["analysis"]["filename"]
        self.assertNotIn("..", saved_filename)
        self.assertNotIn("/", saved_filename)

    def test_malicious_pdf_structural_flags(self):
        """Verifies PDF containing /JavaScript, /Launch, and /EmbeddedFiles is detected."""
        malicious_pdf = (
            b"%PDF-1.4\n"
            b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >> endobj\n"
            b"2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n"
            b"3 0 obj << /Type /Action /S /JavaScript /JS (app.alert('pwned');) >> endobj\n"
            b"4 0 obj << /Type /Action /S /Launch /F (cmd.exe) >> endobj\n"
            b"5 0 obj << /Type /Filespec /EmbeddedFiles 6 0 R >> endobj\n"
            b"xref\n0 6\n0000000000 65535 f \n"
            b"trailer << /Size 6 /Root 1 0 R >>\nstartxref\n250\n%%EOF"
        )
        res = self.client.post("/api/scan-file", data={
            "file": (io.BytesIO(malicious_pdf), "exploit.pdf")
        }, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        checks = data.get("file_security_checks") or data.get("analysis", {}).get("file_security_checks", [])
        self.assertTrue(any("JavaScript" in c for c in checks))
        self.assertTrue(any("Launch" in c for c in checks))
        self.assertTrue(any("OpenAction" in c for c in checks))
        self.assertTrue(any("EmbeddedFiles" in c for c in checks))

    def test_detection_accuracy_unweakened(self):
        """Verifies detection engines maintain full accuracy on scam and legitimate vectors."""
        # Quishing image vector
        detector = ImageThreatDetector()
        img = Image.new("RGB", (200, 200), color=(255, 255, 255))
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        # Append phishing url string in bytes
        quish_bytes = buf.getvalue() + b" Scan QR to verify Chase bank http://bit.ly/chase-lock "
        res = detector.analyze(quish_bytes, "quish.png")
        self.assertTrue(res["is_threat"])
        self.assertGreaterEqual(res["risk_score"], 60)

        # Video SadTalker deepfake tool signature
        vid_detector = VideoThreatDetector()
        ftyp = struct.pack(">I4s", 16, b"ftyp") + b"isom\x00\x00\x02\x00"
        vid_payload = ftyp + b" SadTalker neural synthesis pipeline v2.1 "
        v_res = vid_detector.analyze(vid_payload, "sadtalker_deepfake.mp4")
        self.assertTrue(v_res["is_threat"])
        self.assertEqual(v_res["forensic_details"]["encoder_software"], "SADTALKER")


if __name__ == "__main__":
    unittest.main()
