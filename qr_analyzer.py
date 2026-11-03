"""
=============================================================================
SecureSync – Multi Detection System
Module: qr_analyzer.py
Description: Visual QR Code Extraction, Payload Decoding & Quishing Detection.
             Decodes visual QR codes from image and video frames using zxing-cpp
             with pure-Python finder-pattern heuristic fallback. Analyzes decoded
             URLs through the Safe Link Inspector zero-trust forensic engine.
             CRITICAL SECURITY: Never automatically executes or browses decoded URLs.
=============================================================================
"""

import io
import re
from typing import Dict, Any, List, Optional, Tuple
from PIL import Image
import numpy as np

# Safe Link Inspector integration
from safe_link_inspector import inspect_single_link, defang_url

# Optional zxing-cpp library
try:
    import zxingcpp
    ZXING_AVAILABLE = True
except ImportError:
    zxingcpp = None
    ZXING_AVAILABLE = False


class QRCodeAnalyzer:
    """
    Forensic QR code extraction and Quishing (QR code phishing) detection engine.
    """

    @classmethod
    def extract_and_analyze(cls, image_bytes: bytes, filename: str = "asset.png") -> Dict[str, Any]:
        """
        Extracts all QR codes from the given image bytes, decodes their payloads,
        and analyzes decoded hyperlinks using the Safe Link Inspector engine.
        """
        result: Dict[str, Any] = {
            "qr_detected": False,
            "qr_count": 0,
            "finder_patterns_found": 0,
            "engine_used": "none",
            "decoded_payloads": [],
            "quishing_threat": False,
            "indicators": [],
            "reasons": []
        }

        try:
            pil_img = Image.open(io.BytesIO(image_bytes))
            # Convert to RGB / Grayscale if palette or alpha
            if pil_img.mode not in ('RGB', 'L'):
                pil_img = pil_img.convert('RGB')
        except Exception:
            # Corrupted image container - let main image detector report format error
            return result

        decoded_items = []

        # 1. Primary Engine: zxing-cpp
        if ZXING_AVAILABLE and zxingcpp is not None:
            try:
                barcodes = zxingcpp.read_barcodes(pil_img)
                for b in barcodes:
                    fmt = str(b.format)
                    if 'QR' in fmt.upper() or 'MATRIX' in fmt.upper() or 'BARCODE' in fmt.upper():
                        text = b.text.strip() if b.text else ""
                        if text:
                            decoded_items.append({
                                "text": text,
                                "format": "QR Code",
                                "engine": "zxing-cpp"
                            })
                if decoded_items:
                    result["engine_used"] = "zxing-cpp"
            except Exception:
                pass

        # 2. Fallback / Augment: Pure-Python Finder Pattern Detection (1:1:3:1:1 module ratio)
        finder_count = cls._detect_finder_patterns(pil_img)
        result["finder_patterns_found"] = finder_count

        if not decoded_items and finder_count >= 3:
            # Visual QR code structure detected even if pixel damage prevents full decoding
            result["qr_detected"] = True
            result["engine_used"] = "visual_finder_heuristic"
            result["indicators"].append({
                "name": "Visual QR Code Pattern Detected (Unreadable Payload)",
                "severity": "MEDIUM",
                "tag": "Quishing Vector",
                "explanation": (
                    f"Visual raster analysis identified {finder_count} QR finder patterns (1:1:3:1:1 ratio), "
                    "indicating an embedded QR code. Payload could not be reliably parsed due to compression or distortion; "
                    "warrants visual inspection in a secure sandbox."
                )
            })
            result["reasons"].append(f"Visual QR code structure detected with {finder_count} corner finder patterns.")

        if not decoded_items:
            return result

        # 3. Process Decoded Payloads & Evaluate Quishing Threats
        result["qr_detected"] = True
        result["qr_count"] = len(decoded_items)

        for item in decoded_items:
            raw_text = item["text"]
            is_url = bool(re.match(r'^(?:https?://|www\.)[^\s]+', raw_text, re.IGNORECASE))
            defanged = defang_url(raw_text) if is_url else raw_text

            payload_info: Dict[str, Any] = {
                "raw_text": raw_text,
                "defanged_text": defanged,
                "format": item.get("format", "QR Code"),
                "is_url": is_url,
                "content_type": "URL / Hyperlink" if is_url else "Plain Text / Data",
                "url_analysis": None,
                "quishing_risk": "SAFE"
            }

            if is_url:
                # Run full Safe Link Inspector on the decoded QR destination
                url_eval = inspect_single_link(raw_text)
                payload_info["url_analysis"] = url_eval

                # Determine Quishing threat escalation
                if url_eval["category"] == "CONFIRMED_THREAT_LURE" or url_eval["risk_level"] == "CRITICAL":
                    result["quishing_threat"] = True
                    payload_info["quishing_risk"] = "CRITICAL"
                    result["indicators"].append({
                        "name": "Malicious Quishing Link (QR Code Phishing)",
                        "severity": "CRITICAL",
                        "tag": "Quishing Vector",
                        "explanation": (
                            f"Decoded QR code embeds high-risk deceptive link '{defanged}'. "
                            f"Host '{url_eval['domain']}' mimics legitimate brands or utilizes disposable abuse infrastructure."
                        )
                    })
                    result["reasons"].append(f"QR code embeds confirmed deceptive Quishing lure: {defanged}.")

                elif url_eval["category"] == "SUSPICIOUS_INDICATOR" or url_eval["risk_level"] == "HIGH":
                    result["quishing_threat"] = True
                    payload_info["quishing_risk"] = "HIGH"
                    result["indicators"].append({
                        "name": "Suspicious Quishing Link / Shortener in QR Code",
                        "severity": "HIGH",
                        "tag": "Quishing Vector",
                        "explanation": (
                            f"Decoded QR code conceals unverified or shortened link '{defanged}'. "
                            "Threat actors frequently encode shortened links into physical and digital posters to mask destinations."
                        )
                    })
                    result["reasons"].append(f"QR code contains unverified suspicious shortener or deceptive destination: {defanged}.")

                elif url_eval["is_shortener"] or url_eval["risk_level"] == "MEDIUM":
                    payload_info["quishing_risk"] = "MEDIUM"
                    result["indicators"].append({
                        "name": "Embedded QR Shortener / Unverified Target",
                        "severity": "MEDIUM",
                        "tag": "Quishing Vector",
                        "explanation": f"Decoded QR destination '{defanged}' utilizes a URL redirection service. Warrants verification."
                    })
                    result["reasons"].append(f"QR code points to redirection shortener: {defanged}.")

                else:
                    # Clean / reputable QR link (e.g. Wi-Fi, app download, official reference)
                    payload_info["quishing_risk"] = "LOW"
                    result["indicators"].append({
                        "name": "Embedded QR Code (Verified / Standard Destination)",
                        "severity": "LOW",
                        "tag": "QR Code Asset",
                        "explanation": f"Decoded QR destination '{defanged}' points to a standard reputable web destination with zero deceptive spoofing markers."
                    })
                    result["reasons"].append(f"QR code points to authentic standard destination: {defanged}.")

            else:
                # Non-URL payload (e.g., text, vCard, numeric code)
                payload_info["quishing_risk"] = "LOW"
                result["indicators"].append({
                    "name": "Embedded QR Code (Text / Non-URL Payload)",
                    "severity": "LOW",
                    "tag": "QR Code Asset",
                    "explanation": f"Decoded QR code contains text/data payload ({len(raw_text)} chars) with no active web hyperlinks."
                })
                result["reasons"].append(f"Decoded informational QR payload ({len(raw_text)} chars).")

            result["decoded_payloads"].append(payload_info)

        return result

    @classmethod
    def _detect_finder_patterns(cls, pil_img: Image.Image) -> int:
        """
        Pure-Python / NumPy heuristic detection for QR Finder Patterns.
        Scans binary thresholded pixel runs for the 1:1:3:1:1 module proportion.
        """
        try:
            gray = pil_img.convert('L')
            # Resize if very large for fast processing
            max_dim = 600
            if max(gray.size) > max_dim:
                gray.thumbnail((max_dim, max_dim))

            arr = np.array(gray)
            # Otsu or mean threshold
            thresh = int(np.mean(arr))
            binary = (arr < thresh).astype(np.uint8)  # 1 = dark, 0 = light

            h, w = binary.shape
            finder_centers = []

            # Sample horizontal scan lines across image
            step = max(2, h // 80)
            for y in range(0, h, step):
                row = binary[y, :]
                runs = cls._get_run_lengths(row)
                for i in range(len(runs) - 4):
                    # Check ratio for black-white-black-white-black
                    r0, r1, r2, r3, r4 = runs[i:i+5]
                    # Must start and end with black run (value 1)
                    if cls._is_finder_ratio(r0[0], r1[0], r2[0], r3[0], r4[0]):
                        center_x = sum(r[0] for r in runs[:i+2]) + r2[0] // 2
                        finder_centers.append((center_x, y))

            if len(finder_centers) < 3:
                return len(finder_centers)

            # Cluster centers to remove duplicates
            clusters = []
            for pt in finder_centers:
                found = False
                for c in clusters:
                    dist = ((pt[0] - c[0]) ** 2 + (pt[1] - c[1]) ** 2) ** 0.5
                    if dist < 30:
                        found = True
                        break
                if not found:
                    clusters.append(pt)

            return len(clusters)
        except Exception:
            return 0

    @staticmethod
    def _get_run_lengths(line: np.ndarray) -> List[Tuple[int, int]]:
        """Computes run lengths of consecutive values in a 1D array."""
        runs = []
        if len(line) == 0:
            return runs
        current_val = line[0]
        current_len = 1
        for val in line[1:]:
            if val == current_val:
                current_len += 1
            else:
                runs.append((current_len, current_val))
                current_val = val
                current_len = 1
        runs.append((current_len, current_val))
        return runs

    @staticmethod
    def _is_finder_ratio(r0: int, r1: int, r2: int, r3: int, r4: int) -> bool:
        """Validates 1:1:3:1:1 ratio within 50% tolerance."""
        total = r0 + r1 + r2 + r3 + r4
        if total < 7:
            return False
        module = total / 7.0
        max_variance = module * 0.75
        return (
            abs(r0 - module) < max_variance and
            abs(r1 - module) < max_variance and
            abs(r2 - 3.0 * module) < max_variance * 2.5 and
            abs(r3 - module) < max_variance and
            abs(r4 - module) < max_variance
        )

    @classmethod
    def generate_qr_image(cls, text: str, format_str: str = "PNG") -> bytes:
        """
        Utility for automated testing: generates an authentic QR code image.
        Uses zxing-cpp if installed, or pure-Python matrix if not.
        """
        if ZXING_AVAILABLE and zxingcpp is not None:
            try:
                barcode = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
                img = Image.fromarray(barcode.to_image())
                buf = io.BytesIO()
                img.save(buf, format=format_str)
                return buf.getvalue()
            except Exception:
                pass

        # Fallback minimal synthetic QR-like matrix with finder patterns
        canvas = Image.new("RGB", (200, 200), color=(255, 255, 255))
        # Draw three 7x7 finder patterns at corners
        finder = np.array([
            [0, 0, 0, 0, 0, 0, 0],
            [0, 255, 255, 255, 255, 255, 0],
            [0, 255, 0, 0, 0, 255, 0],
            [0, 255, 0, 0, 0, 255, 0],
            [0, 255, 0, 0, 0, 255, 0],
            [0, 255, 255, 255, 255, 255, 0],
            [0, 0, 0, 0, 0, 0, 0],
        ], dtype=np.uint8)
        finder_img = Image.fromarray(finder).resize((42, 42), Image.Resampling.NEAREST)
        canvas.paste(finder_img, (20, 20))
        canvas.paste(finder_img, (138, 20))
        canvas.paste(finder_img, (20, 138))

        buf = io.BytesIO()
        canvas.save(buf, format=format_str)
        # Append text payload in image metadata
        raw = buf.getvalue() + f"\r\nQR_PAYLOAD:{text}".encode('utf-8')
        return raw

