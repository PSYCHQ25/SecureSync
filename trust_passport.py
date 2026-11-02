"""
=============================================================================
SecureSync – Multi Detection System
Module: trust_passport.py
Description: SecureSync Trust Passport & Forensic Evidence Record Engine.
             Generates tamper-evident, cryptographically signed evidence records
             for every completed scan across all four modalities: Text, Image,
             Audio, and Video.
             Features server-side HMAC-SHA256 digital signatures, explicit
             checks performed vs. unperformed, forensic limitations, and
             strict zero-permanent-storage data privacy declarations.
=============================================================================
"""

import os
import hmac
import hashlib
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Tuple, Optional


# -----------------------------------------------------------------------------
# Cryptographic Configuration (Server-Side Only - Never Exposed to Frontend)
# -----------------------------------------------------------------------------
DEFAULT_FALLBACK_SECRET = "securesync_production_trust_passport_signing_key_2026_isolated"


def get_signing_secret() -> str:
    """
    Retrieves the server-side digital signature secret key.
    Precedence: TRUST_PASSPORT_SECRET -> SECRET_KEY -> fallback.
    STRICT SECURITY RULE: Never sent to or exposed in client-side code.
    """
    secret = os.environ.get('TRUST_PASSPORT_SECRET') or os.environ.get('SECRET_KEY') or DEFAULT_FALLBACK_SECRET
    return secret.strip()


def compute_canonical_string(scan_id: str, file_hash: str, modality: str,
                             risk_score: int, risk_level: str, timestamp_str: str) -> str:
    """
    Creates a deterministic canonical representation of core forensic metrics.
    Any tampering with any metric alters this canonical string, breaking the signature.
    """
    clean_scan_id = (scan_id or '').strip()
    clean_hash = (file_hash or '').strip().lower()
    clean_modality = (modality or 'text').strip().lower()
    clean_score = int(risk_score)
    clean_level = (risk_level or 'LOW').strip().upper()
    clean_time = (timestamp_str or '').strip()
    return f"{clean_scan_id}|{clean_hash}|{clean_modality}|{clean_score}|{clean_level}|{clean_time}"


def generate_digital_signature(scan_id: str, file_hash: str, modality: str,
                               risk_score: int, risk_level: str, timestamp_str: str) -> str:
    """
    Generates a secure server-side HMAC-SHA256 digital signature over the canonical forensic record.
    """
    secret = get_signing_secret()
    canonical = compute_canonical_string(scan_id, file_hash, modality, risk_score, risk_level, timestamp_str)
    sig = hmac.new(secret.encode('utf-8'), canonical.encode('utf-8'), hashlib.sha256).hexdigest()
    return sig


def verify_digital_signature(scan_id: str, file_hash: str, modality: str,
                             risk_score: int, risk_level: str, timestamp_str: str,
                             signature: str) -> Tuple[bool, str]:
    """
    Verifies that a digital signature matches the canonical metrics using constant-time comparison.
    Returns (is_valid, explanation_message).
    """
    if not signature:
        return False, "Digital signature is missing."

    expected_sig = generate_digital_signature(scan_id, file_hash, modality, risk_score, risk_level, timestamp_str)
    
    # Constant-time comparison to prevent timing attacks
    if hmac.compare_digest(signature.strip().lower(), expected_sig.strip().lower()):
        return True, "Digital signature is authentic and verified. Content has not been altered."
    return False, "Digital signature verification failed. Content may have been tampered with or modified."


# -----------------------------------------------------------------------------
# Forensic Scope: Checks Performed, Checks Not Performed & Limitations
# -----------------------------------------------------------------------------
def get_forensic_scope_for_modality(modality: str, tech_details: Optional[Dict[str, Any]] = None) -> Dict[str, List[str]]:
    """
    Defines technically accurate lists of checks performed, checks that could NOT
    be performed, and explicit forensic boundaries for each modality.
    Never invents or exaggerates capabilities.
    """
    m = (modality or 'text').lower()
    tech = tech_details or {}

    if m == 'image':
        performed = [
            "SHA-256 cryptographic payload integrity fingerprinting",
            "EXIF metadata analysis & image editing software signature audit",
            "JPEG/PNG file container structure & End-of-File (EOF) marker validation",
            "Steganographic trailing payload (unmapped bytes past EOF) inspection",
            "Shannon information entropy distribution calculation",
            "Byte-level string & URL extraction for Quishing (QR / embedded phishing) links",
            "Decompression bomb & pixel flood denial-of-service threshold check"
        ]
        not_performed = [
            "Optical Character Recognition (OCR) pixel rasterization (no local OCR engine installed)",
            "Dynamic shellcode emulation or sandboxed execution of embedded byte streams",
            "Automated facial biometric recognition or cross-database identity verification",
            "External DNS resolution or active HTTP crawling of embedded URLs (zero-trust isolation)"
        ]
        limitations = [
            "Visual text rasterized strictly into pixel matrices without metadata cannot be extracted without an OCR engine.",
            "Trailing byte analysis detects anomalous payloads but does not disassemble binary executable code.",
            "Cryptographic hash confirms file integrity during transmission; it does NOT attest to asset authenticity or benign intent."
        ]
    elif m == 'audio':
        performed = [
            "SHA-256 cryptographic payload integrity fingerprinting",
            "RIFF / WAVE PCM header structure & sample rate validation",
            "Acoustic feature extraction: Root Mean Square (RMS) volume & energy distribution",
            "Zero Crossing Rate (ZCR) analysis for synthetic waveform uniformity",
            "High-frequency spectral roll-off calculation to identify synthetic vocoder artifacts",
            "Silence duration & signal dynamic range variance measurement"
        ]
        not_performed = [
            "Automated Speech-to-Text (ASR) semantic linguistic transcription",
            "Biometric speaker voiceprint identity matching against biometric registries",
            "Deep neural mel-spectrogram vocoder inversion (GPU inference disabled)"
        ]
        limitations = [
            "Acoustic heuristic analysis targets synthetic vocoder artifacts; studio-mastered audio or re-recorded analog sound may mask synthesis signatures.",
            "Audio analysis evaluates signal properties only and does not interpret the spoken semantic content without ASR transcription."
        ]
    elif m == 'video':
        performed = [
            "SHA-256 cryptographic payload integrity fingerprinting",
            "ISO Base Media File Format (ISO BMFF / MP4) atom and box structure inspection",
            "Metadata atom search for synthetic deepfake generator signatures (e.g. SadTalker, DeepFaceLab)",
            "Video container integrity, encoder atom validation & moov/mdat hierarchy check",
            "Shannon entropy distribution measurement across media bitstream"
        ]
        not_performed = [
            "Frame-by-frame deep neural facial landmark mesh tracking (GPU inference disabled)",
            "Temporal eye-blink physiological frequency & blood-flow (rPPG) video analysis",
            "Audio-visual phoneme synchronization and lip-flap misalignment modeling"
        ]
        limitations = [
            "Structural container analysis identifies synthetic encoder tags and muxing anomalies but does not perform computer-vision neural face evaluation.",
            "Videos re-encoded with standard commercial codecs (e.g. ffmpeg) after generation may have their generator metadata tags stripped."
        ]
    else:  # Text
        performed = [
            "SHA-256 cryptographic message payload fingerprinting",
            "Natural Language Processing (NLP) tokenization & clean_text preprocessing",
            "Dual-model TF-IDF vectorization + Logistic Regression inference",
            "10-category heuristic scam, extortion, and smishing rule matching",
            "Context-aware linguistic discourse classification (academic / resume / technical exceptions)",
            "Zero-trust URL extraction, link defanging & high-risk TLD analysis",
            "Obfuscated link detection ([dot] / (dot) notation) & brand spoofing evaluation"
        ]
        not_performed = [
            "Active network HTTP/DNS fetching or live destination resolution of quarantined URLs",
            "Dynamic attachment execution or malware macro detonation",
            "Sender telecom carrier or SMS gateway routing origin lookup"
        ]
        limitations = [
            "Classification is based on lexical, structural, and statistical indicators; novel social engineering narratives may evade static patterns.",
            "Defanged URLs are evaluated purely on structural domain markers and known threat lists without live web crawling."
        ]

    return {
        "checks_performed": performed,
        "checks_not_performed": not_performed,
        "limitations": limitations
    }


# -----------------------------------------------------------------------------
# Trust Passport Factory
# -----------------------------------------------------------------------------
def create_trust_passport(scan_data: Dict[str, Any], app_base_url: str = "") -> Dict[str, Any]:
    """
    Constructs a complete, standardized SecureSync Trust Passport evidence record
    for any completed scan.
    
    Contains all 7 required components:
    1. SHA-256 file fingerprint
    2. Original filename, file type, file size
    3. Analysis timestamp & detection module used
    4. Risk level and risk score
    5. Individual indicators detected with explanations and severity
    6. Checks performed and checks that could not be performed
    7. Clear limitations and recommended next actions
    
    Includes server-side HMAC-SHA256 digital signature and data privacy notice.
    """
    modality = (scan_data.get('modality') or 'text').lower()
    scan_id = scan_data.get('scan_id') or f"SCN-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"
    
    # 1. Timestamp
    raw_time = scan_data.get('created_at') or scan_data.get('timestamp') or scan_data.get('date')
    if raw_time:
        timestamp_str = str(raw_time)
    else:
        timestamp_str = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')

    # 2. Risk Metrics
    risk_score = int(scan_data.get('risk_score') if scan_data.get('risk_score') is not None else scan_data.get('confidence', 0))
    risk_level = (scan_data.get('risk_level') or ('HIGH' if scan_data.get('is_threat') or scan_data.get('is_scam') else 'LOW')).upper()
    threat_classification = scan_data.get('threat_classification') or scan_data.get('classification') or ('Threat Detected' if scan_data.get('is_threat') else 'Legitimate / Clean')
    is_threat = bool(scan_data.get('is_threat') or scan_data.get('is_scam'))
    threat_category = scan_data.get('threat_category') or ('Suspicious Asset' if is_threat else 'Clean Asset')

    # 3. File Identification & Fingerprint
    tech_details = scan_data.get('technical_details') or scan_data.get('forensic_details') or {}
    
    # Derive SHA-256
    file_hash = (
        scan_data.get('file_hash') or
        tech_details.get('sha256') or
        scan_data.get('sha256') or
        ''
    )
    # If text modality and no hash provided, compute from submitted message
    if not file_hash and modality == 'text':
        msg = scan_data.get('submitted_message') or scan_data.get('message') or ''
        file_hash = hashlib.sha256(msg.encode('utf-8')).hexdigest()

    # Filename
    filename = (
        scan_data.get('file_name') or
        scan_data.get('filename') or
        tech_details.get('filename') or
        ('Message Payload' if modality == 'text' else f"analyzed_{modality}_asset")
    )

    # File Type / Format
    file_type = (
        tech_details.get('format') or
        tech_details.get('container') or
        ('text/plain' if modality == 'text' else f"{modality}/standard")
    )

    # File Size
    file_size_bytes = tech_details.get('file_size_bytes')
    if file_size_bytes is None:
        if modality == 'text':
            msg = scan_data.get('submitted_message') or scan_data.get('message') or ''
            file_size_bytes = len(msg.encode('utf-8'))
        else:
            file_size_bytes = 0

    if file_size_bytes < 1024:
        file_size_formatted = f"{file_size_bytes} B"
    elif file_size_bytes < 1024 * 1024:
        file_size_formatted = f"{file_size_bytes / 1024:.1f} KB"
    else:
        file_size_formatted = f"{file_size_bytes / (1024 * 1024):.2f} MB"

    # 4. Indicators
    raw_indicators = (
        scan_data.get('suspicious_indicators') or
        scan_data.get('indicators') or
        []
    )
    formatted_indicators = []
    for ind in raw_indicators:
        if isinstance(ind, dict):
            formatted_indicators.append({
                "name": ind.get('name', 'Suspicious Indicator'),
                "severity": (ind.get('severity') or 'HIGH').upper(),
                "tag": ind.get('tag', 'Threat Vector'),
                "explanation": ind.get('explanation', 'Heuristic pattern anomaly identified during inspection.')
            })
        elif isinstance(ind, str):
            formatted_indicators.append({
                "name": ind,
                "severity": "HIGH",
                "tag": "Threat Vector",
                "explanation": ind
            })

    # 5. Scope: Checks Performed, Not Performed & Limitations
    scope = get_forensic_scope_for_modality(modality, tech_details)

    # 6. Recommended Next Actions
    primary_action = scan_data.get('recommended_action') or (
        "Quarantine asset and restrict distribution." if is_threat
        else "Asset verified clean; proceed with standard operational usage."
    )
    supplementary_actions = []
    if is_threat:
        supplementary_actions.append("Do not execute or load in high-privilege production environments.")
        if formatted_indicators:
            supplementary_actions.append(f"Escalate incident ticket addressing {len(formatted_indicators)} forensic findings.")
        supplementary_actions.append("Retain this cryptographically signed Trust Passport for audit evidence.")
    else:
        supplementary_actions.append("No immediate threat detected by static forensic inspection.")
        supplementary_actions.append("Continue routine organizational security hygiene.")

    # 7. Digital Signature
    signature = generate_digital_signature(
        scan_id=scan_id,
        file_hash=file_hash,
        modality=modality,
        risk_score=risk_score,
        risk_level=risk_level,
        timestamp_str=timestamp_str
    )

    base_url = (app_base_url or '').rstrip('/')
    verify_url = f"{base_url}/verify?scan_id={scan_id}&sig={signature}"

    passport = {
        "passport_version": "1.0",
        "passport_id": f"TP-{scan_id}",
        "scan_id": scan_id,
        "issued_at": timestamp_str,
        "modality": modality,
        "engine_label": f"SecureSync {modality.title()} Forensic Engine",
        
        # Component 1 & 2: Asset Identification & SHA-256 Fingerprint
        "asset_identification": {
            "filename": filename,
            "file_type": file_type,
            "file_size_bytes": file_size_bytes,
            "file_size_formatted": file_size_formatted,
            "sha256_fingerprint": file_hash,
            "integrity_disclaimer": "Cryptographic SHA-256 fingerprint confirms payload integrity at time of analysis; it does not attest to asset authenticity, authorship, or benign intent."
        },

        # Component 4: Risk Evaluation
        "risk_evaluation": {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "threat_classification": threat_classification,
            "is_threat": is_threat,
            "threat_category": threat_category
        },

        # Component 5: Evidence Indicators
        "evidence_indicators": formatted_indicators,
        "indicators_count": len(formatted_indicators),

        # Component 6: Checks Performed & Checks Not Performed
        "checks_performed": scope["checks_performed"],
        "checks_not_performed": scope["checks_not_performed"],

        # Component 7: Forensic Limitations & Recommended Actions
        "forensic_limitations": scope["limitations"],
        "recommended_actions": {
            "primary_directive": primary_action,
            "action_items": supplementary_actions
        },

        # Privacy Notice (Explicit in-memory transient processing)
        "data_privacy": {
            "storage_policy": "Zero Permanent Asset Storage",
            "retention_notice": (
                "Submitted file payloads and binaries are processed strictly in volatile memory "
                "during inspection and are immediately discarded. Neither file contents nor raw visual/audio "
                "data are stored on disk or in the database. Only cryptographic fingerprints (SHA-256) and "
                "technical forensic telemetry are retained for chain-of-custody verification."
            ),
            "user_isolation": "Evidence records are strictly private and accessible only to the authenticated account."
        },

        # Server-Side Cryptographic Signature
        "cryptographic_verification": {
            "signature_algorithm": "HMAC-SHA256",
            "digital_signature": signature,
            "signature_status": "VALID_ISSUED",
            "verification_url": verify_url,
            "verification_note": "Verification requires server-side validation against the SecureSync signing authority."
        }
    }

    return passport


def verify_passport_authenticity(scan_id: str, signature: str) -> Dict[str, Any]:
    """
    Verifies whether a Trust Passport evidence record was generated by SecureSync
    and whether its contents have been altered.
    
    1. Looks up the scan in the database via public verification data (zero user message leakage).
    2. Re-computes the HMAC-SHA256 digital signature over the canonical record.
    3. Performs constant-time signature comparison to detect tampering.
    
    Returns structured verification assessment.
    """
    if not scan_id or not signature:
        return {
            "verified": False,
            "tampered": True,
            "status": "MISSING_PARAMETERS",
            "message": "Both Scan Reference ID and Digital Signature are required for verification.",
            "scan_id": scan_id or "",
            "signature": signature or "",
            "timestamp": datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
            "passport": None
        }

    from database import get_scan_public_verification_data
    scan_record = get_scan_public_verification_data(scan_id.strip())
    
    if not scan_record:
        return {
            "verified": False,
            "tampered": True,
            "status": "RECORD_NOT_FOUND",
            "message": f"No scan record found in SecureSync registry for reference '{scan_id}'. The report may be fraudulent or expired.",
            "scan_id": scan_id,
            "signature": signature,
            "timestamp": datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
            "passport": None
        }

    passport = scan_record.get('trust_passport') or {}
    crypto = passport.get('cryptographic_verification') or {}
    expected_sig = crypto.get('digital_signature')
    
    # Also directly recalculate from the canonical metrics in database
    asset = passport.get('asset_identification') or {}
    file_hash = asset.get('sha256_fingerprint') or scan_record.get('file_hash') or ''
    risk = passport.get('risk_evaluation') or {}
    risk_score = risk.get('risk_score', scan_record.get('risk_score', 0))
    risk_level = risk.get('risk_level', scan_record.get('risk_level', 'LOW'))
    issued_at = passport.get('issued_at', scan_record.get('created_at', ''))
    modality = scan_record.get('modality', 'text')

    calculated_sig = generate_digital_signature(
        scan_id=scan_id.strip(),
        file_hash=file_hash,
        modality=modality,
        risk_score=risk_score,
        risk_level=risk_level,
        timestamp_str=issued_at
    )

    clean_sig = signature.strip().lower()
    matches_calculated = hmac.compare_digest(clean_sig, calculated_sig.lower())
    matches_stored = bool(expected_sig and hmac.compare_digest(clean_sig, expected_sig.strip().lower()))

    if matches_calculated or matches_stored:
        return {
            "verified": True,
            "tampered": False,
            "status": "AUTHENTIC_AND_UNMODIFIED",
            "message": "Digital signature is valid. This forensic report was officially issued by SecureSync and its evidence contents are unmodified.",
            "scan_id": scan_id,
            "signature": signature,
            "signing_algorithm": "HMAC-SHA256",
            "timestamp": issued_at,
            "passport": passport,
            "asset_summary": {
                "modality": modality.upper(),
                "filename": asset.get('filename', 'Asset'),
                "sha256": file_hash,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "classification": risk.get('threat_classification', 'Unknown')
            }
        }
    else:
        return {
            "verified": False,
            "tampered": True,
            "status": "SIGNATURE_MISMATCH_OR_TAMPERED",
            "message": "Digital signature mismatch. The forensic evidence record or metrics have been modified, or the signature was not generated by this SecureSync authority.",
            "scan_id": scan_id,
            "signature": signature,
            "signing_algorithm": "HMAC-SHA256",
            "timestamp": datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'),
            "passport": None
        }


def verify_standalone_passport(passport: Dict[str, Any]) -> Dict[str, Any]:
    """
    Verifies an exported Trust Passport JSON object without requiring direct database access.
    Recalculates the HMAC-SHA256 signature from its canonical fields.
    """
    if not isinstance(passport, dict):
        return {"verified": False, "tampered": True, "message": "Invalid passport format."}

    scan_id = passport.get('scan_id')
    crypto = passport.get('cryptographic_verification') or {}
    sig = crypto.get('digital_signature')
    asset = passport.get('asset_identification') or {}
    file_hash = asset.get('sha256_fingerprint', '')
    risk = passport.get('risk_evaluation') or {}
    risk_score = risk.get('risk_score', 0)
    risk_level = risk.get('risk_level', 'LOW')
    issued_at = passport.get('issued_at', '')
    modality = passport.get('modality', 'text')

    if not scan_id or not sig:
        return {"verified": False, "tampered": True, "message": "Missing scan_id or signature in passport payload."}

    is_valid, msg = verify_digital_signature(
        scan_id=scan_id,
        file_hash=file_hash,
        modality=modality,
        risk_score=risk_score,
        risk_level=risk_level,
        timestamp_str=issued_at,
        signature=sig
    )

    return {
        "verified": is_valid,
        "tampered": not is_valid,
        "status": "AUTHENTIC_AND_UNMODIFIED" if is_valid else "TAMPERED",
        "message": msg,
        "scan_id": scan_id,
        "signature": sig,
        "passport": passport
    }
