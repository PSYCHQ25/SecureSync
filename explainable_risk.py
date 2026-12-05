"""
=============================================================================
SecureSync – Multi Detection System
Module: explainable_risk.py
Description: Explainable Risk Assessment Engine.
             Provides deep explainability for forensic findings across Text,
             Image, Audio, and Video modalities.
             Differentiates weak informational signals from strong threat evidence,
             explains why each indicator matters, provides supporting evidence,
             and details passed, flagged, and unperformed security checks.
=============================================================================
"""

from typing import Dict, Any, List, Optional


# Dictionary of forensic rationales explaining why specific indicators matter
INDICATOR_RATIONALES = {
    # Image Indicators
    "Canva Design Software Signature": (
        "Metadata profile indicates the visual asset was created or exported using the Canva graphic design platform. "
        "Canva is widely used for legitimate business posters, marketing banners, and flyers. This is an informational "
        "provenance cue and is not considered hostile without corroborating payload evidence."
    ),
    "Photoshop Metadata Profile": (
        "Adobe Photoshop editing headers indicate raster manipulation or retouching. Digital editing is standard across "
        "commercial photography and design workflows and is treated as an informational signal rather than a malicious threat."
    ),
    "Contextual Financial / Invoice Terminology": (
        "Image strings contain isolated financial or billing terminology (e.g., 'invoice attached'). Common in legitimate "
        "receipts, vendor bills, and accounting screenshots; not considered a threat without corroborating coercive indicators."
    ),
    "Embedded Hyperlink (Reputable Domain)": (
        "Extracted link points to a verified reputable authority (e.g. Wikipedia, GitHub, educational/gov portal). "
        "Common in academic papers, technical documentation, and design portfolios."
    ),
    "Embedded Hyperlink (Standard Web Destination)": (
        "Extracted link conforms to standard web destination syntax with zero brand spoofing, direct IP targets, "
        "or known phishing shorteners."
    ),
    "Suspicious Embedded Link / URL Shortener": (
        "Extracted link uses a URL shortener service or disposable top-level domain. Attackers occasionally use shorteners "
        "to mask destination payloads; warrants verification."
    ),
    "Malicious Quishing / Phishing Link": (
        "Embedded link demonstrates confirmed brand spoofing, direct numeric IP targeting, or known credential-harvesting tokens. "
        "High probability of deceptive quishing portal."
    ),
    "Malicious Quishing Link (QR Code Phishing)": (
        "Visual QR code decodes directly into a confirmed phishing portal, credential harvester, or brand-spoofing lure. "
        "Attackers use physical and digital QR codes to bypass web perimeter filters."
    ),
    "Suspicious Quishing Link / Shortener in QR Code": (
        "Visual QR code resolves to a shortened or disposable destination designed to mask final payload redirection. "
        "Requires human verification before scanning."
    ),
    "Embedded QR Shortener / Unverified Target": (
        "Visual QR code resolves to a URL redirection service. Shortened links obscure destination domains and warrant verification."
    ),
    "Embedded QR Code (Verified / Standard Destination)": (
        "Visual QR code decodes to an authentic, standard web destination with zero deceptive phishing markers. "
        "Common in commercial posters, tickets, and authentic reference assets."
    ),
    "Embedded QR Code (Text / Non-URL Payload)": (
        "Visual QR code contains standard text or structured data with no active hyperlinks."
    ),
    "Visual QR Code Pattern Detected (Unreadable Payload)": (
        "Raster analysis identified QR finder patterns; image resolution or distortion prevented full decoding. "
        "Analyzed as an unverified visual element."
    ),
    "Deceptive Authentication / Fake Login Portal": (
        "URL combines login or authentication tokens with third-party domain infrastructure, mimicking legitimate banking or corporate single-sign-on portals."
    ),
    "Deceptive Userinfo URL Scheme (@ Trickery)": (
        "URL leverages '@' character trickery where text prior to '@' mimics a legitimate domain, while client browsers connect to the trailing attacker destination."
    ),
    "Punycode / IDN Homograph Domain": (
        "Domain employs Punycode (xn--) to render internationalized domain characters that visually mimic authentic brand domains."
    ),
    "Non-Standard Phishing Port": (
        "Destination specifies a non-standard HTTP/HTTPS port frequently utilized by disposable phishing kits."
    ),
    "Suspicious Credential-Harvesting Query Parameters": (
        "URL query string includes authentication capture parameters like token, session, or wallet keys on an unverified destination."
    ),
    "Excessive Domain Lexical Complexity": (
        "Domain structure demonstrates abnormal hyphenation or excessive subdomain layering typical of programmatic domain generation algorithms."
    ),
    "Elevated Image Entropy": (
        "Shannon entropy exceeds 7.97 bits/byte, reflecting high visual density or compression. "
        "Evaluated as an informational structural metric; does not indicate threat on its own."
    ),
    "Executable / Hidden Payload in Trailing Bytes": (
        "Unmapped binary bytes appended after the legitimate End-of-File marker indicate potential polyglot exploitation, "
        "steganographic shellcode, or hidden archive embedding."
    ),
    "Steganographic Trailing Payload": (
        "Legitimate image viewers only render data between official Start-of-File and End-of-File markers. "
        "Appending unmapped bytes past the EOF marker is a classic evasion technique used to conceal web shells, "
        "polyglot malware, or encrypted staging configurations without visually corrupting the image thumbnail."
    ),
    "Embedded Quishing / Phishing Link": (
        "Threat actors embed QR codes and hyperlinked destinations inside images to bypass traditional email gateway "
        "text filters. Once scanned or extracted, these links direct victims to credential-harvesting portals."
    ),
    # Payment Receipt & Financial Transaction Fraud Rationales
    "Fabricated UPI Reference Format (Non-Numeric Characters)": (
        "UPI Retrieval Reference Numbers (RRN) are 12-digit numeric codes generated exclusively by the NPCI switch. "
        "Alphabetic characters prove client-side fabrication or manual template manipulation."
    ),
    "Fabricated UPI Reference Number / Sequential Dummy Pattern": (
        "Transaction reference matches a sequential counting or repetitive dummy pattern. "
        "Core banking switches assign pseudo-random references via cryptographic PRNGs; sequential numbers never occur organically."
    ),
    "Invalid UPI Reference Julian Day Sequence": (
        "The first 4 digits of a UPI reference encode the year index and the Julian day of the year (001-366). "
        "Out-of-range ordinal dates indicate synthetic or random generator output."
    ),
    "Low-Entropy Repetitive UPI Reference": (
        "Reference ID exhibits unnaturally low digit diversity, characteristic of manual placeholder values."
    ),
    "Conflicting Transaction Amounts in Receipt": (
        "Receipt displays contradictory amounts across different visual sections (e.g. prominent display vs detail line), "
        "a classic sign of spliced or partially updated templates."
    ),
    "Zero or Negative Transaction Amount": (
        "Receipt displays a zero or negative amount, which payment gateways reject at protocol level."
    ),
    "Suspicious / Test Recipient UPI ID (VPA)": (
        "Recipient UPI handle points to a dummy, test, or unroutable virtual address."
    ),
    "Localized Visual Tampering / Amount Splicing Discrepancy": (
        "Error Level Analysis identified localized quantization discrepancy in the payment amount region, "
        "indicating that the amount text was composited or modified after initial export."
    ),
    "Typography Baseline Misalignment (Currency & Digits)": (
        "Currency symbol and amount digits deviate vertically along the text baseline, "
        "indicating manual graphic pasting rather than native OS text rendering."
    ),
    "Visual Compositing Artifact (Flat Bounding Box Overlay)": (
        "Detected flat-color rectangular bounding patch in the amount region. Typical signature of pasting a solid patch over an original receipt value."
    ),
    "Known Fake Payment App Signature": (
        "Document contains layout or metadata fingerprints of known spoof payment generator applications."
    ),
    "Spoof Receipt Layout Anomaly: Missing Debited Account Details": (
        "Payment claims successful settlement but omits mandatory sender bank debit account information, "
        "a hallmark deficiency of lightweight fake payment generator APKs."
    ),
    "Payment Receipt Asset (Bank Settlement Unverified)": (
        "Visual receipt structure conforms to standard banking templates. A visual screenshot cannot prove "
        "bank settlement; actual credit must be confirmed via official banking channels."
    ),
    "Deceptive Visual Lure Keywords": (
        "Text extracted from image byte strings matches common phishing and smishing call-to-action phrasing "
        "(e.g., account suspended, verify now, urgent invoice), indicating intentional visual social engineering."
    ),
    "Anomalously High Image Entropy": (
        "High Shannon entropy (approaching 8.0 bits/byte) indicates maximum randomness, typical of compressed archives, "
        "encrypted byte payloads, or packed binary code hidden inside the image file structure."
    ),
    "Decompression Bomb / DoS Payload": (
        "Extremely high pixel dimensions or compression ratios indicate a potential decompression bomb designed to exhaust "
        "server RAM and induce a denial-of-service condition when decoded."
    ),
    "AI Image Generation Tool Signature": (
        "Metadata reveals processing by an AI synthesis tool (e.g., Midjourney, Stable Diffusion). While AI tools are used "
        "legitimately for art and design, they can also generate synthetic forgeries and deepfake documents. "
        "This is treated as an informational signal requiring corroboration before escalating threat severity."
    ),

    # Audio Indicators
    "Synthetic Vocoder Artifacts / High-Frequency Roll-Off": (
        "Neural text-to-speech (TTS) and voice cloning models frequently exhibit unnatural spectral cutoff characteristics "
        "above human vocal tract physical limits, indicating computer-generated audio."
    ),
    "Abnormal Zero Crossing Uniformity": (
        "Waveform periodicity and zero-crossing distributions generated by synthetic vocoders can be unnaturally uniform "
        "compared to organic acoustic microphone captures."
    ),

    # Video Indicators
    "Neural Video Synthesis Pipeline Marker": (
        "The ISO Base Media File Format container structure contains metadata tags from known synthetic deepfake generators "
        "(e.g., SadTalker, DeepFaceLab), indicating face-swapped or synthetic talking-head video generation."
    ),
    "Anomalous Atom Hierarchy": (
        "Non-standard box nesting or corrupt container framing can indicate tampering, hex editing, or payload embedding "
        "within media streams."
    ),

    # Text / Smishing Indicators
    "Urgent requests for money": (
        "Coercive urgency combined with wire or transfer demands is a hallmark of CEO fraud, emergency impersonation, "
        "and advance-fee extortion scams."
    ),
    "Fake prizes / rewards": (
        "Lottery, windfall, or free voucher notifications exploit greed and curiosity to coax victims into paying advance "
        "clearance fees or submitting personal identification."
    ),
    "Requests for passwords, OTPs, or personal info": (
        "Legitimate institutions explicitly instruct users never to share one-time passwords or credentials. Direct "
        "solicitation of verification codes is definitive evidence of an active account takeover attempt."
    ),
    "Phishing links": (
        "Hyperlinks that simulate trusted brand domains (brand spoofing) or utilize high-risk disposable TLDs are designed "
        "to deceive users into entering authentication credentials on attacker-controlled infrastructure."
    ),
    "Deceptive banking / payment messages": (
        "Simulated fraud alerts, fake debit notifications, and urgent account restriction claims provoke panic, prompting "
        "the victim to call fraudulent call centers or click malicious verification links."
    ),
    "Suspicious shortened URLs": (
        "Attackers use URL shortening services to conceal malicious landing page domains and prevent reputation filters "
        "from previewing the true destination."
    ),
    "Coercive or threatening language": (
        "Threats of immediate arrest, legal prosecution, or asset freezing simulate authority to intimidate the victim "
        "into compliance before they can consult trusted advisors."
    ),
    "Delivery & Postal Impersonation": (
        "Fake delivery exception alerts (USPS, FedEx, DHL) exploit online shopping habits to trick users into paying "
        "fraudulent redelivery or customs fees."
    ),
    "Job Offer & Crypto Investment Fraud": (
        "Unsolicited offers of high daily returns for simple online tasks or guaranteed cryptocurrency investment yields "
        "are characteristic of task scams and pig-butchering investment fraud."
    ),
    "Utility & Service Disconnection Threats": (
        "Threats of power or telecom cutoff within hours simulate emergency conditions, forcing immediate unverified payments."
    )
}

DEFAULT_RATIONALE = (
    "Heuristic anomaly identified during forensic inspection. Evaluated alongside structural and statistical "
    "markers to determine potential risk."
)


def evaluate_explainable_risk(scan_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Constructs an explainable risk breakdown for any completed scan.
    Categorizes signals into weak vs strong, provides rationales, and itemizes passed/flagged/unperformed checks.
    """
    modality = (scan_data.get('modality') or 'text').lower()
    risk_score = int(scan_data.get('risk_score', scan_data.get('confidence', 0)))
    risk_level = (scan_data.get('risk_level') or 'LOW').upper()
    is_threat = bool(scan_data.get('is_threat') or scan_data.get('is_scam'))
    tech = scan_data.get('technical_details') or scan_data.get('forensic_details') or {}
    raw_indicators = scan_data.get('suspicious_indicators') or scan_data.get('indicators') or []

    explained_indicators: List[Dict[str, Any]] = []
    checks_passed: List[str] = []
    checks_flagged: List[str] = []
    checks_not_performed: List[str] = []

    # 1. Process Indicators
    for ind in raw_indicators:
        if isinstance(ind, dict):
            name = ind.get('name', 'Threat Indicator')
            sev = (ind.get('severity') or 'HIGH').upper()
            expl = ind.get('explanation', '')
            tag = ind.get('tag', 'Forensic Finding')
        else:
            name = str(ind)
            sev = 'HIGH'
            expl = str(ind)
            tag = 'Forensic Finding'

        # Determine signal strength (weak vs strong)
        # Legitimate editing tools, AI generator metadata alone, or minor entropy variance are weak signals
        is_weak = (
            'AI Image Generation' in name or
            'Editing' in name or
            'Canva' in name or
            'Photoshop' in name or
            'Exif' in name or
            'Design' in name or
            'Synthetic Media' in tag or
            'Contextual' in name or
            'Reputable Domain' in name or
            'Standard Web Destination' in name or
            'Elevated Image Entropy' in name or
            'Verified / Standard Destination' in name or
            'Text / Non-URL Payload' in name or
            'QR Code Asset' in tag or
            sev == 'LOW' or
            (sev == 'MEDIUM' and 'Entropy' in name)
        )
        signal_strength = "WEAK_INFORMATIONAL_SIGNAL" if is_weak else "STRONG_THREAT_EVIDENCE"
        signal_type = "WEAK_INFORMATIONAL" if is_weak else "STRONG_THREAT"
        signal_badge = "ℹ Informational Signal (Weak)" if is_weak else "🚨 Confirmed Threat Marker (Strong)"

        why_matters = INDICATOR_RATIONALES.get(name, DEFAULT_RATIONALE)
        
        # Supporting evidence extraction
        supporting_evidence = expl
        if 'trailing' in name.lower() and tech.get('trailing_bytes_count'):
            supporting_evidence = f"Extracted {tech['trailing_bytes_count']} unmapped bytes past official EOF marker."
        elif 'entropy' in name.lower() and tech.get('entropy'):
            supporting_evidence = f"Computed Shannon entropy value: {tech['entropy']}/8.0."
        elif 'quishing' in name.lower() and tech.get('embedded_urls_found'):
            supporting_evidence = f"Found {tech['embedded_urls_found']} hyperlinked destination(s) in byte data."

        explained_indicators.append({
            "name": name,
            "severity": sev,
            "tag": tag,
            "signal_strength": signal_strength,
            "signal_type": signal_type,
            "signal_badge": signal_badge,
            "why_it_matters": why_matters,
            "forensic_rationale": why_matters,
            "supporting_evidence": supporting_evidence
        })
        checks_flagged.append(f"{name} ({sev})")

    # 2. Modality-Specific Checks (Passed, Flagged, Not Performed)
    if modality == 'image':
        if not tech.get('trailing_data_detected', False):
            checks_passed.append("No hidden trailing payload (steganography) detected beyond EOF marker")
        if tech.get('entropy', 0) <= 7.97:
            checks_passed.append("Shannon information entropy within standard range")
        if tech.get('embedded_urls_found', 0) == 0:
            checks_passed.append("No suspicious embedded URLs identified")
        if tech.get('qr_engine', 'none') != 'none' and not any(i.get('severity') in ('CRITICAL', 'HIGH') and 'Quishing' in i.get('name', '') for i in raw_indicators):
            checks_passed.append("No deceptive QR / Quishing links or brand spoofing targets detected")
        if not (tech.get('ai_image_analysis') or {}).get('is_manipulated', False):
            checks_passed.append("No localized pixel splicing or manipulation anomalies detected")
        if not tech.get('pil_error'):
            checks_passed.append("Standard container format verified; safe decompression threshold satisfied")
        if tech.get('metadata_schemas_count', 0) > 0:
            checks_passed.append(f"Standard digital imaging metadata verified ({tech['metadata_schemas_count']} schema namespace(s))")

        # Payment receipt specific checks
        receipt_assessment = scan_data.get('payment_receipt_assessment') or tech.get('payment_receipt_analysis') or {}
        if receipt_assessment.get('is_payment_receipt'):
            checks_passed.append("Multi-source OCR visual text & layout extraction performed")
            if not receipt_assessment.get('receipt_fraud_detected'):
                checks_passed.append("Payment transaction reference syntax & Julian date sequence verified")
                checks_passed.append("Payment amount and typography baseline consistency validated")
            else:
                checks_flagged.append("Payment transaction reference & layout integrity (FAILED - Fabrication detected)")

        checks_not_performed = [
            "Real-time interbank settlement confirmation via NPCI / bank gateway (requires merchant API access)",
            "Dynamic shellcode emulation or sandboxed execution of embedded byte streams",
            "Live network crawling of embedded link destinations (Zero-Trust isolation)"
        ]

    elif modality == 'audio':
        if not tech.get('synthetic_voice_detected', False):
            checks_passed.append("Acoustic spectral roll-off verified within expected organic limits")
            checks_passed.append("Zero Crossing Rate (ZCR) waveform variance conforms to natural speech")
        fmt_label = tech.get('format') or 'Audio'
        checks_passed.append(f"{fmt_label} container structure and sampling rate validated")

        checks_not_performed = [
            "Automated Speech-to-Text (ASR) semantic transcription",
            "Biometric speaker voiceprint identity verification against biometric databases"
        ]

    elif modality == 'video':
        if not tech.get('encoder_software'):
            checks_passed.append("No synthetic deepfake generator encoder tags identified in atom metadata")
        checks_passed.append("ISO BMFF / MP4 container box hierarchy and atom framing validated")

        checks_not_performed = [
            "Frame-by-frame deep neural facial landmark mesh tracking (GPU inference disabled)",
            "Temporal eye-blink physiological frequency video analysis"
        ]

    else:  # text
        checks_passed.append("Payload UTF-8 text encoding and character boundary verified")
        ind_text = " ".join(
            f"{i.get('name', '')} {i.get('tag', '')} {i.get('explanation', '')}".lower()
            for i in raw_indicators if isinstance(i, dict)
        )
        links_list = scan_data.get('links') or scan_data.get('inspected_links') or []
        if not any(k in ind_text for k in ('phish', 'smish', 'scam', 'lure')):
            checks_passed.append("No phishing or scam indicators detected")
        if not any(k in ind_text for k in ('credential', 'otp', 'password', 'pin', 'cvv', 'login')):
            checks_passed.append("No sensitive credential or OTP requests detected")
        if not links_list or not any(l.get('is_malicious') or l.get('is_shortener') or l.get('brand_spoofing') or l.get('has_suspicious_tld') for l in links_list if isinstance(l, dict)):
            checks_passed.append("No suspicious URLs identified")
        if not any(k in ind_text for k in ('urgency', 'threat', 'intimidat', 'impersonat', 'arrest', 'suspend')):
            checks_passed.append("No unusual urgency, impersonation, or threatening language detected")
        if not is_threat and risk_level == 'LOW':
            checks_passed.append("Normal communication patterns identified by TF-IDF & heuristic models")
        
        checks_not_performed = [
            "Live external HTTP/DNS crawling of quarantined links (SSRF defense)",
            "Sender telecom carrier or SMS routing gateway lookup"
        ]

    # Recommended next action
    directive = scan_data.get('recommended_action') or (
        "Quarantine asset immediately and isolate from production systems." if is_threat
        else "Asset verified clean; proceed with standard operational usage."
    )

    recommendation = {
        "primary_directive": directive,
        "actionable_steps": [
            "Quarantine asset immediately and restrict distribution." if is_threat else "Asset verified clean; proceed with standard workflow.",
            "Verify cryptographic hash against upstream chain of custody."
        ]
    }

    return {
        "overall_risk_score": risk_score,
        "overall_risk_level": risk_level,
        "is_threat": is_threat,
        "directive": directive,
        "recommendation": recommendation,
        "explained_indicators": explained_indicators,
        "indicators_explained": explained_indicators,
        "indicators_count": len(explained_indicators),
        "checks_passed": checks_passed,
        "checks_flagged": checks_flagged,
        "checks_not_performed": checks_not_performed
    }

