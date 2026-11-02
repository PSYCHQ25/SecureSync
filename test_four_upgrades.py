"""
test_four_upgrades.py - Comprehensive Automated Verification for Four SecureSync Upgrades

1. Safe Link Inspector (SSRF Protection, Defanging, Deobfuscation, Shorteners, Static Warnings)
2. Evidence Timeline (Chronological Milestones, User Isolation)
3. Privacy Control Centre (Transparency Disclosures, Granular Ownership Deletion, Modality Purge)
4. Explainable Risk Assessment (Weak vs Strong Signal Categorization, Rationales, Verification Scope)
"""

import io
import json
import pytest
from app import app
import database
import safe_link_inspector
import evidence_timeline
import explainable_risk


@pytest.fixture
def client():
    """Create Flask test client with test configuration."""
    app.config['TESTING'] = True
    app.config['WTF_CSRF_ENABLED'] = False
    with app.test_client() as client:
        yield client


@pytest.fixture
def test_users(client):
    """Seed two distinct test users to verify strict tenant isolation."""
    user_a = {
        'username': 'alice_analyst',
        'email': 'alice@example.com',
        'password': 'SecurePassword123!'
    }
    user_b = {
        'username': 'bob_adversary',
        'email': 'bob@example.com',
        'password': 'SecurePassword123!'
    }

    # Register User A (or retrieve if exists)
    user_a_record = database.get_user_by_username(user_a['username'])
    if not user_a_record:
        database.register_user(user_a['username'], user_a['email'], user_a['password'])
        user_a_record = database.get_user_by_username(user_a['username'])

    # Register User B (or retrieve if exists)
    user_b_record = database.get_user_by_username(user_b['username'])
    if not user_b_record:
        database.register_user(user_b['username'], user_b['email'], user_b['password'])
        user_b_record = database.get_user_by_username(user_b['username'])

    return {
        'user_a': user_a_record,
        'user_a_creds': user_a,
        'user_b': user_b_record,
        'user_b_creds': user_b
    }


# ==============================================================================
# FEATURE 1: SAFE LINK INSPECTOR TESTS
# ==============================================================================

class TestSafeLinkInspector:
    def test_ssrf_risk_blocking(self):
        """Verify strict SSRF defense blocking loopback, RFC1918 subnets, and cloud metadata."""
        def check_risk(addr):
            is_risk, _ = safe_link_inspector.is_ssrf_risk_address(addr)
            return is_risk

        # Loopback
        assert check_risk("127.0.0.1") is True
        assert check_risk("127.0.1.10") is True
        assert check_risk("localhost") is True
        assert check_risk("0.0.0.0") is True

        # Cloud Metadata endpoint (AWS / GCP / Azure)
        assert check_risk("169.254.169.254") is True

        # RFC1918 Private ranges
        assert check_risk("10.0.0.1") is True
        assert check_risk("172.16.5.20") is True
        assert check_risk("192.168.1.1") is True

        # Public domains (SSRF safe)
        assert check_risk("8.8.8.8") is False
        assert check_risk("google.com") is False

    def test_url_defanging(self):
        """Verify links are safely rewritten to prevent accidental one-click browser execution."""
        assert safe_link_inspector.defang_url("http://malicious.com") == "hxxp://malicious[.]com"
        assert safe_link_inspector.defang_url("https://secure.bank-update.xyz/login") == "hxxps://secure[.]bank-update[.]xyz/login"

    def test_obfuscated_url_deobfuscation(self):
        """Verify extraction and normalization of obfuscated [dot] and (dot) links."""
        text = "Check this alert hxxp://chase-update[dot]com/verify or bit(dot)ly/prize"
        normalized = safe_link_inspector.deobfuscate_text_urls(text)
        assert "http://chase-update.com/verify" in normalized
        assert "bit.ly/prize" in normalized

    def test_shortener_and_brand_spoofing_detection(self):
        """Verify high-risk shortener identification and phishing brand spoofing detection."""
        # Shortener
        res_short = safe_link_inspector.inspect_single_link("https://bit.ly/bank-auth")
        assert res_short["is_shortener"] is True
        assert res_short["category"] == "SUSPICIOUS_INDICATOR"
        assert any("Shorten" in ind["name"] for ind in res_short["indicators"])

        # Phishing Brand Spoofing
        res_spoof = safe_link_inspector.inspect_single_link("http://chase-verification-center.top/login")
        assert res_spoof["brand_spoofing"] is True
        assert res_spoof["has_suspicious_tld"] is True
        assert res_spoof["category"] == "CONFIRMED_THREAT_LURE"

        # Static Unverified Notice always present
        assert "unverified_warning" in res_short
        assert len(res_short["unverified_warning"]) > 0

    def test_api_inspect_link_endpoint(self, client, test_users):
        """Verify POST /api/inspect-link returns zero-trust structured JSON and SSRF checks."""
        # Log in first
        client.post('/login', data={
            'username': test_users['user_a_creds']['username'],
            'password': test_users['user_a_creds']['password']
        })

        # Legitimate link
        res = client.post('/api/inspect-link', json={'url': 'https://github.com/torvalds/linux'})
        assert res.status_code == 200
        data = res.get_json()
        assert data['status'] == 'success'
        assert data['inspection']['domain'] == 'github.com'
        assert data['inspection']['category'] == 'OFFICIAL_REPUTABLE'

        # Dangerous loopback link
        res_loopback = client.post('/api/inspect-link', json={'url': 'http://127.0.0.1:8080/admin'})
        assert res_loopback.status_code == 200
        data_loopback = res_loopback.get_json()
        assert data_loopback['inspection']['is_ssrf_risk'] is True
        assert data_loopback['inspection']['category'] == 'CONFIRMED_THREAT_LURE'


# ==============================================================================
# FEATURE 2: EVIDENCE TIMELINE TESTS
# ==============================================================================

class TestEvidenceTimeline:
    def test_timeline_milestones_generation(self):
        """Verify chronological timeline generates factual, ordered stages with timestamps."""
        scan_data = {
            'scan_id': 'SCN-TIMELINE-001',
            'modality': 'image',
            'created_at': '2026-11-01 12:00:00 UTC',
            'risk_level': 'MEDIUM',
            'risk_score': 35,
            'threat_classification': 'Informational Anomaly',
            'filename': 'invoice_graphic.png',
            'suspicious_indicators': [
                {'name': 'Canva Design Tool Artifacts', 'severity': 'LOW', 'explanation': 'Canva metadata found.'}
            ],
            'technical_details': {
                'format': 'PNG',
                'dimensions': '1200x800',
                'file_size_formatted': '240 KB',
                'sha256': 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2'
            }
        }
        timeline = evidence_timeline.build_evidence_timeline(scan_data, include_pdf_ready=True)

        assert len(timeline) >= 6
        phases = [step['phase'] for step in timeline]
        assert any("Submission" in p for p in phases)
        assert any("Execution" in p or "Initiation" in p for p in phases)
        assert any("Verdict" in p or "Complete" in p for p in phases)

        for step in timeline:
            assert step['timestamp']
            assert step['description']
            assert step['status_color']

    def test_timeline_user_isolation(self, client, test_users):
        """Verify users can only retrieve evidence timelines for their own scans."""
        # User A logs in and saves a scan
        client.post('/login', data={
            'username': test_users['user_a_creds']['username'],
            'password': test_users['user_a_creds']['password']
        })
        scan_id_a = database.save_scan(
            user_id=test_users['user_a']['id'],
            modality="text",
            submitted_message="Confidential company discussion",
            threat_classification="Clean",
            detection_reasons=["Heuristic check passed"],
            suspicious_indicators=[],
            risk_level="LOW",
            risk_score=5,
            recommended_action="Maintain defensive posture"
        )

        # Alice retrieves her scan -> 200 OK with evidence_timeline
        res_a = client.get(f'/api/scan/{scan_id_a}')
        assert res_a.status_code == 200
        data_a = res_a.get_json()
        assert 'evidence_timeline' in data_a['scan']

        # Alice logs out
        client.get('/logout')

        # Bob logs in
        client.post('/login', data={
            'username': test_users['user_b_creds']['username'],
            'password': test_users['user_b_creds']['password']
        })

        # Bob attempts to access Alice's scan timeline -> 404 (or blocked)
        res_b = client.get(f'/api/scan/{scan_id_a}')
        assert res_b.status_code == 404


# ==============================================================================
# FEATURE 3: PRIVACY CONTROL CENTRE TESTS
# ==============================================================================

class TestPrivacyControlCentre:
    def test_privacy_control_page_authentication(self, client, test_users):
        """Verify /privacy-control requires authentication and loads disclosures."""
        # Unauthenticated -> redirect to login
        res_anon = client.get('/privacy-control')
        assert res_anon.status_code == 302
        assert '/login' in res_anon.headers.get('Location', '')

        # Authenticated -> 200 OK
        client.post('/login', data={
            'username': test_users['user_a_creds']['username'],
            'password': test_users['user_a_creds']['password']
        })
        res_auth = client.get('/privacy-control')
        assert res_auth.status_code == 200
        assert b"Privacy Control Centre" in res_auth.data
        assert b"Zero Permanent Media Storage" in res_auth.data

    def test_single_scan_ownership_deletion(self, client, test_users):
        """Verify DELETE /api/scan/<id> succeeds for owner and rejects unauthorized users."""
        scan_alice = database.save_scan(
            user_id=test_users['user_a']['id'],
            modality="text",
            submitted_message="To be deleted by Alice",
            threat_classification="Clean",
            detection_reasons=["Baseline passed"],
            suspicious_indicators=[],
            risk_level="LOW",
            risk_score=0,
            recommended_action="None"
        )

        # Bob logs in and tries to delete Alice's scan -> 404
        client.post('/login', data={
            'username': test_users['user_b_creds']['username'],
            'password': test_users['user_b_creds']['password']
        })
        res_del_bob = client.delete(f'/api/scan/{scan_alice}')
        assert res_del_bob.status_code == 404
        # Verify scan still exists in database
        assert database.get_scan_by_id(scan_alice, user_id=test_users['user_a']['id']) is not None

        # Bob logs out, Alice logs in
        client.get('/logout')
        client.post('/login', data={
            'username': test_users['user_a_creds']['username'],
            'password': test_users['user_a_creds']['password']
        })

        # Alice deletes her own scan -> 200 OK
        res_del_alice = client.delete(f'/api/scan/{scan_alice}')
        assert res_del_alice.status_code == 200
        # Verify scan is permanently deleted
        assert database.get_scan_by_id(scan_alice, user_id=test_users['user_a']['id']) is None

    def test_delete_by_modality(self, client, test_users):
        """Verify POST /account/delete-modality purges only selected modality for authenticated user."""
        client.post('/login', data={
            'username': test_users['user_a_creds']['username'],
            'password': test_users['user_a_creds']['password']
        })

        # Insert 1 audio scan and 1 video scan for Alice
        scan_audio = database.save_scan(
            user_id=test_users['user_a']['id'],
            modality="audio",
            submitted_message="Audio sample",
            threat_classification="Clean",
            detection_reasons=["Audio valid"],
            suspicious_indicators=[],
            risk_level="LOW",
            risk_score=10,
            recommended_action="None"
        )
        scan_video = database.save_scan(
            user_id=test_users['user_a']['id'],
            modality="video",
            submitted_message="Video sample",
            threat_classification="Clean",
            detection_reasons=["Video valid"],
            suspicious_indicators=[],
            risk_level="LOW",
            risk_score=15,
            recommended_action="None"
        )

        # Delete only audio modality
        res = client.post('/account/delete-modality', data={'modality': 'audio'}, follow_redirects=True)
        assert res.status_code == 200

        # Verify audio scan is gone, video scan remains
        assert database.get_scan_by_id(scan_audio, user_id=test_users['user_a']['id']) is None
        assert database.get_scan_by_id(scan_video, user_id=test_users['user_a']['id']) is not None


# ==============================================================================
# FEATURE 4: EXPLAINABLE RISK ASSESSMENT TESTS
# ==============================================================================

class TestExplainableRiskAssessment:
    def test_weak_vs_strong_signal_distinction(self):
        """Verify Canva/Photoshop/Exif are tagged WEAK_INFORMATIONAL, while trailing bytes/stego are STRONG_THREAT."""
        scan_data = {
            'modality': 'image',
            'risk_level': 'LOW',
            'risk_score': 20,
            'suspicious_indicators': [
                {
                    'name': 'Canva Design Software Signature',
                    'severity': 'LOW',
                    'explanation': 'Canva metadata in XMP profile.'
                },
                {
                    'name': 'Photoshop Metadata Profile',
                    'severity': 'LOW',
                    'explanation': 'Adobe Photoshop editing header found.'
                },
                {
                    'name': 'Executable / Hidden Payload in Trailing Bytes',
                    'severity': 'CRITICAL',
                    'explanation': '3420 bytes of executable code detected after EOI.'
                }
            ]
        }

        eval_res = explainable_risk.evaluate_explainable_risk(scan_data)
        explained = eval_res['indicators_explained']

        assert len(explained) == 3

        # Canva -> Weak Informational
        canva = next(i for i in explained if 'Canva' in i['name'])
        assert canva['signal_type'] == 'WEAK_INFORMATIONAL'
        assert "Canva" in canva['forensic_rationale']

        # Photoshop -> Weak Informational
        ps = next(i for i in explained if 'Photoshop' in i['name'])
        assert ps['signal_type'] == 'WEAK_INFORMATIONAL'

        # Trailing payload -> Strong Threat Marker
        payload = next(i for i in explained if 'Trailing Bytes' in i['name'])
        assert payload['signal_type'] == 'STRONG_THREAT'
        assert payload['severity'] == 'CRITICAL'

    def test_scope_checks_and_boundaries(self):
        """Verify checks passed, flagged, and unperformed are populated factually."""
        scan_data = {
            'modality': 'text',
            'risk_level': 'HIGH',
            'risk_score': 85,
            'is_threat': True,
            'suspicious_indicators': [
                {
                    'name': 'High-Risk URL Shortener',
                    'severity': 'HIGH',
                    'explanation': 'bit.ly link masquerading as Chase bank.'
                }
            ],
            'technical_details': {
                'char_count': 140,
                'sha256': '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff'
            }
        }

        eval_res = explainable_risk.evaluate_explainable_risk(scan_data)
        assert len(eval_res['checks_passed']) > 0
        assert len(eval_res['checks_flagged']) == 1
        assert "High-Risk URL Shortener" in eval_res['checks_flagged'][0]
        assert len(eval_res['checks_not_performed']) > 0
        assert any("sandbox" in c.lower() or "crawling" in c.lower() for c in eval_res['checks_not_performed'])
        assert eval_res['recommendation']['primary_directive']
        assert len(eval_res['recommendation']['actionable_steps']) > 0
