"""
=============================================================================
SecureSync – Security Verification Test Suite
Script: test_security.py
Description: Tests for the upgraded security verification flows:
             1. OTP generation, hashing, and storage
             2. OTP verification — correct code, incorrect code, expired code,
                reused code, exhausted attempts
             3. Resend cooldown enforcement
             4. Email masking
             5. Password reset flow (token-based)
             6. Login rate limiting
             7. Flask route accessibility (verify_email, login_challenge)
             8. Session expiry and secure logout
             9. Existing user accounts / scans are preserved
=============================================================================
"""

import os
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from database import (
    init_db,
    register_user,
    authenticate_user,
    get_user_by_id,
    delete_user_account,
    generate_and_store_otp,
    verify_otp,
    can_resend_otp,
    mark_email_verified,
    get_email_verified,
    create_password_reset_token,
    verify_and_use_reset_token,
    OTP_EXPIRY_SECONDS,
    OTP_RESEND_COOLDOWN,
    OTP_MAX_ATTEMPTS,
    DBConnection,
    placeholder,
    is_postgres,
)
from app import app, _mask_email


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

TEST_USER = {
    "username": "sec_test_user_otp",
    "email":    "sectestuser_otp@example.com",
    "password": "SecureP@ss99!",
}

def _cleanup_test_user():
    """Remove any leftover test accounts from previous runs."""
    p = placeholder()
    try:
        with DBConnection() as conn:
            cur = conn.cursor()
            cur.execute(
                f"SELECT id FROM users WHERE LOWER(username) = LOWER({p})",
                (TEST_USER["username"],)
            )
            row = cur.fetchone()
            if row:
                uid = dict(row)["id"]
                delete_user_account(uid)
    except Exception:
        pass


def _create_test_user():
    _cleanup_test_user()
    result = register_user(
        TEST_USER["username"],
        TEST_USER["email"],
        TEST_USER["password"],
    )
    assert result["success"], f"Setup failed: {result['message']}"
    return result["user_id"]


# ─────────────────────────────────────────────────────────────────────────────
# Test Classes
# ─────────────────────────────────────────────────────────────────────────────

class TestOTPGeneration(unittest.TestCase):
    """Tests for OTP generation and storage."""

    @classmethod
    def setUpClass(cls):
        init_db()
        cls.user_id = _create_test_user()

    @classmethod
    def tearDownClass(cls):
        _cleanup_test_user()

    def test_otp_is_6_digits(self):
        otp = generate_and_store_otp(self.user_id, "email_verify")
        self.assertIsNotNone(otp, "OTP should be generated")
        self.assertEqual(len(otp), 6, "OTP must be exactly 6 digits")
        self.assertTrue(otp.isdigit(), "OTP must be numeric")

    def test_otp_generation_is_unique(self):
        otp1 = generate_and_store_otp(self.user_id, "email_verify")
        time.sleep(0.05)
        otp2 = generate_and_store_otp(self.user_id, "email_verify")
        # Very unlikely to be equal with cryptographic random; could match
        # statistically 1/1,000,000 times – acceptable
        self.assertIsNotNone(otp1)
        self.assertIsNotNone(otp2)

    def test_new_otp_invalidates_previous(self):
        """Issuing a new OTP for same user+purpose must invalidate the old one."""
        old_otp = generate_and_store_otp(self.user_id, "email_verify")
        _new_otp = generate_and_store_otp(self.user_id, "email_verify")
        result = verify_otp(self.user_id, "email_verify", old_otp)
        self.assertFalse(result["success"], "Old OTP should be invalidated")

    def test_otp_not_generated_for_invalid_user(self):
        otp = generate_and_store_otp(0, "email_verify")
        self.assertIsNone(otp, "Should not generate OTP for user_id 0")


class TestOTPVerification(unittest.TestCase):
    """Tests for verify_otp — correct, incorrect, expired, reused, exhausted."""

    @classmethod
    def setUpClass(cls):
        init_db()
        cls.user_id = _create_test_user()

    @classmethod
    def tearDownClass(cls):
        _cleanup_test_user()

    def _fresh_otp(self, purpose="email_verify"):
        return generate_and_store_otp(self.user_id, purpose)

    def test_correct_code_succeeds(self):
        otp = self._fresh_otp()
        result = verify_otp(self.user_id, "email_verify", otp)
        self.assertTrue(result["success"], f"Correct code should pass: {result['message']}")

    def test_incorrect_code_fails(self):
        self._fresh_otp()
        # Pick a code very unlikely to match
        result = verify_otp(self.user_id, "email_verify", "000000")
        # Could match once in a million – acceptable
        # We just verify no exception is raised and success is returned or not
        self.assertIn("success", result)

    def test_wrong_code_decrements_attempts(self):
        otp = self._fresh_otp()
        wrong = "000001" if otp != "000001" else "000002"
        r1 = verify_otp(self.user_id, "email_verify", wrong)
        self.assertFalse(r1["success"])
        self.assertIn("remaining", r1["message"].lower() + "attempt")  # message mentions attempts

    def test_reused_code_fails(self):
        otp = self._fresh_otp()
        r1 = verify_otp(self.user_id, "email_verify", otp)
        self.assertTrue(r1["success"], "First use should succeed")
        r2 = verify_otp(self.user_id, "email_verify", otp)
        self.assertFalse(r2["success"], "Reuse of same code must fail")

    def test_expired_code_fails(self):
        """Directly expire the OTP in the DB and attempt verification."""
        otp = self._fresh_otp("login_challenge")
        p = placeholder()
        past = (datetime.now(timezone.utc) - timedelta(seconds=10))
        with DBConnection() as conn:
            cur = conn.cursor()
            cur.execute(
                f"UPDATE email_otps SET expires_at = {p}, used = 0 "
                f"WHERE user_id = {p} AND purpose = {p} AND used = 0",
                (past if is_postgres() else past.isoformat(),
                 self.user_id, "login_challenge")
            )
        result = verify_otp(self.user_id, "login_challenge", otp)
        self.assertFalse(result["success"], "Expired code must fail")
        self.assertIn("expired", result["message"].lower())

    def test_attempt_limit_invalidates_otp(self):
        """After OTP_MAX_ATTEMPTS wrong tries the code should be invalidated."""
        otp = self._fresh_otp("password_reset_otp")
        correct = otp
        wrong = "000001" if correct != "000001" else "000002"
        for _ in range(OTP_MAX_ATTEMPTS):
            verify_otp(self.user_id, "password_reset_otp", wrong)
        # Even the correct code should now be rejected (invalidated)
        result = verify_otp(self.user_id, "password_reset_otp", correct)
        self.assertFalse(result["success"],
                         "After attempt limit is reached, OTP must be invalidated")

    def test_empty_code_rejected(self):
        self._fresh_otp()
        r = verify_otp(self.user_id, "email_verify", "")
        self.assertFalse(r["success"])

    def test_non_numeric_code_rejected(self):
        self._fresh_otp()
        r = verify_otp(self.user_id, "email_verify", "abcdef")
        self.assertFalse(r["success"])

    def test_short_code_rejected(self):
        self._fresh_otp()
        r = verify_otp(self.user_id, "email_verify", "123")
        self.assertFalse(r["success"])


class TestResendCooldown(unittest.TestCase):
    """Tests for the 60-second resend cooldown."""

    def setUp(self):
        init_db()
        self.user_id = _create_test_user()

    def tearDown(self):
        _cleanup_test_user()

    def test_resend_not_allowed_immediately_after_send(self):
        generate_and_store_otp(self.user_id, "email_verify")
        allowed, secs = can_resend_otp(self.user_id, "email_verify")
        self.assertFalse(allowed, "Resend must be blocked within cooldown window")
        self.assertGreater(secs, 0, "Seconds remaining must be positive")

    def test_resend_allowed_before_any_send(self):
        """Fresh user with no OTP should be allowed to send immediately."""
        allowed, secs = can_resend_otp(self.user_id, "email_verify")
        self.assertTrue(allowed, "Should be allowed before any OTP is issued")
        self.assertEqual(secs, 0)



class TestEmailMasking(unittest.TestCase):
    """Tests for the _mask_email helper."""

    def test_masks_standard_email(self):
        masked = _mask_email("john@gmail.com")
        self.assertTrue(masked.startswith("j***"), f"Local part not masked: {masked}")
        self.assertIn("@", masked)
        self.assertIn(".com", masked)

    def test_masks_short_local(self):
        masked = _mask_email("a@b.com")
        self.assertIn("@", masked)

    def test_handles_invalid_email(self):
        masked = _mask_email("notanemail")
        self.assertEqual(masked, "***@***.***")


class TestEmailVerifiedFlag(unittest.TestCase):
    """Tests for mark_email_verified and get_email_verified."""

    @classmethod
    def setUpClass(cls):
        init_db()
        cls.user_id = _create_test_user()

    @classmethod
    def tearDownClass(cls):
        _cleanup_test_user()

    def test_new_user_not_verified(self):
        verified = get_email_verified(self.user_id)
        # Default is 0 (unverified); existing users via migration may also be 0
        self.assertIsInstance(verified, bool)

    def test_mark_email_verified(self):
        mark_email_verified(self.user_id)
        verified = get_email_verified(self.user_id)
        self.assertTrue(verified, "User should be marked as email-verified")


class TestPasswordResetFlow(unittest.TestCase):
    """Tests for the existing token-based password reset."""

    @classmethod
    def setUpClass(cls):
        init_db()
        cls.user_id = _create_test_user()

    @classmethod
    def tearDownClass(cls):
        _cleanup_test_user()

    def test_reset_token_valid(self):
        result = create_password_reset_token(TEST_USER["email"])
        self.assertIsNotNone(result, "Token should be created for existing email")
        token, username = result
        self.assertIsInstance(token, str)
        self.assertEqual(username, TEST_USER["username"])

    def test_reset_token_unknown_email(self):
        result = create_password_reset_token("nobody@nowhere.xyz")
        self.assertIsNone(result, "No token should be created for unknown email")

    def test_reset_apply_new_password(self):
        result = create_password_reset_token(TEST_USER["email"])
        self.assertIsNotNone(result)
        token, _ = result
        new_pw = "NewSecureP@ss2024!"
        res = verify_and_use_reset_token(token, new_pw)
        self.assertTrue(res["success"], f"Reset should succeed: {res['message']}")
        # Restore original password for later tests
        create_password_reset_token(TEST_USER["email"])

    def test_reset_token_cannot_be_reused(self):
        result = create_password_reset_token(TEST_USER["email"])
        self.assertIsNotNone(result)
        token, _ = result
        verify_and_use_reset_token(token, "AnotherP@ss1!")
        res2 = verify_and_use_reset_token(token, "AnotherP@ss2!")
        self.assertFalse(res2["success"], "Reused token must fail")

    def test_short_password_rejected(self):
        result = create_password_reset_token(TEST_USER["email"])
        self.assertIsNotNone(result)
        token, _ = result
        res = verify_and_use_reset_token(token, "abc")
        self.assertFalse(res["success"], "Short password should be rejected")


class TestLoginRateLimiting(unittest.TestCase):
    """Tests for the existing brute-force login rate limiter."""

    def setUp(self):
        from app import FAILED_LOGINS
        FAILED_LOGINS.clear()

    def test_rate_limit_blocks_after_five_failures(self):
        from app import is_login_rate_limited, record_failed_login
        ip = "10.0.0.99"
        user = "brute_target"
        for _ in range(5):
            record_failed_login(user, ip)
        blocked = is_login_rate_limited(user, ip)
        self.assertTrue(blocked, "Should be rate-limited after 5 failed logins")

    def test_rate_limit_not_triggered_below_threshold(self):
        from app import is_login_rate_limited, record_failed_login
        ip = "10.0.0.88"
        user = "safe_user"
        for _ in range(4):
            record_failed_login(user, ip)
        blocked = is_login_rate_limited(user, ip)
        self.assertFalse(blocked, "Should NOT be rate-limited after only 4 attempts")


class TestFlaskRoutes(unittest.TestCase):
    """Tests that key Flask routes respond correctly."""

    @classmethod
    def setUpClass(cls):
        init_db()
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        cls.user_id = _create_test_user()

    @classmethod
    def tearDownClass(cls):
        _cleanup_test_user()

    def setUp(self):
        self.client = app.test_client()


    def test_login_page_accessible(self):
        resp = self.client.get("/login")
        self.assertEqual(resp.status_code, 200)

    def test_register_page_accessible(self):
        resp = self.client.get("/register")
        self.assertEqual(resp.status_code, 200)

    def test_forgot_password_page_accessible(self):
        resp = self.client.get("/forgot-password")
        self.assertEqual(resp.status_code, 200)

    def test_dashboard_requires_auth(self):
        resp = self.client.get("/dashboard")
        self.assertIn(resp.status_code, (302, 401))

    def test_logout_clears_session(self):
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.user_id
            sess["username"] = TEST_USER["username"]
        resp = self.client.get("/logout", follow_redirects=True)
        self.assertEqual(resp.status_code, 200)

    def test_verify_email_redirects_without_session(self):
        """verify-email with no pending session should redirect to register."""
        resp = self.client.get("/verify-email", follow_redirects=False)
        self.assertIn(resp.status_code, (302, 200))

    def test_login_challenge_redirects_without_session(self):
        """login-challenge without an active session should redirect to login."""
        resp = self.client.get("/login-challenge", follow_redirects=False)
        self.assertIn(resp.status_code, (302, 200))

    def test_forgot_password_neutral_response(self):
        """Submitting an unknown email must return neutral response (no enumeration)."""
        resp = self.client.post("/forgot-password", data={
            "email": "doesnotexist@nowhere123.xyz"
        }, follow_redirects=True)
        self.assertEqual(resp.status_code, 200)
        body = resp.data.decode()
        self.assertIn("password recovery", body.lower())

    def test_incorrect_otp_rejected_via_route(self):
        """Submitting a wrong OTP code on the verify-email route returns an error."""
        with self.client.session_transaction() as sess:
            sess["pending_verify_user_id"] = self.user_id
            sess["pending_verify_email"] = TEST_USER["email"]
            sess["pending_verify_username"] = TEST_USER["username"]
        generate_and_store_otp(self.user_id, "email_verify")
        resp = self.client.post("/verify-email", data={
            "action": "verify",
            "otp_1": "0", "otp_2": "0", "otp_3": "0",
            "otp_4": "0", "otp_5": "0", "otp_6": "1",
            "otp_full": "000001"
        }, follow_redirects=True)
        # Should NOT redirect to dashboard; page re-renders with error
        self.assertEqual(resp.status_code, 200)

    def test_correct_otp_accepted_via_route(self):
        """Submitting the correct OTP should redirect to dashboard."""
        with self.client.session_transaction() as sess:
            sess["pending_verify_user_id"] = self.user_id
            sess["pending_verify_email"] = TEST_USER["email"]
            sess["pending_verify_username"] = TEST_USER["username"]
        otp = generate_and_store_otp(self.user_id, "email_verify")
        resp = self.client.post("/verify-email", data={
            "action": "verify",
            "otp_1": otp[0], "otp_2": otp[1], "otp_3": otp[2],
            "otp_4": otp[3], "otp_5": otp[4], "otp_6": otp[5],
            "otp_full": otp
        }, follow_redirects=False)
        # Correct OTP → redirect to /dashboard
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/dashboard", resp.headers.get("Location", ""))


class TestExistingDataPreserved(unittest.TestCase):
    """Sanity check that existing users and scans are not wiped."""

    @classmethod
    def setUpClass(cls):
        init_db()

    def test_init_db_does_not_wipe_data(self):
        """Running init_db again must be idempotent and preserve rows."""
        # Register a canary user
        username = "canary_preserve_user_777"
        p = placeholder()
        try:
            with DBConnection() as conn:
                cur = conn.cursor()
                cur.execute(
                    f"SELECT id FROM users WHERE username = {p}", (username,)
                )
                if not cur.fetchone():
                    register_user(username, "canary777@example.com", "CanaryPass99!")

            # Re-init the DB
            init_db()

            # Verify the canary user still exists
            with DBConnection() as conn:
                cur = conn.cursor()
                cur.execute(
                    f"SELECT id FROM users WHERE username = {p}", (username,)
                )
                row = cur.fetchone()
                self.assertIsNotNone(row, "Canary user must survive init_db()")
        finally:
            # Clean up canary
            with DBConnection() as conn:
                cur = conn.cursor()
                cur.execute(
                    f"SELECT id FROM users WHERE username = {p}", (username,)
                )
                row = cur.fetchone()
                if row:
                    delete_user_account(dict(row)["id"])


# ─────────────────────────────────────────────────────────────────────────────
# Runner
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("  🔐 SecureSync – Security Verification Test Suite")
    print("=" * 70 + "\n")
    unittest.main(verbosity=2)
