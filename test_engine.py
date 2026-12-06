import unittest
from app import engine


class EngineTests(unittest.TestCase):
    def test_scam_message_is_high_risk(self):
        v = engine.analyze_message("URGENT ! Votre colis est bloqué, payez 2 € ici : bit.ly/x")
        self.assertEqual(v.level, "high")

    def test_normal_message_is_low_risk_and_capped(self):
        v = engine.analyze_message("On se voit demain à 18h pour le match ?")
        self.assertEqual(v.level, "low")
        self.assertLessEqual(v.trust, engine.MAX_TRUST)

    def test_brand_impersonation_url(self):
        v = engine.analyze_url("http://paypal-secure-login.xyz/verify")
        self.assertEqual(v.level, "high")

    def test_official_domain_not_flagged_as_brand_fake(self):
        v = engine.analyze_url("https://www.paypal.com")
        self.assertEqual(v.level, "low")

    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            engine.analyze_url("pas une url")

    def test_phone_country_and_ping_area(self):
        self.assertIn("France", engine.analyze_phone("+33 6 12 34 56 78").findings[0]["text"])
        self.assertGreaterEqual(engine.analyze_phone("+1 809 555 0123").risk, 30)

    def test_invalid_phone(self):
        with self.assertRaises(ValueError):
            engine.analyze_phone("abc")


if __name__ == "__main__":
    unittest.main()
