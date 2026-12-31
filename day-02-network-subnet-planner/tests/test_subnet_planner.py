import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import subnet_planner as sp


class TestAnalyze(unittest.TestCase):
    def test_slash24(self):
        info = sp.analyze("192.168.10.0/24")
        self.assertEqual(info["network"], "192.168.10.0")
        self.assertEqual(info["broadcast"], "192.168.10.255")
        self.assertEqual(info["netmask"], "255.255.255.0")
        self.assertEqual(info["wildcard"], "0.0.0.255")
        self.assertEqual(info["usable_hosts"], 254)
        self.assertEqual(info["first_host"], "192.168.10.1")
        self.assertEqual(info["last_host"], "192.168.10.254")
        self.assertTrue(info["is_private"])

    def test_host_bits_normalised(self):
        self.assertEqual(sp.analyze("10.0.0.55/24")["cidr"], "10.0.0.0/24")

    def test_invalid(self):
        with self.assertRaises(ValueError):
            sp.analyze("999.0.0.0/24")


class TestSplitAndOverlap(unittest.TestCase):
    def test_split_into_4(self):
        subs = sp.split("192.168.1.0/24", 26)
        self.assertEqual(len(subs), 4)
        self.assertEqual(subs[1]["cidr"], "192.168.1.64/26")
        self.assertEqual(subs[0]["usable_hosts"], 62)

    def test_split_bad_prefix(self):
        with self.assertRaises(ValueError):
            sp.split("192.168.1.0/24", 24)

    def test_overlap(self):
        self.assertTrue(sp.overlaps("10.0.0.0/24", "10.0.0.128/25"))
        self.assertFalse(sp.overlaps("10.0.0.0/24", "10.0.1.0/24"))


class TestNotesAndPlans(unittest.TestCase):
    def test_guest_note(self):
        notes = sp.security_notes("192.168.50.0/24", "Guest")
        self.assertTrue(any("isolated" in n for _, n in notes))

    def test_public_note_is_high(self):
        notes = sp.security_notes("8.8.8.0/24", "DMZ")
        self.assertEqual(notes[0][0], "high")

    def test_add_overlap_and_delete(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "plans.json")
            sp.add_plan("LAN", "10.0.0.0/24", "LAN", path=path)
            second = sp.add_plan("Clash", "10.0.0.0/25", "Guest", path=path)
            self.assertEqual(second["overlaps_with"], ["LAN"])
            self.assertTrue(sp.delete_plan(second["id"], path=path))
            self.assertEqual(len(sp.load_plans(path)), 1)

    def test_bad_zone(self):
        with self.assertRaises(ValueError):
            sp.add_plan("X", "10.0.0.0/24", "Nope")


if __name__ == "__main__":
    unittest.main()
