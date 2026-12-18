import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sync_feed import sync


def entry(name, version="1.0.0.0"):
    return {"InternalName": name, "AssemblyVersion": version}


class FeedTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "repo.json"
        self.lithium = entry("LithiumXIV", "2.0.0.0")
        self.before = json.dumps([self.lithium, entry("Removed")]).encode()
        self.path.write_bytes(self.before)
        verify = patch("sync_feed.verify_release")
        self.verify = verify.start()
        self.addCleanup(verify.stop)

    def test_mirror_new_plugins_and_removals_without_allowlist(self):
        shared = [self.lithium, entry("vnavmesh"), entry("FuturePlugin")]
        sync(self.path, shared)
        self.assertEqual(json.loads(self.path.read_bytes()), shared)
        self.assertEqual(self.verify.call_count, 2)
        self.verify.reset_mock()
        sync(self.path, shared)
        self.verify.assert_not_called()

    def test_publisher_ahead_of_shared_catalog(self):
        sync(self.path, [entry("LithiumXIV"), entry("FuturePlugin")])
        self.assertEqual(json.loads(self.path.read_bytes()), [self.lithium, entry("FuturePlugin")])

    def test_reject_bad_feed_before_writing(self):
        for bad in [[], {}, [self.lithium, self.lithium], [entry("MissingPublisher")],
                    [self.lithium, entry("Removed", "0.9.0.0")], [self.lithium, entry("New", "invalid")]]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sync(self.path, bad)
            self.assertEqual(self.path.read_bytes(), self.before)

    def test_failed_verification_keeps_last_good_index(self):
        self.verify.side_effect = [None, ValueError("bad package")]
        with self.assertRaises(ValueError):
            sync(self.path, [self.lithium, entry("New"), entry("Broken")])
        self.assertEqual(self.path.read_bytes(), self.before)


if __name__ == "__main__":
    unittest.main()
