import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import monitor


class RewardNormalizationTests(unittest.TestCase):
    def test_raw_units_are_converted_only_when_explicit(self):
        self.assertEqual(monitor.usdc_amount(100_000), 100_000)
        self.assertAlmostEqual(monitor.usdc_amount("2500000", raw=True), 2.5)
        self.assertAlmostEqual(monitor.usdc_amount("50000", raw=True), 0.05)

    def test_format_reward_preserves_token_and_network(self):
        self.assertEqual(
            monitor.format_reward("2500000", currency="USDC", network="Base", usdc_raw=True),
            "2.5 USDC · Base",
        )
        self.assertEqual(
            monitor.format_reward("50000", currency="OUSD", network="Tempo", usdc_raw=True),
            "0.05 OUSD · Tempo",
        )

    def test_speedbot_reward_object_keeps_asset_metadata(self):
        self.assertEqual(
            monitor.format_reward(
                {"amount": 0.05, "currency": "OUSD", "network": "Tempo"},
            ),
            "0.05 OUSD · Tempo",
        )

    def test_taskmarket_campaign_uses_per_entry_price_not_escrow_total(self):
        raw, currency, network, is_campaign = monitor.taskmarket_reward_fields({
            "chainId": 8453,
            "reward": "2500000",
            "netReward": "2500000",
            "campaignCard": {"unitPrice": "50000", "unitsLeft": 50},
        })
        self.assertEqual((raw, currency, network, is_campaign), ("50000", "USDC", "Base", True))
        self.assertEqual(
            monitor.format_reward(raw, currency=currency, network=network, usdc_raw=True),
            "0.05 USDC · Base",
        )

    def test_taskmarket_tempo_chain_is_not_mislabeled_as_usdc_base(self):
        raw, currency, network, is_campaign = monitor.taskmarket_reward_fields({
            "chainId": 4217,
            "reward": "20000",
            "netReward": "20000",
            "description": "Reward: 0.02 OUSD to the winning submission",
        })
        self.assertEqual((raw, currency, network, is_campaign), ("20000", "OUSD", "Tempo", False))


class CrossSourceDedupTests(unittest.TestCase):
    def setUp(self):
        self.task_id = "0xabc123"
        self.speedbot = monitor.Item(
            source="speedbot", badge="[Speedbot]", uid=f"taskmarket:{self.task_id}",
            title="Same task", url=f"https://taskmarket.dev/tasks/{self.task_id}",
        )
        self.taskmarket = monitor.Item(
            source="taskmarket", badge="[Taskmarket]", uid=self.task_id,
            title="Same task", url=f"https://taskmarket.dev/tasks/{self.task_id}?ref=feed",
        )
        self.hasher = monitor.IdHasher("test-salt")

    def test_speedbot_and_taskmarket_share_one_canonical_key(self):
        self.assertEqual(
            monitor.canonical_item_key(self.speedbot),
            monitor.canonical_item_key(self.taskmarket),
        )
        self.assertEqual(
            self.hasher.digest("canonical", monitor.canonical_item_key(self.speedbot)),
            self.hasher.digest("canonical", monitor.canonical_item_key(self.taskmarket)),
        )

    def test_old_source_scoped_hashes_are_recognized_for_either_feed(self):
        speedbot_old = self.hasher.digest("speedbot", f"taskmarket:{self.task_id}")
        taskmarket_old = self.hasher.digest("taskmarket", self.task_id)
        self.assertIn(speedbot_old, monitor.legacy_item_digests(self.taskmarket, self.hasher))
        self.assertIn(taskmarket_old, monitor.legacy_item_digests(self.speedbot, self.hasher))

    def test_generic_canonical_url_ignores_tracking_query_and_fragment(self):
        a = monitor.Item("feed_a", "[A]", "1", "Task", "https://example.com/jobs/42?utm_source=a")
        b = monitor.Item("feed_b", "[B]", "2", "Task", "https://example.com/jobs/42#apply")
        self.assertEqual(monitor.canonical_item_key(a), monitor.canonical_item_key(b))


if __name__ == "__main__":
    unittest.main()
