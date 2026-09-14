import unittest
from runner import validate


def base():
    def actor(i, role, mode=None):
        value = {"actor_id": i, "role": role, "mode": mode,
                 "cpu": {"proxy": 0, "backend": 1, "generator": 2}[role],
                 "argv": ["x"], "sha256": "0" * 64}
        if role == "proxy":
            value.update(expected_setups=1, slots=4, config_identity="cfg")
        else:
            value.update(backend_id=i, listener=i)
        return value
    return {"schema": "zl4-acquisition-plan", "version": 1, "run_id": "r",
            "attempt_id": "a", "epoch": "0" * 32, "measure_s": 1,
            "lead_s": 1, "tail_s": 1, "settle_s": 5, "collector_cpu": 3,
            "port": 1002, "warmup_hex": "00" * 64,
            "actors": [actor("p", "proxy"), actor("s", "generator", "slow-reader"),
                       actor("v1", "generator", "victim"), actor("v2", "generator", "victim"),
                       actor("b1", "backend"), actor("b2", "backend")]}


class RunnerContractTests(unittest.TestCase):
    def test_rollback_is_software_unimplemented(self):
        plan = base(); plan["operation"] = "rollback-off"
        with self.assertRaisesRegex(ValueError, "software-unimplemented"):
            validate(plan)

    def test_b6_requires_authenticated_reference(self):
        plan = base(); plan["requires_b6"] = True
        with self.assertRaisesRegex(ValueError, "authenticated host reference"):
            validate(plan)

    def test_roster_requires_two_victims(self):
        plan = base(); plan["actors"] = plan["actors"][:3]
        with self.assertRaises(ValueError):
            validate(plan)


if __name__ == "__main__":
    unittest.main()
