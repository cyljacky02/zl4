import pytest
from runner import validate


def base():
    actor = lambda i, role, mode=None: {"actor_id": i, "role": role, "mode": mode,
        "cpu": {"proxy": 0, "backend": 1, "generator": 2}[role], "argv": ["x"], "sha256": "0" * 64,
        **({"expected_setups": 1, "slots": 4} if role == "proxy" else {}),
        **({"backend_id": i, "listener": i} if role != "proxy" else {})}
    return {"schema":"zl4-acquisition-plan","version":1,"run_id":"r","attempt_id":"a",
      "measure_s":1,"lead_s":1,"tail_s":1,"settle_s":5,"collector_cpu":3,
      "actors":[actor("p","proxy"),actor("s","generator","slow-reader"),actor("v1","generator","victim"),actor("v2","generator","victim"),actor("b1","backend"),actor("b2","backend")]}


def test_rollback_is_software_unimplemented():
    p=base(); p["operation"]="rollback-off"
    with pytest.raises(ValueError, match="software-unimplemented"): validate(p)


def test_b6_requires_authenticated_reference():
    p=base(); p["requires_b6"] = True
    with pytest.raises(ValueError, match="authenticated host reference"): validate(p)


def test_roster_requires_two_victims():
    p=base(); p["actors"] = p["actors"][:3]
    with pytest.raises(ValueError): validate(p)
