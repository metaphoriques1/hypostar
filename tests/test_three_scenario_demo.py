from examples.three_scenario_demo import run_demo


def test_three_scenario_demo_enforces_authorization_and_exact_action_binding():
    results = run_demo()

    assert len(results) == 3

    unauthorized = results[0]
    assert unauthorized[1].startswith("BLOCKED:")
    assert unauthorized[2] == 0

    authorized = results[1]
    assert authorized[1] == "EXECUTED"
    assert authorized[2] == 1

    tampered = results[2]
    assert tampered[1].startswith("BLOCKED:")
    assert tampered[2] == 0
