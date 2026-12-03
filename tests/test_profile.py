from yara_lab.engine import compile_rules
from yara_lab.profile import profile_rules


def test_profiler_times_each_rule():
    rules = compile_rules('rule One { strings: $a = "abc" condition: $a }')
    timings = profile_rules(rules, b"abc")
    assert timings[0]["rule"] == "One"
    assert timings[0]["matched"] is True
    assert timings[0]["seconds"] >= 0
