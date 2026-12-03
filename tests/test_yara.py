import hashlib
import json

import pytest

from yara_lab.config import load_config
from yara_lab.errors import ParseError, SafetyError
from yara_lab.engine import compile_rules, scan
from yara_lab.lab import run_lab
from tests.builders import build_pe


INJECTION = [("KERNEL32.dll", ["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"])]


def test_text_hex_quantifier_and_precedence():
    rules = compile_rules(
        """
        rule TextAndHex {
          strings:
            $a = "Hello" nocase
            $b = { 4D 5A ?? 00 }
            $c = "wide" wide
          condition:
            2 of them or filesize < 1
        }
        """
    )
    data = b"MZ\x99\x00 say hello" + "wide".encode("utf-16le")
    matches = scan(rules, data)
    assert matches[0].rule == "TextAndHex"
    assert {item["id"] for item in matches[0].strings} >= {"$a", "$b", "$c"}
    logic = compile_rules("rule Logic { condition: true or true and false }")
    assert scan(logic, b"x")
    negated = compile_rules("rule Neg { condition: not true and false }")
    assert scan(negated, b"x") == []


def test_invalid_rules_and_step_limit():
    with pytest.raises(ParseError):
        compile_rules("rule Bad { condition: filesize < 1KB }")
    with pytest.raises(ParseError):
        compile_rules("rule Bad { condition: $missing }")
    with pytest.raises(ParseError):
        compile_rules('rule Bad { strings: $a = { ZZ } condition: $a }')
    rules = compile_rules("rule Jump { strings: $a = { 61 [0-16] 62 } condition: $a }")
    with pytest.raises(SafetyError):
        scan(rules, b"a" * 200, max_steps=30)


def test_pe_imports_do_not_match_a_text_mention():
    rules = compile_rules(open("configs/rules.yar", encoding="utf-8").read())
    text = b"VirtualAlloc WriteProcessMemory CreateRemoteThread"
    assert [item.rule for item in scan(rules, text, import_names=[])] == []
    pe = build_pe(INJECTION)
    matched = [item.rule for item in scan(rules, pe, import_names=["VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"])]
    assert "RemoteMemoryImports" in matched
    assert "MzHeader" in matched


def test_lab_seals_a_copy_and_does_not_execute(tmp_path):
    sample = tmp_path / "sample.exe"
    sample.write_bytes(build_pe(INJECTION, wx=True))
    out = tmp_path / "case"
    report = run_lab(sample, "configs/rules.yar", out, load_config())
    assert report["containment"]["executed_sample"] is False
    assert (out / "inbox" / "sample.bin").read_bytes() == sample.read_bytes()
    seal = json.loads((out / "seal.json").read_text(encoding="utf-8"))
    assert seal["executed_sample"] is False
    assert seal["report_sha256"] == hashlib.sha256((out / "report.json").read_bytes()).hexdigest()
    assert "RemoteMemoryImports" in {item["rule"] for item in report["yara"]["matches"]}


def test_invalid_rules_do_not_create_a_case(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"hello")
    rules = tmp_path / "bad.yar"
    rules.write_text("rule Bad { condition: $missing }", encoding="utf-8")
    out = tmp_path / "case"
    with pytest.raises(ParseError):
        run_lab(sample, rules, out, load_config())
    assert not out.exists()
