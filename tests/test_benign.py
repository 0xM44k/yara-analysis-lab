from pathlib import Path

from yara_lab.benign import scan_files
from yara_lab.config import load_config
from yara_lab.pe_fixture import build_pe

ROOT = Path(__file__).resolve().parents[1]


def test_clean_pe_keeps_the_import_rule_quiet(tmp_path):
    sample = tmp_path / "clean.exe"
    sample.write_bytes(build_pe([("KERNEL32.dll", ["GetTickCount", "Sleep"])]))
    report = scan_files([sample], ROOT / "configs" / "rules.yar", load_config())
    assert report["always_quiet"] == ["LabBeacon", "RemoteMemoryImports"]
    assert report["files"][0]["rules"] == ["MzHeader"]
    assert report["format_rules"] == ["MzHeader"]
