# YARA lab

Compiles a small rule language, rejects rules that do not parse, scans a file, and writes a sealed report. The sample is copied into the case directory and is not executed. `pe.imports` reads the import table.

On the same seven Windows system binaries used for triage, `LabBeacon` and `RemoteMemoryImports` did not match. `MzHeader` matched all seven.

```text
python -m yara_lab check --rules configs/rules.yar
python -m yara_lab scan --sample sample.exe --rules configs/rules.yar --out case
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed.
