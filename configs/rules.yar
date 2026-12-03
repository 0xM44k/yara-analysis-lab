rule LabBeacon {
  meta:
    description = "lab fixture marker"
  strings:
    $marker = "CDS_LAB_BEACON"
  condition:
    $marker
}

rule MzHeader {
  meta:
    description = "DOS header bytes"
    role = "format"
  strings:
    $mz = { 4D 5A }
  condition:
    $mz and filesize > 64
}

rule RemoteMemoryImports {
  meta:
    description = "import-table clue only; this is not a conviction"
  condition:
    pe.imports("VirtualAlloc") and pe.imports("WriteProcessMemory") and pe.imports("CreateRemoteThread")
}
