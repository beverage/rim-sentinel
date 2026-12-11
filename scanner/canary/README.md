# The canary

The mod that `rim-sentinel selftest` scans. How a version is scanned is in [docs/pipeline.md](../../docs/pipeline.md).

Every run starts by scanning a canary mod (this folder): a dll that references every
flagged API and string and calls none of them, laid out with a gated folder, a disguised binary,
a fake ELF, a fake Python binary, a stand-in PowerShell SDK, a PowerShell script, a UTF-16
PowerShell script naming a mining pool, a zip holding a fake Python runtime and an entry whose
path climbs out, and a fake PyInstaller app holding a Python runtime and a module naming a miner.
The self-test opens the zip and the app as a version's are, in a copy. Its calls into script
hosts go to empty stand-in types (`stubs/`), one per engine. Nine malformed
assemblies (`crafted/`) each try to stop the scan or hide what it finds: a type
nested in itself, a type reference scoped to itself, a type specification that holds itself and a
signature that nests 200,000 types deep each lead a reader into recursion until the process dies;
a negative switch count and a negative stream count each break an allocation; a P/Invoke entry
that does not decode sits on a method that is not P/Invoke; a string heap entry whose length runs
past the heap's end sits ahead of a shell command, after a process call was found; and an entry
whose length stays inside the heap hides the webhook address after it from a walk of the heap.
Where a bad part of the metadata is in a method, the method starts a shell command after it, and
the scan must find it there. A tenth, well formed, holds a signature of 4,096 bytes, the deepest
the scanner decodes, whose last parameter must be read for the call to count as opening a web
address, so a host whose stack cannot decode it fails the self-test. The run stops with an alert
unless the canary trips all 34 alert and review classes, finds each script host by call, by type
reference and in the stand-in SDK, finds the Python runtime inside the zip and inside the app,
finds the mining strings in the script and in the app's module, reports the PowerShell cmdlet,
the host named in a string and the Visual Basic process call, finds elevation and persistence by
string, call, P/Invoke, entry point named in a string and startup folder by enum value, and in a
PowerShell script and a `.manifest` beside a program, finds none in a Python file that names
`sudo`, and reads each malformed assembly to its finding.
