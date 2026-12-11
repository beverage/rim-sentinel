# Limits

What rim-sentinel does not see, and why. The [README](../README.md#limits) has the short list.

- The creator-files match trusts the account. An attacker who holds an author's account and
  updates an older item before publishing a new one with the same files gets the new item's keys
  reported as the creator's own; the older item's update raises its own events only if
  rim-sentinel watched it. Files inside a zip are never matched, since a manifest lists the zip
  and not what it holds, and the live feed, which rebuilds events from Supabase, shows these
  keys as a gain: Supabase keeps no per-file hashes.
- Files skipped by extension are never read. A payload hidden in a `.png` is found only through
  the loader that reads it, which the scan flags in the assembly that holds it. The same holds
  inside a zip, and for a zip past `ARCHIVE_MB` or the version's cap, which is a review finding
  and not opened. 7z, rar and tar archives, and the archives of other app bundlers (Nuitka,
  py2exe, cx_Freeze), are not opened at all, so opening zips widens what the scan reads without
  closing that door.
- Code inside a zip is reported like code beside it, by file name, so a mod that moves its
  interpreter into a zip, or out of one, reads as no change. The first version scanned under
  these rules that carries code in a zip reports what the zip held as gained, all at once: for a
  mod whose zips hold a Python runtime and a full .NET runtime, that was 5 alert keys and some
  270 review keys, most of them from Microsoft's own runtime files. A bundled Python inside a
  zip or a PyInstaller app is compared with upstream in a run, from the hashes taken as it was
  laid out; an entry past the version's cap is not hashed, so not compared.
- Scripts a mod ships (`.py`, `.js`, `.ps1` and the rest) are recorded by file name and read
  only for mining strings. A script changed under the same name reads as no change, which is why
  shipping an interpreter is an alert. Python code is read as bytes, so a string it builds at
  run time, or keeps compressed or encoded, is not seen. The process check names an interpreter
  only when its name is written out in the code.
- A bundled Python is the exception to reading by file name: its files are compared with
  upstream on every scanned version. A version that changes only files skipped by extension
  (`pyvenv.cfg`, say) or beyond `CAP_MB` matches its predecessor's code, is carried, and is not
  checked. A `.pyc` beyond `CAP_MB` is not downloaded, so its header is not read.
- A script host is keyed by engine, so once a mod has been reported for hosting PowerShell, an
  update that changes the script it runs, in a string or in a file beside it, reads as no
  change. PowerShell run in-process needs no `powershell.exe`, so its cmdlets
  (`Invoke-Expression`, `Invoke-WebRequest`, `Start-Process`, `Add-Type` and others) count as
  shell strings. A COM object created by name can start a process (`WScript.Shell`) or run
  VBScript in-process (`MSScriptControl.ScriptControl`), and creating one is not an alert: the
  name `WScript` is a shell string, for review, and `MSScriptControl` is not flagged.
- Elevation and persistence are found by the names they are written with: the `runas` verb,
  task XML and `schtasks`, the SYSTEM account's SID, Run keys and startup folders (by path, or
  by `SpecialFolder.Startup` loaded as a constant just before `GetFolderPath`), service
  commands, startup hooks, a manifest asking for administrator rights, and the Windows calls
  that change permissions, tokens and services, declared for P/Invoke or named alone in a
  string. A name built at run time, kept encrypted, or reached through a COM object created by
  a name the rules do not list, is not seen, and neither is code that arrives in a later update
  until that update is scanned. Python code is read for mining strings only: a bundled
  runtime's own modules, pip and the standard library's tests name `sudo` and `icacls` in help
  text and tests. They are keyed by kind, so a mod already reported for a scheduled task that
  changes what the task runs reads as no change. A tool that guards against these names them
  too, to look for them, and is reported the same way.
- `Application.OpenURL` is a note, not a process call, though a file path passed to it opens
  through the OS. So is `Process.Start` given only a fixed `http` or `https` address, loaded by
  the instruction just before the call, with no branch landing on the call: that opens the
  browser the same way. An address built at run time, read from a field, followed by anything
  else, or chosen on one path of a branch (`p ?? "https://..."`) is a process call.
- Renaming alone does not trip the obfuscation check: obfuscators are found by the marker types
  they leave.
- A version is judged against its predecessor. An item rim-sentinel first sees more than 7 days
  after Steam published it is a baseline and raises only its alerts, so something hostile
  already in that version is caught only by the alert tier. A new item, published at most 7 days
  before the upload, raises its review-tier keys as a gain too.
