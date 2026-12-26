# Talven FreeAV

**Preview 0.1.0** — [Download the complete source tree (ZIP)](Talven-FreeAV-0.1.0-source.zip). Extract the archive before running the instructions below. The package includes tests and all nested files.


Free, local, on-demand second-opinion file scanner. **0.1.0 preview, not a replacement for Microsoft Defender or another real-time antivirus.** No accounts, telemetry, or cloud uploads. Native desktop UI, CLI, configurable modules, cancel, session history, explicit quarantine and verified restore copies.

## Scan engines

* Optional [ClamAV](https://docs.clamav.net/manual/Usage/Scanning.html) provides actual malware signatures (including known families of worms, remote-access trojans, ransomware and miners covered by its database). It is separately installed, not bundled, and uses its own license. Coverage depends on the engine, signature age and file type.
* Built-in SHA-256 matching supports a locally supplied JSON object: a 64-digit hash mapped to a label. The bundled EICAR test hash identifies the harmless standard test file. No production malware hash feed is bundled.
* File indicators report suspicious executable lookalikes; they are not definitive detections. No process/memory scanning, real-time driver, ransomware rollback or rootkit protection. No file is executed.

Install Python 3.10+ and Tk (included by standard Windows Python installer). Extract source ZIP if necessary, then double-click `TalvenFreeAV.pyw` or run:

```sh
python freeav.py gui
python freeav.py scan ./samples --no-clam --json
python -m unittest discover -s tests -v
```

To enable broad signature detection, install ClamAV from its official distribution, make `clamscan` available on PATH and update its official database with a configured `freshclam` ([documentation](https://docs.clamav.net/manual/Usage/SignatureManagement.html)). The UI distinguishes missing engine and skipped / partial scans. The official engine is launched in batches; its reported per-file verdicts are used, not assumed from exit status. Missing engine or rules never means clean. `--no-clam` is for explicitly limited local checks. Scan only trusted-location files as a non-admin user; never run suspect files. Keep the system's antivirus enabled.

Quarantine is opt-in. The selected file's SHA-256 is validated before same-volume move into the current user's local state directory. Hard links, linked/reparse path components, cross-volume moves and changed content are refused. Quarantine uses an exclusive no-replace rename on Windows and Linux when the operation is available; other platforms refuse the move. It is not an OS security sandbox. Use ordinary user-controlled stable directories: concurrent hostile same-user file replacement cannot be excluded perfectly. If a move cannot be verified or safely rolled back without replacement, the payload is retained for manual recovery. Restore verifies the payload before creating a new explicit destination, then hashes the copied bytes from the same open source handle (the quarantine copy remains); never execute a restored suspicious file. Local reports can contain paths: review before sharing. The scanner follows no directory symlinks, and caps per-file reading at 100 MiB. On-demand scanning cannot prove absence of malware.

## QA

38 automated Linux tests passed (including 19 safety regressions and mocked Windows no-replace behavior), including synthetic signature matches, benign files, bounded reads, cancellation, quarantine/restore, symlink/hard-link handling, CLI and a harmless simulated ClamAV subprocess. Actual ClamAV database detection and Windows display rendering **not tested** in this environment. No live malware was used. Source and UI are preview quality. Conflicting/ambiguous engine verdicts, output limits, cancellations and changed files mark scans partial; the scanner does not treat an inconsistent exit/verdict pair as a clean result.

[Русский README](README.ru.md) · MIT (FreeAV source only).

**Windows UI QA:** native Tk 9.0 window creation and hidden geometry checks passed after a layout adjustment (928×896 → 943×673 natural requested size). Visible layout has not yet been inspected.
