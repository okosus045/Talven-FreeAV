# Talven FreeAV · 0.2.0
[Русский](README.ru.md)

Native Rust/egui local on-demand second-opinion scanner. **Not a replacement for Microsoft Defender, real-time antivirus or EDR.** No bundled production malware database, no network/telemetry, process injection, memory scanning or automatic removal. Keep system antivirus enabled.

    cargo run --locked --features gui -- gui
    cargo run --locked -- scan ./samples --no-clam --json
    cargo run --locked -- scan ./samples --hashes signatures.json --engine /absolute/path/to/trusted/clamscan

SHA-256 local JSON object maps hex digest to label; only harmless EICAR test hash built in. Filename / PE-style header indicators are suspicious hints, not confirmed detections. Optional ClamAV executable **must be explicitly provided as a trusted absolute path**; GUI asks confirmation. Install/update its official database separately; engine isn't bundled. Per-file actual engine verdicts, no clean verdict inferred from exit status. Missing engine, conflicting output, missing verdict, failed batch, changed/skipped files or cancellation mark partial. Engine coverage depends on installed definitions; no claim to detect unknown malware or all worms/RATs/ransomware/miners. Files are read, never launched. Engine itself is trusted code and handles selected bytes. Do not select sensitive files needlessly; local findings include paths and hashes. Scan limit 100 MiB per file, 16 GiB total, 100k entries, depth64, 20k findings; no symlinks/reparse/special files/hardlinks. Exit 0 no findings in selected checks (not clean); 1 findings; 2 partial/error; 130 canceled. GUI includes module toggles, cancellation, local session history.

Explicit quarantine and restore **CLI only** (never automatic):

    cargo run --locked -- quarantine ./sample --sha256 EXPECTED_DIGEST --store /existing/local/store
    cargo run --locked -- list --store /existing/local/store
    cargo run --locked -- restore ITEM_ID ./new-destination --store /existing/local/store

Confirm hash and ordinary single-link source, create an exclusive item, use same-volume atomic no-replace move on Linux/Windows; other platforms refuse. Post-move verification; attempt no-replace rollback if mismatch, otherwise preserve payload for manual recovery. Store path is local, user-selected (or default current-user state directory), parent must exist. Restore copies and verifies from same open handle to new destination; retained quarantine copy. Quarantine is not security isolation; concurrent hostile same-user swaps cannot be completely excluded. Use stable user-controlled folders and do not execute restored suspicious files. If scan finds anything, review with installed antivirus before taking action. CLI findings never cause move/delete on their own.

cargo test --locked --all-features uses harmless synthetic files, no live malware. Linux tests validate CLI, safe quarantine/restore and parser verdict consistency; actual ClamAV database detection, Windows runtime, and visible GUI not verified. MIT (FreeAV source only).

**Native 0.2.0 migration**: the prior Python 0.1.0 implementation remains available for rollback. The new build does not use Python at runtime. Windows runtime and visual GUI testing remain unverified.

[Native 0.2.0 source archive](Talven-FreeAV-0.2.0-native-source.zip)
