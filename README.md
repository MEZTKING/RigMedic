# RigMedic

**Standalone Windows PC Crash, Hang & Black-Screen Doctor**

RigMedic scans your Windows PC in seconds (read-only, no Admin required) and translates cryptic Event Logs, WER LiveKernelEvents, driver conflicts, BIOS age, and power/graphics settings into **plain-English root causes** and **safe, reversible fixes**.

## Key Features
- **Instant Read-Only Scan:** Inspects Event Logs (`Kernel-Power 41`, `BugCheck`, `WHEA-Logger`, `volmgr 161`, `Service Control Manager`, `Application Error`), WER `ReportQueue`/`ReportArchive` (`141`, `117`, `193`, `1b0`, `144`, `133`, AMD Crash Defender `a1000001`/`a2000002`), GPU drivers & registry leftovers, ring-0 hardware drivers, BIOS age, storage health, and FanControl configs.
- **Automatic Crash Timeline Correlation:** Groups GPU/USB timeouts and dump errors around each unexpected reboot into a single readable chronological story.
- **Ruled-Out Health Badges:** Explicitly tells you when your SSDs, CPU, and BIOS are healthy so you don't chase the wrong hardware.
- **Safe 1-Click Fixes with Guardrails:**
  - On-demand UAC elevation (only when applying changes).
  - 1-click **Windows System Restore Point** creation.
  - Persistent **Rollback Journal** (`%LocalAppData%\RigMedic\rollback.json`) with **1-Click Undo** for every registry, power plan, service, or config change.
  - **Before vs. After Rescan Comparison** so you can verify improvements after rebooting.
- **Anonymized Support Export:** Export clean HTML or Markdown reports (automatically redacting Windows user profile paths) for Discord, Reddit, or tech support.

## Building & Publishing
```powershell
dotnet test
dotnet publish src/RigMedic.App/RigMedic.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o dist
```

The standalone executable is output to `dist\RigMedic.App.exe` (zero external runtime dependencies).

## Headless CLI Scan Mode
```powershell
.\dist\RigMedic.App.exe --cli-scan --out report.md
```
