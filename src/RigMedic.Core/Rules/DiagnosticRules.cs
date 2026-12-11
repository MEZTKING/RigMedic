using RigMedic.Core.Models;

namespace RigMedic.Core.Rules;

public static class FixIds
{
    public const string DisablePcieAspm = "fix-disable-pcie-aspm";
    public const string DisableHags = "fix-disable-hags";
    public const string DisableAmdUlps = "fix-disable-amd-ulps";
    public const string DisableMpo = "fix-disable-mpo";
    public const string DisableFastStartup = "fix-disable-fast-startup";
    public const string DisableOrphanedService = "fix-disable-service";
    public const string FixCrashDumpAndPagefile = "fix-crashdump-pagefile";
    public const string CleanFanControlConfig = "fix-fancontrol-config";

    public const string GuideDduReinstall = "guide-ddu-reinstall";
    public const string GuideBiosUpdate = "guide-bios-update";
    public const string GuideGpuPowerHardware = "guide-gpu-power";
    public const string GuideDisableIgpu = "guide-disable-igpu";
    public const string GuideRemoveAsusBloat = "guide-remove-asus";
    public const string GuideUsbIsolation = "guide-usb-isolation";
    public const string GuideFanControlReinstall = "guide-fancontrol-reinstall";
}

public sealed class GpuTimeoutAndBlackScreenRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var gpuIncidents = snapshot.WerIncidents.Where(w => w.Category == "GPU").ToList();
        var recentCutoff = snapshot.ScannedAt.AddDays(-21);
        var recentGpu = gpuIncidents.Where(w => w.CreatedAt >= recentCutoff).ToList();
        var recentKp41 = snapshot.KernelPowerCrashes.Where(k => k.TimeCreated >= recentCutoff).ToList();
        var has133 = snapshot.KernelPowerCrashes.Any(k => k.BugcheckCode == 0x133)
                     || snapshot.WerIncidents.Any(w => w.Code.Equals("133", StringComparison.OrdinalIgnoreCase));

        if (gpuIncidents.Count == 0 && recentKp41.Count == 0)
        {
            yield return new DiagnosticFinding
            {
                Id = "gpu-healthy",
                Category = "Graphics & Display",
                Title = "No GPU Timeout or Black-Screen Crashes Found",
                Severity = FindingSeverity.Healthy,
                AffectedComponent = snapshot.Gpus.FirstOrDefault(g => !g.IsIntegrated)?.Name ?? "GPU",
                Summary = "Windows has not logged any display driver timeouts (141/117/4101) or GPU crash defender events.",
                PlainEnglishWhy = "Your graphics driver has been responding normally to Windows."
            };
            yield break;
        }

        var newestGpuDriverDate = snapshot.Gpus.Where(g => g.DriverDate.HasValue).Select(g => g.DriverDate!.Value).DefaultIfEmpty().Max();
        var lastBoot = snapshot.Os.LastBootTime;
        var happenedSinceLastBoot = lastBoot.HasValue && gpuIncidents.Any(w => w.CreatedAt >= lastBoot.Value);

        var primaryGpu = snapshot.Gpus.FirstOrDefault(g => !g.IsIntegrated)?.Name
                         ?? snapshot.Gpus.FirstOrDefault()?.Name
                         ?? "Graphics Card";

        var evidence = new List<string>
        {
            $"Total GPU timeout/recovery live dumps on disk: {gpuIncidents.Count} ({recentGpu.Count} in the last 21 days)",
            $"Unexpected reboots (Kernel-Power 41) in the last 21 days: {recentKp41.Count}"
        };

        var groupedCodes = gpuIncidents.GroupBy(g => g.Code.ToUpperInvariant())
            .OrderByDescending(g => g.Count())
            .Select(g => $"{g.Count()}× code {g.Key}");
        evidence.Add("Breakdown: " + string.Join(", ", groupedCodes));

        if (gpuIncidents.Count > 0)
            evidence.Add($"Most recent GPU incident: {gpuIncidents.Max(g => g.CreatedAt):yyyy-MM-dd HH:mm:ss}");
        if (has133)
            evidence.Add("Includes 0x133 (DPC_WATCHDOG_VIOLATION) — full system freeze triggered during a driver hang.");
        if (!happenedSinceLastBoot && lastBoot.HasValue)
            evidence.Add($"Clean since last reboot ({lastBoot.Value:yyyy-MM-dd HH:mm}) — monitor if you recently applied fixes.");

        var severity = (recentGpu.Count >= 2 || recentKp41.Count >= 2)
            ? FindingSeverity.Critical
            : FindingSeverity.Warning;

        var fixes = new List<FixActionDescriptor>
        {
            new()
            {
                Id = FixIds.GuideDduReinstall,
                Title = "Clean Reinstall GPU Drivers (Safe Mode + DDU)",
                Description = "Completely wipes corrupted or mismatched GPU driver files and installs a fresh driver.",
                Kind = FixKind.Guided,
                RequiresAdmin = false,
                RequiresRestart = true,
                ExternalUrl = "https://www.wagnardsoft.com/display-driver-uninstaller-DDU-",
                GuidedSteps =
                [
                    "Download DDU (Display Driver Uninstaller) and the latest official driver for " + primaryGpu + ".",
                    "Disconnect from the internet (or pause Windows Update) so Windows doesn't install an old driver automatically.",
                    "Boot into Windows Safe Mode (Shift + Restart -> Troubleshoot -> Startup Settings -> Safe Mode).",
                    "Run DDU -> Select GPU -> Click 'Clean and restart'.",
                    "Back in normal Windows, install the fresh GPU driver (plus latest chipset drivers) and reboot."
                ]
            },
            new()
            {
                Id = FixIds.GuideGpuPowerHardware,
                Title = "Check GPU Power Cables & Reset Clocks",
                Description = "High-end GPUs have sharp power spikes that cause instant black screens on daisy-chained cables or unstable undervolts.",
                Kind = FixKind.Guided,
                RequiresAdmin = false,
                GuidedSteps =
                [
                    "Power off the PC and check that your GPU uses separate dedicated PCIe power cables from the PSU (no pigtail/daisy-chain splitters).",
                    "Make sure the GPU is firmly seated in the top PCIe slot and supported against sag.",
                    "In AMD Adrenalin / NVIDIA / Afterburner, reset GPU Tuning/Overclock/Undervolt back to Default while testing stability."
                ]
            }
        };

        yield return new DiagnosticFinding
        {
            Id = "gpu-tdr-blackscreens",
            Category = "Graphics & Display",
            Title = has133
                ? "GPU Driver Timeouts Escalating into Black Screens & Full Freezes"
                : "Repeated GPU Driver Timeouts Causing Hangs & Black Screens",
            Severity = severity,
            AffectedComponent = primaryGpu,
            Summary = $"Detected {gpuIncidents.Count} GPU timeout/crash-defender reports" + (recentKp41.Count > 0 ? $" and {recentKp41.Count} unexpected reboots recently." : "."),
            PlainEnglishWhy = "When your graphics card or its driver stops responding for more than ~2 seconds, Windows tries to reset it. That causes your screen to freeze or go black — and if recovery fails, the whole PC locks up or restarts.",
            TechnicalEvidence = evidence,
            Fixes = fixes
        };
    }
}

public sealed class GpuDriverHygieneRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var amdGpus = snapshot.Gpus.Where(g => g.Name.Contains("AMD", StringComparison.OrdinalIgnoreCase) || g.Name.Contains("Radeon", StringComparison.OrdinalIgnoreCase)).ToList();
        var hasDiscrete = snapshot.Gpus.Any(g => !g.IsIntegrated);
        var hasIntegrated = snapshot.Gpus.Any(g => g.IsIntegrated);

        // 1. Check stale driver versions left in Display Class registry
        var distinctRadeonVersions = snapshot.GpuRegistryEntries
            .Select(e => e.RadeonSoftwareVersion)
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (distinctRadeonVersions.Count > 1)
        {
            yield return new DiagnosticFinding
            {
                Id = "gpu-stale-registry-drivers",
                Category = "Graphics & Display",
                Title = "Leftover Old GPU Driver Versions Detected in Windows Registry",
                Severity = FindingSeverity.Warning,
                AffectedComponent = "AMD Display Drivers",
                Summary = $"Found {distinctRadeonVersions.Count} different AMD Adrenalin versions still registered ({string.Join(", ", distinctRadeonVersions)}).",
                PlainEnglishWhy = "Installing new graphics drivers on top of old ones without a clean wipe often leaves conflicting files and registry entries behind, which can cause random black screens and ADLX crashes.",
                TechnicalEvidence = snapshot.GpuRegistryEntries
                    .Select(e => $"{e.DriverDesc}: {e.DriverVersion} (Adrenalin {e.RadeonSoftwareVersion})")
                    .ToList(),
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.GuideDduReinstall,
                        Title = "Wipe Leftovers with DDU in Safe Mode",
                        Description = "Removes stale driver branches cleanly.",
                        Kind = FixKind.Guided,
                        RequiresAdmin = false,
                        ExternalUrl = "https://www.wagnardsoft.com/display-driver-uninstaller-DDU-",
                        GuidedSteps =
                        [
                            "Download DDU and the latest official GPU driver.",
                            "Boot into Safe Mode and run DDU -> 'Clean and restart'.",
                            "Install the fresh driver cleanly."
                        ]
                    }
                ]
            };
        }

        // 2. Dual active AMD iGPU + dGPU running separate amdkmdag instances
        var activeAmdKmd = snapshot.KernelDrivers
            .Where(d => d.Name.StartsWith("amduw", StringComparison.OrdinalIgnoreCase) || d.Name.StartsWith("amdkmd", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (hasDiscrete && hasIntegrated && (activeAmdKmd.Count > 1 || amdGpus.Count > 1))
        {
            var igpu = snapshot.Gpus.FirstOrDefault(g => g.IsIntegrated);
            var dgpu = snapshot.Gpus.FirstOrDefault(g => !g.IsIntegrated);
            var evidence = snapshot.Gpus.Select(g => $"{g.Name} — Driver {g.DriverVersion} ({g.InfName})").ToList();
            evidence.AddRange(activeAmdKmd.Select(d => $"Running kernel driver: {d.Name}"));

            yield return new DiagnosticFinding
            {
                Id = "gpu-dual-igpu-dgpu",
                Category = "Graphics & Display",
                Title = "CPU Integrated GPU & Dedicated GPU Running Two Separate Drivers",
                Severity = FindingSeverity.Info,
                AffectedComponent = $"{dgpu?.Name} + {igpu?.Name}",
                Summary = "Both your CPU's built-in graphics and your dedicated graphics card are active at once with separate driver branches.",
                PlainEnglishWhy = "On desktop PCs where your monitor is plugged into the dedicated graphics card, leaving the CPU's built-in graphics active loads two display drivers side-by-side — which can occasionally confuse hardware acceleration, overlays, and ADLX services.",
                TechnicalEvidence = evidence,
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.GuideDisableIgpu,
                        Title = "Optionally Disable Unused CPU iGPU in BIOS",
                        Description = "If no monitor is plugged into your motherboard video ports, disabling the integrated GPU simplifies the display stack.",
                        Kind = FixKind.Guided,
                        RequiresAdmin = false,
                        GuidedSteps =
                        [
                            "Verify your monitor cable is plugged into your dedicated graphics card (not the motherboard).",
                            "Restart and enter BIOS (usually Del or F2 on startup).",
                            "Look for 'Integrated Graphics' / 'iGPU' under Advanced -> NB Configuration or Settings -> Integrated Graphics Configuration.",
                            "Set it to Disabled (only if you don't use motherboard display outputs), save, and reboot."
                        ]
                    }
                ]
            };
        }
    }
}

public sealed class OrphanedAndCompetingDriversRule : IDiagnosticRule
{
    private static readonly (string DriverPattern, string Vendor, string FriendlyName)[] LowLevelHwDrivers =
    [
        ("Asusgio", "ASUS", "ASUS AsIO3 low-level hardware driver (AsIO3.sys)"),
        ("AsIO", "ASUS", "ASUS AsIO low-level hardware driver"),
        ("MSIO", "MSI", "MSI low-level hardware driver (MsIo64.sys)"),
        ("PawnIO", "FanControl / PawnIO", "PawnIO kernel hardware access driver"),
        ("WinRing0", "Monitoring / RGB", "WinRing0 kernel hardware access driver"),
        ("RTCore", "MSI Afterburner", "RivaTuner / Afterburner kernel driver"),
        ("EneIo", "RGB Control", "ENE RGB SMBus kernel driver"),
        ("AMDRyzenMaster", "AMD", "AMD Ryzen Master kernel driver")
    ];

    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var boardMfr = (snapshot.Motherboard.Manufacturer + " " + snapshot.Motherboard.Product).ToUpperInvariant();
        var isAsusBoard = boardMfr.Contains("ASUS") || boardMfr.Contains("ASUSTEK");
        var isMsiBoard = boardMfr.Contains("MSI") || boardMfr.Contains("MICRO-STAR");

        // Check leftover ASUS drivers/services on non-ASUS motherboard
        if (!isAsusBoard)
        {
            var asusDrivers = snapshot.KernelDrivers
                .Where(d => d.Name.Contains("Asus", StringComparison.OrdinalIgnoreCase) || d.PathName.Contains("AsIO", StringComparison.OrdinalIgnoreCase))
                .ToList();
            var asusServices = snapshot.Services
                .Where(s => (s.Name.Equals("asComSvc", StringComparison.OrdinalIgnoreCase)
                             || s.Name.Equals("AsusCertService", StringComparison.OrdinalIgnoreCase)
                             || s.PathName.Contains(@"\ASUS\", StringComparison.OrdinalIgnoreCase))
                            && !s.StartMode.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (asusDrivers.Count > 0 || asusServices.Count > 0)
            {
                var evidence = new List<string> { $"Detected motherboard: {snapshot.Motherboard.Manufacturer} {snapshot.Motherboard.Product}" };
                evidence.AddRange(asusDrivers.Select(d => $"Running kernel driver: {d.Name} ({d.PathName})"));
                evidence.AddRange(asusServices.Select(s => $"Active service: {s.Name} [{s.Status}, Start={s.StartMode}]"));

                var fixes = new List<FixActionDescriptor>();
                foreach (var svc in asusServices)
                {
                    fixes.Add(new FixActionDescriptor
                    {
                        Id = $"{FixIds.DisableOrphanedService}:{svc.Name}",
                        Title = $"Disable Leftover Service '{svc.Name}'",
                        Description = $"Stops and disables the unused ASUS service ({svc.DisplayName}).",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        TargetParameter = svc.Name,
                        RiskNote = "Safe & reversible. Only disables this leftover ASUS service."
                    });
                }

                fixes.Add(new FixActionDescriptor
                {
                    Id = FixIds.GuideRemoveAsusBloat,
                    Title = "Remove Leftover ASUS Kernel Driver (AsIO3.sys)",
                    Description = "Uses ASUS's official uninstall tool to cleanly remove leftover drivers and services.",
                    Kind = FixKind.Guided,
                    RequiresAdmin = false,
                    ExternalUrl = "https://www.asus.com/supportonly/armoury%20crate/helpdesk_download/",
                    GuidedSteps =
                    [
                        "Download the official 'Armoury Crate Uninstall Tool' from ASUS Support (expand 'Show all' under Driver & Tools).",
                        "Run the uninstall tool as Administrator and reboot when prompted.",
                        "Rescan with RigMedic to confirm Asusgio3 / AsIO3.sys is no longer running."
                    ]
                });

                yield return new DiagnosticFinding
                {
                    Id = "orphaned-asus-drivers",
                    Category = "Drivers & Services",
                    Title = "Leftover ASUS Drivers/Services Running on a Non-ASUS Motherboard",
                    Severity = FindingSeverity.Warning,
                    AffectedComponent = "ASUS AsIO3 / asComSvc",
                    Summary = $"Found {asusDrivers.Count} ASUS kernel driver(s) and {asusServices.Count} active ASUS service(s) on your {snapshot.Motherboard.Product} motherboard.",
                    PlainEnglishWhy = "Motherboard utilities install deep kernel drivers that talk directly to motherboard hardware chips. Leaving ASUS drivers running on another brand's motherboard causes startup timeouts, service crashes, and potential kernel deadlocks.",
                    TechnicalEvidence = evidence,
                    Fixes = fixes
                };
            }
        }

        // Check if 3+ competing low-level hardware/SMBus drivers are running simultaneously
        var activeLowLevel = new List<string>();
        foreach (var drv in snapshot.KernelDrivers)
        {
            foreach (var (pattern, _, friendly) in LowLevelHwDrivers)
            {
                if (drv.Name.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    activeLowLevel.Add($"{drv.Name} — {friendly}");
                    break;
                }
            }
        }

        if (activeLowLevel.Count >= 3)
        {
            yield return new DiagnosticFinding
            {
                Id = "competing-ring0-drivers",
                Category = "Drivers & Services",
                Title = $"{activeLowLevel.Count} Low-Level Hardware Monitoring Drivers Running Simultaneously",
                Severity = activeLowLevel.Count >= 4 ? FindingSeverity.Warning : FindingSeverity.Info,
                AffectedComponent = "Kernel Hardware Drivers",
                Summary = "Multiple ring-0 hardware access drivers are polling motherboard/CPU sensors at the same time.",
                PlainEnglishWhy = "Running too many hardware/RGB/fan control drivers at once (like ASUS AsIO, MSI MSIO, PawnIO, and Ryzen Master together) can cause sensor bus conflicts and occasional system freezes.",
                TechnicalEvidence = activeLowLevel,
                Fixes = []
            };
        }
    }
}

public sealed class CrashingAppsAndServicesRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var activeCrashes = snapshot.AppCrashes
            .Where(c => c.OccurredSinceLastBoot && !IsBenignUserScript(c.ProcessName))
            .ToList();

        var activeSvcFailures = snapshot.ServiceFailures
            .Where(f => f.OccurredSinceLastBoot)
            .GroupBy(f => f.ServiceName, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        var repeatHistorical = snapshot.AppCrashes
            .Where(c => !c.OccurredSinceLastBoot && c.Count >= 5 && IsSystemOrDriverHelper(c.ProcessName))
            .ToList();

        if (activeCrashes.Count > 0 || activeSvcFailures.Count > 0)
        {
            var evidence = new List<string>();
            foreach (var c in activeCrashes)
                evidence.Add($"Active crash since boot: {c.ProcessName} in {c.FaultModule} ({c.ExceptionCode}) — {c.Count}× in last 30d");
            foreach (var s in activeSvcFailures)
                evidence.Add($"Service failure since boot: {s.ServiceName} (Event {s.EventId}) — {s.Message}");

            var fixes = new List<FixActionDescriptor>();
            if (activeCrashes.Any(c => c.ProcessName.Contains("FanControl", StringComparison.OrdinalIgnoreCase))
                || activeSvcFailures.Any(s => s.ServiceName.Contains("FanControl", StringComparison.OrdinalIgnoreCase)))
            {
                fixes.Add(new FixActionDescriptor
                {
                    Id = FixIds.GuideFanControlReinstall,
                    Title = "Repair FanControl Windows Service",
                    Description = "A mismatched DLL after an in-place FanControl update often breaks FanControl.Service on boot.",
                    Kind = FixKind.Guided,
                    RequiresAdmin = false,
                    GuidedSteps =
                    [
                        "Back up your config folder (C:\\Program Files (x86)\\FanControl\\Configurations).",
                        "Uninstall FanControl cleanly, then download & install the latest release.",
                        "Or open FanControl Settings and run it as a normal startup app instead of a Windows Service."
                    ]
                });
            }

            yield return new DiagnosticFinding
            {
                Id = "active-service-app-crashes",
                Category = "Drivers & Services",
                Title = "Background Service or Helper App Crashed Since Last Boot",
                Severity = FindingSeverity.Warning,
                AffectedComponent = string.Join(", ", activeCrashes.Select(c => c.ProcessName).Concat(activeSvcFailures.Select(s => s.ServiceName)).Distinct()),
                Summary = $"{activeCrashes.Count} app crash(es) and {activeSvcFailures.Count} service failure(s) occurred on this boot.",
                PlainEnglishWhy = "When a background system service fails on startup, Windows can pause for up to 45 seconds waiting for it — and features like custom fan curves or GPU telemetry stop working.",
                TechnicalEvidence = evidence,
                Fixes = fixes
            };
        }
        else if (repeatHistorical.Count > 0)
        {
            yield return new DiagnosticFinding
            {
                Id = "historical-helper-crashes",
                Category = "Drivers & Services",
                Title = "Previous Helper App Crashes Appear Quiet on This Boot",
                Severity = FindingSeverity.Info,
                AffectedComponent = string.Join(", ", repeatHistorical.Select(c => c.ProcessName).Distinct()),
                Summary = "System/driver helper apps crashed repeatedly in the past 30 days, but have NOT crashed since your latest reboot.",
                PlainEnglishWhy = "If you recently updated drivers or changed settings, this is a good sign that those recurring crashes stopped.",
                TechnicalEvidence = repeatHistorical.Select(c => $"{c.ProcessName} ({c.FaultModule}): {c.Count}× in 30d, last at {c.LatestTime:yyyy-MM-dd HH:mm}").ToList()
            };
        }
    }

    private static bool IsBenignUserScript(string proc) =>
        proc.Equals("python.exe", StringComparison.OrdinalIgnoreCase)
        || proc.Equals("pythonw.exe", StringComparison.OrdinalIgnoreCase)
        || proc.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase);

    private static bool IsSystemOrDriverHelper(string proc) =>
        proc.Contains("AMD", StringComparison.OrdinalIgnoreCase)
        || proc.Contains("FanControl", StringComparison.OrdinalIgnoreCase)
        || proc.Contains("atkex", StringComparison.OrdinalIgnoreCase)
        || proc.Contains("dwm", StringComparison.OrdinalIgnoreCase)
        || proc.Contains("nv", StringComparison.OrdinalIgnoreCase);
}

public sealed class GraphicsAndPowerTriggersRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var gp = snapshot.GraphicsPower;
        var hasGpuIssues = snapshot.WerIncidents.Any(w => w.Category == "GPU");
        var isAmdGpu = snapshot.Gpus.Any(g => g.Name.Contains("Radeon", StringComparison.OrdinalIgnoreCase));

        // 1. PCIe ASPM
        if (gp.PcieAspmAcIndex is > 0)
        {
            var mode = gp.PcieAspmAcIndex == 1 ? "Moderate power savings" : "Maximum power savings";
            yield return new DiagnosticFinding
            {
                Id = "power-pcie-aspm-enabled",
                Category = "Power & Graphics Settings",
                Title = "PCIe Link State Power Management Is Enabled",
                Severity = hasGpuIssues ? FindingSeverity.Warning : FindingSeverity.Info,
                AffectedComponent = $"Power Plan ({gp.ActivePowerPlanName})",
                Summary = $"PCIe power saving is currently set to '{mode}'.",
                PlainEnglishWhy = "Allowing Windows to put the PCIe slot into low-power sleep states saves virtually zero desktop power, but is a well-known trigger for GPU black screens, stutters, and NVMe dropouts when waking back up.",
                TechnicalEvidence = [$"Active Power Plan: {gp.ActivePowerPlanName}", $"ASPM AC Index: 0x{gp.PcieAspmAcIndex:X} ({mode})"],
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.DisablePcieAspm,
                        Title = "Turn OFF PCIe Power Savings",
                        Description = "Sets PCI Express Link State Power Management (Plugged In) to Off for the active power plan.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = false,
                        RiskNote = "100% safe and reversible via History & Undo."
                    }
                ]
            };
        }

        // 2. HAGS
        if (gp.HwSchMode == 2 && hasGpuIssues)
        {
            yield return new DiagnosticFinding
            {
                Id = "graphics-hags-enabled",
                Category = "Power & Graphics Settings",
                Title = "Hardware-Accelerated GPU Scheduling (HAGS) Is On Alongside GPU Timeouts",
                Severity = FindingSeverity.Warning,
                AffectedComponent = "Windows Graphics Scheduler",
                Summary = "HAGS (HwSchMode = 2) is enabled on a PC with recorded GPU driver timeouts.",
                PlainEnglishWhy = "HAGS moves frame scheduling onto the GPU itself. While normally fine, it frequently triggers desktop/browser freezes and black screens on systems experiencing GPU TDR timeouts.",
                TechnicalEvidence = [@"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode = 2 (Enabled)"],
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.DisableHags,
                        Title = "Turn OFF Hardware-Accelerated GPU Scheduling",
                        Description = "Sets HwSchMode to 1 (Off). Takes effect after reboot.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = true,
                        RiskNote = "Safe and 1-click reversible. Requires a restart."
                    }
                ]
            };
        }

        // 3. AMD ULPS
        var ulpsEntries = snapshot.GpuRegistryEntries.Where(e => e.EnableUlps == 1).ToList();
        if (isAmdGpu && ulpsEntries.Count > 0 && hasGpuIssues)
        {
            yield return new DiagnosticFinding
            {
                Id = "graphics-amd-ulps-enabled",
                Category = "Power & Graphics Settings",
                Title = "AMD Ultra-Low Power State (ULPS) Is Enabled",
                Severity = FindingSeverity.Info,
                AffectedComponent = "AMD Radeon Power Management",
                Summary = $"ULPS (EnableUlps = 1) is enabled on {ulpsEntries.Count} AMD display registry key(s).",
                PlainEnglishWhy = "ULPS puts AMD GPUs into an aggressive deep-sleep state at idle. Disabling it often stops random desktop black screens and wake-from-idle hangs.",
                TechnicalEvidence = ulpsEntries.Select(e => $@"{e.SubKeyPath} ({e.DriverDesc}): EnableUlps = 1").ToList(),
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.DisableAmdUlps,
                        Title = "Disable AMD ULPS",
                        Description = "Sets EnableUlps = 0 on active AMD display entries. Takes effect after reboot.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = true,
                        RiskNote = "Safe and reversible via History & Undo."
                    }
                ]
            };
        }

        // 4. MPO (offer as optional toggle only if GPU timeouts exist and MPO is still default)
        if (hasGpuIssues && gp.OverlayTestMode != 5)
        {
            yield return new DiagnosticFinding
            {
                Id = "graphics-mpo-default",
                Category = "Power & Graphics Settings",
                Title = "Windows Multi-Plane Overlay (MPO) Is Active",
                Severity = FindingSeverity.Info,
                AffectedComponent = "Windows Desktop Window Manager (DWM)",
                Summary = "MPO is currently at its Windows default (enabled).",
                PlainEnglishWhy = "If black screens still happen specifically while alt-tabbing, watching YouTube/Discord videos, or using hardware-accelerated browsers, disabling MPO is a widely used NVIDIA & AMD workaround.",
                TechnicalEvidence = [@"HKLM\SOFTWARE\Microsoft\Windows\Dwm\OverlayTestMode = (not set / default)"],
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.DisableMpo,
                        Title = "Disable Windows MPO (Optional Workaround)",
                        Description = "Sets OverlayTestMode = 5 to stop DWM multi-plane overlay flickers/black screens.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = true,
                        RiskNote = "Optional — only needed if browser/alt-tab black screens continue. Easily reversible."
                    }
                ]
            };
        }

        // 5. Fast Startup
        if (gp.HiberbootEnabled == 1)
        {
            yield return new DiagnosticFinding
            {
                Id = "power-fast-startup-enabled",
                Category = "Power & Graphics Settings",
                Title = "Windows Fast Startup Is Enabled",
                Severity = FindingSeverity.Info,
                AffectedComponent = "Windows Kernel Power",
                Summary = "Fast Startup hibernates the Windows kernel instead of doing a clean shutdown.",
                PlainEnglishWhy = "With Fast Startup turned on, driver glitches can carry over across shutdowns instead of clearing cleanly. On modern NVMe SSDs, disabling it adds less than 2 seconds to boot time.",
                TechnicalEvidence = [@"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled = 1"],
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.DisableFastStartup,
                        Title = "Disable Fast Startup",
                        Description = "Ensures every shutdown clears kernel & GPU driver state cleanly.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = false,
                        RiskNote = "Safe and reversible."
                    }
                ]
            };
        }
    }
}

public sealed class BiosAndUsbStabilityRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var biosDate = snapshot.Motherboard.BiosReleaseDate;
        var usbIncidents = snapshot.WerIncidents.Where(w => w.Category == "USB").ToList();
        var recentUsb = usbIncidents.Where(w => w.CreatedAt >= snapshot.ScannedAt.AddDays(-30)).ToList();

        if (biosDate.HasValue)
        {
            var ageMonths = (int)((snapshot.ScannedAt - biosDate.Value).TotalDays / 30.4);
            if (ageMonths >= 12)
            {
                yield return new DiagnosticFinding
                {
                    Id = "bios-outdated",
                    Category = "Motherboard & USB",
                    Title = $"Motherboard BIOS Is {ageMonths} Months Old",
                    Severity = (recentUsb.Count > 0 || snapshot.WerIncidents.Any(w => w.Category == "GPU"))
                        ? FindingSeverity.Warning
                        : FindingSeverity.Info,
                    AffectedComponent = $"{snapshot.Motherboard.Manufacturer} {snapshot.Motherboard.Product}",
                    Summary = $"BIOS version {snapshot.Motherboard.BiosVersion} was released on {biosDate.Value:yyyy-MM-dd}.",
                    PlainEnglishWhy = "Motherboard BIOS updates fix PCIe graphics stability, USB 3.0 dropouts, and memory compatibility bugs — especially on newer AMD AM5 and Intel platforms.",
                    TechnicalEvidence =
                    [
                        $"Board: {snapshot.Motherboard.Manufacturer} {snapshot.Motherboard.Product}",
                        $"BIOS: {snapshot.Motherboard.BiosVersion} ({biosDate.Value:yyyy-MM-dd})"
                    ],
                    Fixes =
                    [
                        new()
                        {
                            Id = FixIds.GuideBiosUpdate,
                            Title = "How to Safely Update Your Motherboard BIOS",
                            Description = $"Look up the latest stable BIOS for {snapshot.Motherboard.Product}.",
                            Kind = FixKind.Guided,
                            RequiresAdmin = false,
                            ExternalUrl = $"https://www.google.com/search?q={Uri.EscapeDataString($"{snapshot.Motherboard.Manufacturer} {snapshot.Motherboard.Product} BIOS support")}",
                            GuidedSteps =
                            [
                                $"Search for '{snapshot.Motherboard.Manufacturer} {snapshot.Motherboard.Product}' on the manufacturer's official support page.",
                                "Download the latest non-beta BIOS file and copy it to a FAT32 USB flash drive.",
                                "Reboot into BIOS and use the built-in flash utility (M-Flash / EZ Flash / Q-Flash).",
                                "After flashing, re-enable EXPO/XMP for your RAM if it reset to default."
                            ]
                        }
                    ]
                };
            }
            else
            {
                yield return new DiagnosticFinding
                {
                    Id = "bios-up-to-date",
                    Category = "Motherboard & USB",
                    Title = "Motherboard BIOS Is Recent",
                    Severity = FindingSeverity.Healthy,
                    AffectedComponent = $"{snapshot.Motherboard.Product} ({snapshot.Motherboard.BiosVersion})",
                    Summary = $"BIOS {snapshot.Motherboard.BiosVersion} ({biosDate.Value:yyyy-MM-dd}) is less than a year old.",
                    PlainEnglishWhy = "Your motherboard firmware is up to date."
                };
            }
        }

        if (recentUsb.Count >= 2)
        {
            yield return new DiagnosticFinding
            {
                Id = "usb3-timeouts",
                Category = "Motherboard & USB",
                Title = $"Recurring USB 3.0 Driver Timeouts ({recentUsb.Count} in Last 30 Days)",
                Severity = FindingSeverity.Warning,
                AffectedComponent = "USB 3.0 Controller / Peripherals",
                Summary = $"Windows logged {usbIncidents.Count} total USB 3.0 live-dump events (code 144), {recentUsb.Count} in the last 30 days.",
                PlainEnglishWhy = "A connected USB device, hub, or front-panel port is failing to respond or enumerate. On some systems, a faulty USB device can briefly freeze input or hang shutdown/sleep.",
                TechnicalEvidence = recentUsb.Take(6).Select(u => $"{u.CreatedAt:yyyy-MM-dd HH:mm:ss} — {u.PlainEnglish}").ToList(),
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.GuideUsbIsolation,
                        Title = "Isolate Flaky USB Device / Hub",
                        Description = "Steps to pinpoint which USB accessory is causing code 144 timeouts.",
                        Kind = FixKind.Guided,
                        RequiresAdmin = false,
                        GuidedSteps =
                        [
                            "If you just updated your motherboard BIOS & chipset drivers, wait to see if new code 144 events stop.",
                            "Move high-bandwidth USB devices (headset dongles, DACs, controllers, capture cards) directly to rear motherboard ports instead of unpowered hubs or front-panel ports.",
                            "If timeouts continue, unplug non-essential USB devices one by one to find the culprit."
                        ]
                    }
                ]
            };
        }
    }
}

public sealed class StorageHealthAndSpaceRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var unhealthyDisks = snapshot.Disks.Where(d =>
            !d.HealthStatus.Equals("Healthy", StringComparison.OrdinalIgnoreCase)
            && !d.HealthStatus.Equals("Unknown", StringComparison.OrdinalIgnoreCase)).ToList();

        var recentStorageErrors = snapshot.StorageErrors.Where(e => e.TimeCreated >= snapshot.ScannedAt.AddDays(-30)).ToList();

        if (unhealthyDisks.Count > 0 || recentStorageErrors.Count > 0)
        {
            var evidence = unhealthyDisks.Select(d => $"Disk {d.Model}: Health={d.HealthStatus}, Temp={d.TemperatureC?.ToString() ?? "?"}°C, Wear={d.WearPercent?.ToString() ?? "?"}%").ToList();
            evidence.AddRange(recentStorageErrors.Take(8).Select(e => $"{e.TimeCreated:yyyy-MM-dd HH:mm} | {e.ProviderName} ({e.EventId}): {e.Message}"));

            yield return new DiagnosticFinding
            {
                Id = "storage-errors",
                Category = "Storage & Drives",
                Title = unhealthyDisks.Count > 0 ? "Drive Health Warning Detected" : "Recent Disk / NVMe I/O Errors Detected",
                Severity = FindingSeverity.Critical,
                AffectedComponent = unhealthyDisks.FirstOrDefault()?.Model ?? "Storage Subsystem",
                Summary = $"{unhealthyDisks.Count} unhealthy drive(s) and {recentStorageErrors.Count} disk/NVMe errors in the last 30 days.",
                PlainEnglishWhy = "Storage timeouts or failing SSDs can freeze Windows completely for 30–60 seconds or cause sudden blue screens.",
                TechnicalEvidence = evidence
            };
        }
        else if (snapshot.Disks.Count > 0)
        {
            yield return new DiagnosticFinding
            {
                Id = "storage-healthy",
                Category = "Storage & Drives",
                Title = "All Storage Drives Healthy (Zero Recent Disk Errors)",
                Severity = FindingSeverity.Healthy,
                AffectedComponent = string.Join(", ", snapshot.Disks.Select(d => d.Model)),
                Summary = $"All {snapshot.Disks.Count} physical drives report Healthy with 0 NVMe/disk/NTFS errors in the last 30 days.",
                PlainEnglishWhy = "Your SSDs/HDDs are very unlikely to be causing your recent hangs or black screens.",
                TechnicalEvidence = snapshot.Disks.Select(d => $"{d.Model} ({d.BusType} {d.MediaType}, {d.SizeGb:0} GB, FW {d.FirmwareVersion}) — {d.HealthStatus}").ToList()
            };
        }

        // Low C: free space
        var cDrive = snapshot.Volumes.FirstOrDefault(v => v.DriveLetter.Equals("C:", StringComparison.OrdinalIgnoreCase));
        if (cDrive != null && (cDrive.FreePercent < 12 || cDrive.FreeGb < 25))
        {
            yield return new DiagnosticFinding
            {
                Id = "storage-low-c-space",
                Category = "Storage & Drives",
                Title = $"System Drive (C:) Is Running Low on Free Space ({cDrive.FreeGb:0.0} GB / {cDrive.FreePercent:0.0}%)",
                Severity = cDrive.FreeGb < 15 ? FindingSeverity.Warning : FindingSeverity.Info,
                AffectedComponent = "Drive C:",
                Summary = $"C: only has {cDrive.FreeGb:0.0} GB free out of {cDrive.SizeGb:0.0} GB.",
                PlainEnglishWhy = "SSDs slow down when nearly full, and Windows needs spare headroom for virtual memory (pagefile), updates, and saving crash dumps.",
                TechnicalEvidence = [$"C: Free = {cDrive.FreeGb:F1} GB ({cDrive.FreePercent:F1}% of {cDrive.SizeGb:F1} GB)"]
            };
        }

        // Failed crash dump creation (volmgr 161)
        if (snapshot.DumpErrors.Count > 0)
        {
            yield return new DiagnosticFinding
            {
                Id = "crashdump-failed",
                Category = "Storage & Drives",
                Title = "Windows Failed to Save a Crash Dump During a Crash (volmgr 161)",
                Severity = FindingSeverity.Info,
                AffectedComponent = "Pagefile / CrashControl",
                Summary = $"Found {snapshot.DumpErrors.Count} crash dump write failure(s); current pagefile is {snapshot.GraphicsPower.PageFileAllocatedMb} MB.",
                PlainEnglishWhy = "When Windows crashes, it uses your pagefile to save diagnostic dump files. Making sure Small Memory Dumps and a System-Managed Pagefile are enabled helps capture future crashes cleanly.",
                TechnicalEvidence = snapshot.DumpErrors.Take(5).Select(d => $"{d.TimeCreated:yyyy-MM-dd HH:mm} — {d.Message}").ToList(),
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.FixCrashDumpAndPagefile,
                        Title = "Configure Reliable Minidumps & Auto Pagefile",
                        Description = "Sets CrashDumpEnabled = 3 (Small memory dump) and enables System-Managed Pagefile.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = true,
                        RiskNote = "Safe Windows default setting. Reversible."
                    }
                ]
            };
        }
    }
}

public sealed class WheaAndMemoryRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        if (snapshot.WheaErrors.Count > 0)
        {
            yield return new DiagnosticFinding
            {
                Id = "whea-hardware-errors",
                Category = "CPU & Memory",
                Title = $"CPU / PCIe / Memory Hardware Errors Detected ({snapshot.WheaErrors.Count} WHEA Events)",
                Severity = FindingSeverity.Critical,
                AffectedComponent = snapshot.Cpu.Name,
                Summary = $"Windows logged {snapshot.WheaErrors.Count} WHEA-Logger hardware error(s).",
                PlainEnglishWhy = "WHEA errors mean the CPU, RAM, or PCIe bus detected an actual electrical/hardware calculation error — commonly caused by an unstable CPU undervolt (Curve Optimizer), unstable RAM XMP/EXPO, or overheating.",
                TechnicalEvidence = snapshot.WheaErrors.Take(8).Select(e => $"{e.TimeCreated:yyyy-MM-dd HH:mm} | ID {e.EventId}: {e.Message}").ToList()
            };
        }
        else
        {
            yield return new DiagnosticFinding
            {
                Id = "whea-healthy",
                Category = "CPU & Memory",
                Title = "CPU & PCIe Hardware Clean (Zero WHEA Errors)",
                Severity = FindingSeverity.Healthy,
                AffectedComponent = snapshot.Cpu.Name,
                Summary = "No WHEA hardware errors were logged in the last 60 days.",
                PlainEnglishWhy = "Your processor and motherboard bus haven't reported any low-level hardware faults."
            };
        }

        // Check if DDR5 RAM is sitting at default 4800 MT/s (e.g. after a BIOS update reset EXPO!)
        if (snapshot.RamModules.Count >= 2 && snapshot.RamModules.All(m => m.ConfiguredSpeedMhz == 4800 && m.SpeedMhz == 4800))
        {
            var isDdr5HighSpeedKit = snapshot.RamModules.Any(m => m.PartNumber.Contains("6000") || m.PartNumber.Contains("6400") || m.PartNumber.Contains("5600"));
            if (isDdr5HighSpeedKit)
            {
                yield return new DiagnosticFinding
                {
                    Id = "ram-expo-disabled",
                    Category = "CPU & Memory",
                    Title = "RAM Is Running at Base 4800 MT/s (EXPO/XMP May Be Off)",
                    Severity = FindingSeverity.Info,
                    AffectedComponent = string.Join(" / ", snapshot.RamModules.Select(m => m.PartNumber).Distinct()),
                    Summary = "Your high-speed DDR5 memory kit is currently running at stock 4800 MT/s (often happens after a BIOS update).",
                    PlainEnglishWhy = "This won't cause crashes (it's actually extra stable for testing!), but once your PC is rock-solid you can re-enable EXPO/XMP in BIOS to get full memory speed back.",
                    TechnicalEvidence = snapshot.RamModules.Select(m => $"{m.Slot}: {m.CapacityGb:0} GB {m.PartNumber} @ {m.ConfiguredSpeedMhz} MT/s").ToList()
                };
            }
        }
    }
}

public sealed class FanControlConfigRule : IDiagnosticRule
{
    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var fc = snapshot.FanControl;
        if (!fc.IsInstalled) yield break;

        var issues = new List<string>();
        if (fc.AdlxWrapperEnabled && fc.LhmGpuEnabled && snapshot.Gpus.Any(g => g.Name.Contains("Radeon", StringComparison.OrdinalIgnoreCase)))
            issues.Add("Both ADLXWrapper and LibreHardwareMonitor GPU polling are enabled simultaneously (can trigger ADLX crashes on AMD GPUs).");
        foreach (var mc in fc.MissingCurveControls)
            issues.Add($"Enabled fan control references a deleted curve: {mc}");
        foreach (var ma in fc.MissingAdlxSensorCurves)
            issues.Add($"Fan curve references disabled ADLX sensor: {ma}");

        if (issues.Count > 0)
        {
            yield return new DiagnosticFinding
            {
                Id = "fancontrol-config-issues",
                Category = "Fan & Monitoring Apps",
                Title = "FanControl Configuration Has Broken Curve/Sensor References",
                Severity = FindingSeverity.Warning,
                AffectedComponent = $"FanControl ({fc.ActiveConfigName})",
                Summary = $"Found {issues.Count} configuration issue(s) in {fc.ActiveConfigName}.",
                PlainEnglishWhy = "Broken curve or sensor references cause startup error popups in FanControl, and dual AMD GPU polling (ADLX + LHM) can crash FanControl Service.",
                TechnicalEvidence = issues,
                Fixes =
                [
                    new()
                    {
                        Id = FixIds.CleanFanControlConfig,
                        Title = "Auto-Clean FanControl Config (With Backup)",
                        Description = "Saves a .bak backup of your FanControl config, turns off broken hidden fan cards, and disables conflicting ADLXWrapper polling.",
                        Kind = FixKind.OneClick,
                        RequiresAdmin = true,
                        RequiresRestart = false,
                        TargetParameter = fc.ActiveConfigPath,
                        RiskNote = "Creates a timestamped .bak copy before making any edit. 1-click undo supported."
                    }
                ]
            };
        }
    }
}

public sealed class StartupOverlayContentionRule : IDiagnosticRule
{
    private static readonly string[] KnownGpuOrHookApps =
    [
        "SteelSeries", "Discord", "Steam", "Ollama", "BlueStacks", "Overwolf",
        "RivaTuner", "Afterburner", "LGHUB", "iCUE", "Razer", "AMDNoiseSuppression", "DS4Windows"
    ];

    public IEnumerable<DiagnosticFinding> Evaluate(ScanSnapshot snapshot)
    {
        var matched = snapshot.StartupItems
            .Where(s => KnownGpuOrHookApps.Any(k =>
                s.Name.Contains(k, StringComparison.OrdinalIgnoreCase)
                || s.Command.Contains(k, StringComparison.OrdinalIgnoreCase)))
            .Select(s => s.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (matched.Count >= 4)
        {
            yield return new DiagnosticFinding
            {
                Id = "startup-overlay-contention",
                Category = "Startup & Overlays",
                Title = $"{matched.Count} GPU/Overlay/Peripheral Apps Launching at Startup",
                Severity = FindingSeverity.Info,
                AffectedComponent = "Windows Startup Apps",
                Summary = "Heavy startup stack detected: " + string.Join(", ", matched.Take(8)) + (matched.Count > 8 ? "..." : ""),
                PlainEnglishWhy = "Apps that inject overlays, capture video (like SteelSeries Moments or Discord overlay), or run local GPU models (like Ollama) can occasionally conflict with graphics drivers. If black screens persist, try disabling extra overlays.",
                TechnicalEvidence = matched.Select(m => $"Startup app: {m}").ToList()
            };
        }
    }
}
