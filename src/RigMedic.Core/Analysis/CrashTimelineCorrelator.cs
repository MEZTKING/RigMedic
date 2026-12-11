using RigMedic.Core.Models;

namespace RigMedic.Core.Analysis;

public sealed class CrashTimelineCorrelator
{
    public List<CrashEpisode> Correlate(ScanSnapshot snapshot)
    {
        var episodes = new List<CrashEpisode>();
        var consumedWer = new HashSet<WerKernelIncident>();

        // 1. Build episodes anchored on each Kernel-Power 41 unexpected reboot
        foreach (var kp in snapshot.KernelPowerCrashes.OrderByDescending(k => k.TimeCreated))
        {
            var windowStart = kp.TimeCreated.AddMinutes(-120);
            var windowEnd = kp.TimeCreated.AddMinutes(2);

            var relatedWer = snapshot.WerIncidents
                .Where(w => w.CreatedAt >= windowStart && w.CreatedAt <= windowEnd && !consumedWer.Contains(w))
                .OrderBy(w => w.CreatedAt)
                .ToList();

            // Prefer events within 20 minutes; if none, keep up to 120m window (user may have sat at black screen)
            var tightWer = relatedWer.Where(w => w.CreatedAt >= kp.TimeCreated.AddMinutes(-20)).ToList();
            var chosenWer = tightWer.Count > 0 ? tightWer : relatedWer;

            var events = new List<CrashTimelineEvent>();
            foreach (var w in chosenWer)
            {
                consumedWer.Add(w);
                events.Add(new CrashTimelineEvent
                {
                    Timestamp = w.CreatedAt,
                    Category = w.Category,
                    Code = w.Code.ToUpperInvariant(),
                    PlainEnglish = w.PlainEnglish,
                    RawSource = $"WER / {w.FolderName}",
                    IsPrimaryTrigger = w.Category == "GPU"
                });
            }

            foreach (var whea in snapshot.WheaErrors.Where(e => e.TimeCreated >= kp.TimeCreated.AddMinutes(-20) && e.TimeCreated <= windowEnd))
            {
                events.Add(new CrashTimelineEvent
                {
                    Timestamp = whea.TimeCreated,
                    Category = "Hardware",
                    Code = $"WHEA-{whea.EventId}",
                    PlainEnglish = "CPU/PCIe/RAM hardware error reported by WHEA",
                    RawSource = "WHEA-Logger",
                    IsPrimaryTrigger = true
                });
            }

            foreach (var dump in snapshot.DumpErrors.Where(d => Math.Abs((d.TimeCreated - kp.TimeCreated).TotalMinutes) <= 2))
            {
                events.Add(new CrashTimelineEvent
                {
                    Timestamp = dump.TimeCreated,
                    Category = "System",
                    Code = "volmgr-161",
                    PlainEnglish = "Windows tried to write a crash dump during the crash, but dump creation failed",
                    RawSource = "volmgr (161)"
                });
            }

            var bugcheckHex = $"0x{kp.BugcheckCode:X}";
            var bugcheckDesc = DescribeBugcheck(kp.BugcheckCode);
            events.Add(new CrashTimelineEvent
            {
                Timestamp = kp.TimeCreated,
                Category = "Reboot",
                Code = kp.BugcheckCode == 0 ? "KP-41" : bugcheckHex,
                PlainEnglish = bugcheckDesc,
                RawSource = "Microsoft-Windows-Kernel-Power (41)",
                IsPrimaryTrigger = kp.BugcheckCode != 0
            });

            events = events.OrderBy(e => e.Timestamp).ToList();

            var hasGpu = chosenWer.Any(w => w.Category == "GPU");
            var hasUsb = chosenWer.Any(w => w.Category == "USB");
            string likelyCause = (hasGpu, hasUsb, kp.BugcheckCode) switch
            {
                (true, _, 0x133) => "GPU driver timeout escalated into a full kernel deadlock (DPC_WATCHDOG_VIOLATION)",
                (true, _, _) => "GPU hang / black-screen timeout (TDR / AMD Crash Defender) led to a forced reboot",
                (_, _, 0x133) => "Kernel driver deadlock hung the system (DPC_WATCHDOG_VIOLATION)",
                (_, _, 0x116) => "Display driver failed to reset in time (VIDEO_TDR_FAILURE)",
                (_, _, 0x124) => "Hardware error (CPU / RAM / PCIe voltage or instability — WHEA)",
                (_, true, _) => "USB 3.0 driver/device timeout preceded an unexpected reboot",
                _ => "Unexpected shutdown or forced power-off (no crash code saved before power cut)"
            };

            episodes.Add(new CrashEpisode
            {
                Id = $"kp41-{kp.TimeCreated:yyyyMMddHHmmss}",
                CrashTime = kp.TimeCreated,
                BugcheckCodeHex = bugcheckHex,
                Title = kp.BugcheckCode == 0
                    ? "Unexpected Reboot / Forced Reset"
                    : $"System Crash ({bugcheckHex})",
                Outcome = kp.BugcheckCode == 0 ? "Hard Reboot / Black Screen Freeze" : $"BugCheck {bugcheckHex}",
                LikelyCause = likelyCause,
                Events = events
            });
        }

        // 2. Group remaining standalone WER live-kernel events (recovered hangs/black screens within 5 min clusters)
        var remaining = snapshot.WerIncidents
            .Where(w => !consumedWer.Contains(w))
            .OrderByDescending(w => w.CreatedAt)
            .ToList();

        var clusters = new List<List<WerKernelIncident>>();
        foreach (var item in remaining)
        {
            var match = clusters.FirstOrDefault(c => Math.Abs((c[0].CreatedAt - item.CreatedAt).TotalMinutes) <= 5);
            if (match != null) match.Add(item);
            else clusters.Add([item]);
        }

        foreach (var cluster in clusters.Take(15))
        {
            var ordered = cluster.OrderBy(x => x.CreatedAt).ToList();
            var hasGpu = ordered.Any(x => x.Category == "GPU");
            var hasUsb = ordered.Any(x => x.Category == "USB");
            var has133 = ordered.Any(x => x.Code.Equals("133", StringComparison.OrdinalIgnoreCase));

            episodes.Add(new CrashEpisode
            {
                Id = $"wer-{ordered[0].CreatedAt:yyyyMMddHHmmss}",
                CrashTime = ordered[^1].CreatedAt,
                BugcheckCodeHex = has133 ? "0x133" : ordered[0].Code.ToUpperInvariant(),
                Title = has133 ? "Kernel Watchdog Hang (0x133)"
                    : hasGpu ? "GPU Hang / Black Screen (Recovered)"
                    : hasUsb ? "USB 3.0 Driver Timeout"
                    : "Kernel Live-Dump Event",
                Outcome = has133 ? "Kernel Hang" : "Recovered Without Full Reboot",
                LikelyCause = hasGpu
                    ? "Graphics driver hung and triggered Windows TDR / Crash Defender recovery"
                    : hasUsb
                        ? "A USB 3.0 controller or connected USB device stopped responding"
                        : "Windows captured a live kernel fault dump",
                Events = ordered.Select(w => new CrashTimelineEvent
                {
                    Timestamp = w.CreatedAt,
                    Category = w.Category,
                    Code = w.Code.ToUpperInvariant(),
                    PlainEnglish = w.PlainEnglish,
                    RawSource = $"WER / {w.FolderName}",
                    IsPrimaryTrigger = w.Category == "GPU" || w.Code == "133"
                }).ToList()
            });
        }

        return episodes.OrderByDescending(e => e.CrashTime).ToList();
    }

    public static string DescribeBugcheck(ulong code) => code switch
    {
        0 => "System rebooted without cleanly shutting down (usually holding the power button after a freeze/black screen, or sudden power loss)",
        0x133 => "DPC_WATCHDOG_VIOLATION (0x133) — a kernel driver (often GPU or low-level hardware driver) froze the CPU",
        0x116 => "VIDEO_TDR_FAILURE (0x116) — graphics driver failed to recover from a timeout",
        0x117 => "VIDEO_TDR_TIMEOUT_DETECTED (0x117) — graphics driver stopped responding",
        0x124 => "WHEA_UNCORRECTABLE_ERROR (0x124) — fatal CPU, RAM, or PCIe hardware fault",
        0x9F => "DRIVER_POWER_STATE_FAILURE (0x9F) — a driver hung while changing power states",
        0x1A => "MEMORY_MANAGEMENT (0x1A) — RAM instability or memory corruption",
        0x3B => "SYSTEM_SERVICE_EXCEPTION (0x3B) — driver or OS kernel service fault",
        0xD1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL (0xD1) — buggy kernel driver accessed invalid memory",
        0xEF => "CRITICAL_PROCESS_DIED (0xEF) — critical Windows process terminated unexpectedly",
        _ => $"Windows BugCheck 0x{code:X} forced an automatic restart"
    };
}
