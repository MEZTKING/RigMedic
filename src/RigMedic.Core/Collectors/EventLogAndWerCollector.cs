using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using RigMedic.Core.Models;

namespace RigMedic.Core.Collectors;

public sealed partial class EventLogAndWerCollector
{
    public void Collect(ScanSnapshot snapshot, int lookbackDays = 60, CancellationToken ct = default)
    {
        CollectKernelPowerCrashes(snapshot, lookbackDays, ct);
        CollectSystemKeyEvents(snapshot, lookbackDays, ct);
        CollectApplicationCrashes(snapshot, 30, ct);
        CollectWerQueueIncidents(snapshot, ct);
    }

    private static void CollectKernelPowerCrashes(ScanSnapshot snapshot, int lookbackDays, CancellationToken ct)
    {
        try
        {
            var ms = (long)TimeSpan.FromDays(lookbackDays).TotalMilliseconds;
            var xpath = $"*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=41) and TimeCreated[timediff(@SystemTime) <= {ms}]]]";
            var query = new EventLogQuery("System", PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            EventRecord? rec;
            int count = 0;
            while ((rec = reader.ReadEvent()) != null && count < 30)
            {
                ct.ThrowIfCancellationRequested();
                using (rec)
                {
                    var ev = ParseKernelPower41(rec);
                    if (ev != null)
                    {
                        snapshot.KernelPowerCrashes.Add(ev);
                        count++;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"Kernel-Power log warning: {ex.Message}");
        }
    }

    private static KernelPowerCrashEvent? ParseKernelPower41(EventRecord rec)
    {
        var time = rec.TimeCreated ?? DateTime.MinValue;
        var kp = new KernelPowerCrashEvent { TimeCreated = time };
        try
        {
            var xml = XDocument.Parse(rec.ToXml());
            var data = xml.Descendants().Where(x => x.Name.LocalName == "Data")
                .ToDictionary(x => x.Attribute("Name")?.Value ?? "", x => x.Value, StringComparer.OrdinalIgnoreCase);

            if (data.TryGetValue("BugcheckCode", out var bc) && ulong.TryParse(bc, out var bcVal))
                kp.BugcheckCode = bcVal;
            if (data.TryGetValue("BugcheckParameter1", out var p1)) kp.Param1 = p1;
            if (data.TryGetValue("BugcheckParameter2", out var p2)) kp.Param2 = p2;
            if (data.TryGetValue("BugcheckParameter3", out var p3)) kp.Param3 = p3;
            if (data.TryGetValue("BugcheckParameter4", out var p4)) kp.Param4 = p4;
            if (data.TryGetValue("PowerButtonTimestamp", out var pb) && ulong.TryParse(pb, out var pbVal))
                kp.PowerButtonTimestamp = pbVal;
        }
        catch { }
        return kp;
    }

    private static void CollectSystemKeyEvents(ScanSnapshot snapshot, int lookbackDays, CancellationToken ct)
    {
        try
        {
            var ms = (long)TimeSpan.FromDays(lookbackDays).TotalMilliseconds;
            var xpath = $"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {ms}]]]";
            var query = new EventLogQuery("System", PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            var grouped = new Dictionary<string, SystemErrorSummary>(StringComparer.OrdinalIgnoreCase);
            var lastBoot = snapshot.Os.LastBootTime;
            int scanned = 0;

            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && scanned < 2500)
            {
                ct.ThrowIfCancellationRequested();
                scanned++;
                using (rec)
                {
                    var provider = rec.ProviderName ?? "Unknown";
                    var id = rec.Id;
                    var time = rec.TimeCreated ?? DateTime.MinValue;
                    var level = rec.LevelDisplayName ?? $"Level {rec.Level}";

                    // Skip super noisy benign DCOM 10016 & DNS-Client warnings before formatting
                    if (provider.Equals("Microsoft-Windows-DistributedCOM", StringComparison.OrdinalIgnoreCase) && id == 10016)
                        continue;

                    var isSpecial =
                        (provider.Equals("EventLog", StringComparison.OrdinalIgnoreCase) && id == 6008)
                        || (provider.Equals("volmgr", StringComparison.OrdinalIgnoreCase) && id == 161)
                        || provider.Contains("WHEA-Logger", StringComparison.OrdinalIgnoreCase)
                        || (IsStorageProvider(provider) && (id is 7 or 11 or 50 or 51 or 129 or 140 or 153))
                        || (provider.Equals("Service Control Manager", StringComparison.OrdinalIgnoreCase) && (id is 7000 or 7009 or 7031 or 7034))
                        || (provider.Equals("Display", StringComparison.OrdinalIgnoreCase) && id == 4101)
                        || provider.Contains("nvlddmkm", StringComparison.OrdinalIgnoreCase)
                        || provider.Contains("amdkmdag", StringComparison.OrdinalIgnoreCase)
                        || provider.Contains("amdwddmg", StringComparison.OrdinalIgnoreCase);

                    var key = $"{provider}|{id}";
                    var isNewGroup = !grouped.TryGetValue(key, out var summary);
                    string msg = (isNewGroup || isSpecial) ? SafeGetDescription(rec) : "";

                    if (isNewGroup)
                    {
                        summary = new SystemErrorSummary
                        {
                            ProviderName = provider,
                            EventId = id,
                            Level = level,
                            Count = 0,
                            LatestTime = time,
                            SampleMessage = Truncate(msg, 240)
                        };
                        grouped[key] = summary;
                    }
                    summary!.Count++;

                    if (provider.Equals("EventLog", StringComparison.OrdinalIgnoreCase) && id == 6008)
                    {
                        snapshot.UnexpectedShutdowns.Add(time);
                    }
                    else if (provider.Equals("volmgr", StringComparison.OrdinalIgnoreCase) && id == 161)
                    {
                        snapshot.DumpErrors.Add(new VolmgrDumpErrorEvent { TimeCreated = time, EventId = id, Message = Truncate(msg, 220) });
                    }
                    else if (provider.Contains("WHEA-Logger", StringComparison.OrdinalIgnoreCase))
                    {
                        snapshot.WheaErrors.Add(new WheaErrorEvent { TimeCreated = time, EventId = id, Message = Truncate(msg, 240) });
                    }
                    else if (IsStorageProvider(provider) && (id is 7 or 11 or 50 or 51 or 129 or 140 or 153))
                    {
                        if (snapshot.StorageErrors.Count < 40)
                            snapshot.StorageErrors.Add(new StorageErrorEvent { TimeCreated = time, ProviderName = provider, EventId = id, Message = Truncate(msg, 220) });
                    }
                    else if (provider.Equals("Service Control Manager", StringComparison.OrdinalIgnoreCase) && (id is 7000 or 7009 or 7031 or 7034))
                    {
                        var svcName = ExtractServiceName(msg);
                        if (snapshot.ServiceFailures.Count < 100)
                        {
                            snapshot.ServiceFailures.Add(new ServiceFailureEvent
                            {
                                TimeCreated = time,
                                EventId = id,
                                ServiceName = svcName,
                                Message = Truncate(msg, 220),
                                OccurredSinceLastBoot = lastBoot.HasValue && time >= lastBoot.Value.AddSeconds(-5)
                            });
                        }
                    }
                    else if ((provider.Equals("Display", StringComparison.OrdinalIgnoreCase) && id == 4101)
                             || provider.Contains("nvlddmkm", StringComparison.OrdinalIgnoreCase)
                             || provider.Contains("amdkmdag", StringComparison.OrdinalIgnoreCase)
                             || provider.Contains("amdwddmg", StringComparison.OrdinalIgnoreCase))
                    {
                        snapshot.WerIncidents.Add(new WerKernelIncident
                        {
                            CreatedAt = time,
                            FolderName = $"{provider}_{id}",
                            Code = id == 4101 ? "4101" : provider,
                            Category = "GPU",
                            PlainEnglish = $"Display driver reset/error ({provider} ID {id})"
                        });
                    }
                }
            }

            snapshot.TopSystemErrors = grouped.Values
                .OrderByDescending(x => x.Count)
                .Take(20)
                .ToList();
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"System event log warning: {ex.Message}");
        }
    }

    private static void CollectApplicationCrashes(ScanSnapshot snapshot, int lookbackDays, CancellationToken ct)
    {
        try
        {
            var ms = (long)TimeSpan.FromDays(lookbackDays).TotalMilliseconds;
            var xpath = $"*[System[(Provider[@Name='Application Error'] or Provider[@Name='Application Hang'] or Provider[@Name='.NET Runtime']) and (EventID=1000 or EventID=1002 or EventID=1026) and TimeCreated[timediff(@SystemTime) <= {ms}]]]";
            var query = new EventLogQuery("Application", PathType.LogName, xpath) { ReverseDirection = true };
            using var reader = new EventLogReader(query);

            var grouped = new Dictionary<string, AppCrashSummary>(StringComparer.OrdinalIgnoreCase);
            var lastBoot = snapshot.Os.LastBootTime;
            int scanned = 0;

            EventRecord? rec;
            while ((rec = reader.ReadEvent()) != null && scanned < 300)
            {
                ct.ThrowIfCancellationRequested();
                scanned++;
                using (rec)
                {
                    var provider = rec.ProviderName ?? "";
                    if (!provider.Equals("Application Error", StringComparison.OrdinalIgnoreCase)
                        && !provider.Equals("Application Hang", StringComparison.OrdinalIgnoreCase)
                        && !provider.Equals(".NET Runtime", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var time = rec.TimeCreated ?? DateTime.MinValue;
                    var msg = SafeGetDescription(rec);
                    var (procName, faultMod, excCode) = ParseAppCrash(rec.Id, msg);
                    if (string.IsNullOrWhiteSpace(procName)) continue;

                    var key = $"{procName}|{faultMod}|{rec.Id}";
                    var sinceBoot = lastBoot.HasValue && time >= lastBoot.Value.AddSeconds(-5);
                    if (!grouped.TryGetValue(key, out var summary))
                    {
                        summary = new AppCrashSummary
                        {
                            ProcessName = procName,
                            FaultModule = faultMod,
                            ExceptionCode = excCode,
                            EventId = rec.Id,
                            Count = 0,
                            LatestTime = time,
                            SampleMessage = Truncate(msg, 240),
                            OccurredSinceLastBoot = sinceBoot
                        };
                        grouped[key] = summary;
                    }

                    summary.Count++;
                    if (sinceBoot) summary.OccurredSinceLastBoot = true;
                }
            }

            snapshot.AppCrashes = grouped.Values
                .OrderByDescending(x => x.Count)
                .Take(30)
                .ToList();
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"Application log warning: {ex.Message}");
        }
    }

    private static void CollectWerQueueIncidents(ScanSnapshot snapshot, CancellationToken ct)
    {
        var roots = new[]
        {
            @"C:\ProgramData\Microsoft\Windows\WER\ReportQueue",
            @"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"
        };

        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var dir in Directory.EnumerateDirectories(root))
                {
                    ct.ThrowIfCancellationRequested();
                    var name = Path.GetFileName(dir);
                    if (!name.StartsWith("Kernel_", StringComparison.OrdinalIgnoreCase)
                        && !name.StartsWith("BlueScreen", StringComparison.OrdinalIgnoreCase)
                        && !name.Contains("LiveKernel", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var info = new DirectoryInfo(dir);
                    var code = ExtractWerKernelCode(name);
                    var (cat, desc) = DescribeKernelCode(code);

                    snapshot.WerIncidents.Add(new WerKernelIncident
                    {
                        CreatedAt = info.CreationTime,
                        FolderName = name,
                        Code = code,
                        Category = cat,
                        PlainEnglish = desc
                    });
                }
            }
            catch (Exception ex)
            {
                snapshot.CollectorWarnings.Add($"WER scan warning ({root}): {ex.Message}");
            }
        }

        snapshot.WerIncidents = snapshot.WerIncidents
            .OrderByDescending(x => x.CreatedAt)
            .ToList();
    }

    public static string ExtractWerKernelCode(string folderName)
    {
        var m = WerCodeRegex().Match(folderName);
        return m.Success ? m.Groups[1].Value.ToLowerInvariant() : "unknown";
    }

    public static (string Category, string PlainEnglish) DescribeKernelCode(string code)
    {
        return code.ToLowerInvariant() switch
        {
            "141" => ("GPU", "GPU hardware/driver timed out (VIDEO_ENGINE_TIMEOUT_DETECTED) — causes freezes & black screens"),
            "117" => ("GPU", "Display driver stopped responding (VIDEO_TDR_TIMEOUT_DETECTED)"),
            "193" => ("GPU", "DirectX graphics kernel detected a display/driver hang (VIDEO_DXGKRNL_LIVEDUMP)"),
            "1b0" => ("GPU", "GPU driver failed to recover from a hang (VIDEO_MINIPORT_FAILED)"),
            "1b8" => ("GPU", "GPU black-screen watchdog triggered (VIDEO_MINIPORT_BLACK_SCREEN)"),
            "1a8" => ("GPU", "User triggered graphics reset / black screen (VIDEO_DXGKRNL_BLACK_SCREEN)"),
            "a1000001" => ("GPU", "AMD Crash Defender caught a GPU timeout/hang"),
            "a2000002" => ("GPU", "AMD Crash Defender forced a black-screen GPU recovery"),
            "a1000007" => ("GPU", "AMD Crash Defender logged a driver stability fault"),
            "133" => ("Kernel", "System froze completely in a kernel driver (DPC_WATCHDOG_VIOLATION / 0x133)"),
            "144" => ("USB", "USB 3.0 controller or device timed out / failed enumeration (BUGCODE_USB3_DRIVER)"),
            "4101" => ("GPU", "Windows reset the display driver after it stopped responding (Event 4101)"),
            _ => ("Kernel", $"Windows kernel live dump / fault (code {code})")
        };
    }

    private static bool IsStorageProvider(string provider) =>
        provider.Equals("disk", StringComparison.OrdinalIgnoreCase)
        || provider.Equals("stornvme", StringComparison.OrdinalIgnoreCase)
        || provider.Equals("storahci", StringComparison.OrdinalIgnoreCase)
        || provider.Equals("iaStorAC", StringComparison.OrdinalIgnoreCase)
        || provider.Equals("Ntfs", StringComparison.OrdinalIgnoreCase)
        || provider.Equals("Microsoft-Windows-Ntfs", StringComparison.OrdinalIgnoreCase);

    private static string ExtractServiceName(string message)
    {
        var m1 = WaitingForServiceRegex().Match(message);
        if (m1.Success) return m1.Groups[1].Value.Trim();

        var m2 = TheServiceRegex().Match(message);
        if (m2.Success) return m2.Groups[1].Value.Trim();

        return "Unknown Service";
    }

    private static (string Proc, string Module, string Code) ParseAppCrash(int eventId, string msg)
    {
        if (eventId == 1000)
        {
            var app = FaultAppRegex().Match(msg);
            var mod = FaultModRegex().Match(msg);
            var exc = ExcCodeRegex().Match(msg);
            return (
                app.Success ? app.Groups[1].Value.Trim() : "",
                mod.Success ? mod.Groups[1].Value.Trim() : "",
                exc.Success ? exc.Groups[1].Value.Trim() : ""
            );
        }
        if (eventId == 1002)
        {
            var hang = HangAppRegex().Match(msg);
            return (hang.Success ? hang.Groups[1].Value.Trim() : "", "AppHang", "Hang");
        }
        if (eventId == 1026)
        {
            var net = DotNetAppRegex().Match(msg);
            var exc = DotNetExcRegex().Match(msg);
            return (
                net.Success ? net.Groups[1].Value.Trim() : "",
                ".NET Runtime",
                exc.Success ? exc.Groups[1].Value.Trim() : "UnhandledException"
            );
        }
        return ("", "", "");
    }

    private static string SafeGetDescription(EventRecord rec)
    {
        try
        {
            return (rec.FormatDescription() ?? "").Replace("\r\n", " ").Replace("\n", " ").Trim();
        }
        catch
        {
            return string.Join(" ", rec.Properties.Select(p => p.Value?.ToString() ?? ""));
        }
    }

    private static string Truncate(string s, int max) =>
        s.Length <= max ? s : s[..max] + "...";

    [GeneratedRegex(@"^Kernel_([0-9a-zA-Z]+)_", RegexOptions.IgnoreCase)]
    private static partial Regex WerCodeRegex();

    [GeneratedRegex(@"waiting for the ([^\s]+) service", RegexOptions.IgnoreCase)]
    private static partial Regex WaitingForServiceRegex();

    [GeneratedRegex(@"The (.+?) service (?:failed|terminated)", RegexOptions.IgnoreCase)]
    private static partial Regex TheServiceRegex();

    [GeneratedRegex(@"Faulting application name:\s*([^,\r\n]+)", RegexOptions.IgnoreCase)]
    private static partial Regex FaultAppRegex();

    [GeneratedRegex(@"Faulting module name:\s*([^,\r\n]+)", RegexOptions.IgnoreCase)]
    private static partial Regex FaultModRegex();

    [GeneratedRegex(@"Exception code:\s*(0x[0-9a-fA-F]+)", RegexOptions.IgnoreCase)]
    private static partial Regex ExcCodeRegex();

    [GeneratedRegex(@"The program ([^\s]+) version", RegexOptions.IgnoreCase)]
    private static partial Regex HangAppRegex();

    [GeneratedRegex(@"Application:\s*([^\r\n\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex DotNetAppRegex();

    [GeneratedRegex(@"Exception Info:\s*([^\r\n\s]+)", RegexOptions.IgnoreCase)]
    private static partial Regex DotNetExcRegex();
}
