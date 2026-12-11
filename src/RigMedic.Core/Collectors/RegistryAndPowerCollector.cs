using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using RigMedic.Core.Models;

namespace RigMedic.Core.Collectors;

public sealed partial class RegistryAndPowerCollector
{
    public const string DisplayClassKeyPath = @"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}";
    public const string GraphicsDriversKeyPath = @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers";
    public const string DwmKeyPath = @"SOFTWARE\Microsoft\Windows\Dwm";
    public const string PowerKeyPath = @"SYSTEM\CurrentControlSet\Control\Session Manager\Power";
    public const string CrashControlKeyPath = @"SYSTEM\CurrentControlSet\Control\CrashControl";

    public void Collect(ScanSnapshot snapshot, CancellationToken ct = default)
    {
        CollectRegistrySettings(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectDisplayClassEntries(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectPowerPlanSettings(snapshot);
    }

    private static void CollectRegistrySettings(ScanSnapshot snapshot)
    {
        try
        {
            using var gfx = Registry.LocalMachine.OpenSubKey(GraphicsDriversKeyPath);
            if (gfx != null)
            {
                snapshot.GraphicsPower.HwSchMode = ReadNullableInt(gfx, "HwSchMode");
                snapshot.GraphicsPower.TdrDelay = ReadNullableInt(gfx, "TdrDelay");
            }
        }
        catch { }

        try
        {
            using var dwm = Registry.LocalMachine.OpenSubKey(DwmKeyPath);
            if (dwm != null)
                snapshot.GraphicsPower.OverlayTestMode = ReadNullableInt(dwm, "OverlayTestMode");
        }
        catch { }

        try
        {
            using var pwr = Registry.LocalMachine.OpenSubKey(PowerKeyPath);
            if (pwr != null)
                snapshot.GraphicsPower.HiberbootEnabled = ReadNullableInt(pwr, "HiberbootEnabled");
        }
        catch { }

        try
        {
            using var crash = Registry.LocalMachine.OpenSubKey(CrashControlKeyPath);
            if (crash != null)
                snapshot.GraphicsPower.CrashDumpEnabled = ReadNullableInt(crash, "CrashDumpEnabled");
        }
        catch { }
    }

    private static void CollectDisplayClassEntries(ScanSnapshot snapshot)
    {
        try
        {
            using var displayClass = Registry.LocalMachine.OpenSubKey(DisplayClassKeyPath);
            if (displayClass == null) return;

            foreach (var subName in displayClass.GetSubKeyNames())
            {
                if (subName.Length != 4 || !subName.All(char.IsDigit)) continue;
                using var sub = displayClass.OpenSubKey(subName);
                if (sub == null) continue;

                var desc = sub.GetValue("DriverDesc")?.ToString();
                if (string.IsNullOrWhiteSpace(desc)) continue;

                snapshot.GpuRegistryEntries.Add(new GpuRegistryEntry
                {
                    SubKeyPath = $@"{DisplayClassKeyPath}\{subName}",
                    DriverDesc = desc,
                    DriverVersion = sub.GetValue("DriverVersion")?.ToString() ?? "",
                    RadeonSoftwareVersion = sub.GetValue("RadeonSoftwareVersion")?.ToString() ?? "",
                    EnableUlps = ReadNullableInt(sub, "EnableUlps")
                });
            }
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"Display registry scan warning: {ex.Message}");
        }
    }

    private static void CollectPowerPlanSettings(ScanSnapshot snapshot)
    {
        try
        {
            var schemeOutput = RunProcess("powercfg.exe", "/getactivescheme");
            var match = ActiveSchemeRegex().Match(schemeOutput);
            if (match.Success)
            {
                snapshot.GraphicsPower.ActivePowerPlanGuid = match.Groups[1].Value;
                snapshot.GraphicsPower.ActivePowerPlanName = match.Groups[2].Value.Trim();
            }

            var aspmOutput = RunProcess("powercfg.exe", "/query SCHEME_CURRENT SUB_PCIEXPRESS ASPM");
            var acMatch = AcIndexRegex().Match(aspmOutput);
            if (acMatch.Success && int.TryParse(acMatch.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var acVal))
                snapshot.GraphicsPower.PcieAspmAcIndex = acVal;

            var dcMatch = DcIndexRegex().Match(aspmOutput);
            if (dcMatch.Success && int.TryParse(dcMatch.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var dcVal))
                snapshot.GraphicsPower.PcieAspmDcIndex = dcVal;
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"PowerCfg warning: {ex.Message}");
        }
    }

    private static int? ReadNullableInt(RegistryKey key, string valueName)
    {
        var raw = key.GetValue(valueName);
        if (raw == null) return null;
        return int.TryParse(raw.ToString(), out var parsed) ? parsed : null;
    }

    public static string RunProcess(string fileName, string arguments, int timeoutMs = 6000)
    {
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            }
        };
        proc.Start();
        var output = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit(timeoutMs);
        return output;
    }

    [GeneratedRegex(@"GUID:\s*([0-9a-fA-F\-]+)\s*\(([^)]+)\)")]
    private static partial Regex ActiveSchemeRegex();

    [GeneratedRegex(@"Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)")]
    private static partial Regex AcIndexRegex();

    [GeneratedRegex(@"Current DC Power Setting Index:\s*0x([0-9a-fA-F]+)")]
    private static partial Regex DcIndexRegex();
}
