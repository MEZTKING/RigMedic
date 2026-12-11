using System.Text.Json;
using RigMedic.Core.Models;

namespace RigMedic.Core.Collectors;

public sealed class FanControlCollector
{
    public void Collect(ScanSnapshot snapshot)
    {
        var candidateDirs = new[]
        {
            @"C:\Program Files (x86)\FanControl",
            @"C:\Program Files\FanControl",
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FanControl")
        };

        var installDir = candidateDirs.FirstOrDefault(d => Directory.Exists(d) && File.Exists(Path.Combine(d, "FanControl.exe")));
        if (installDir == null) return;

        snapshot.FanControl.IsInstalled = true;
        snapshot.FanControl.InstallDirectory = installDir;

        var svc = snapshot.Services.FirstOrDefault(s => s.Name.Equals("FanControl.Service", StringComparison.OrdinalIgnoreCase));
        snapshot.FanControl.ServiceStatus = svc?.Status ?? "Not Installed";
        snapshot.FanControl.ServiceFailedSinceBoot = snapshot.ServiceFailures.Any(f =>
            f.OccurredSinceLastBoot && f.ServiceName.Contains("FanControl", StringComparison.OrdinalIgnoreCase));

        var configDir = Path.Combine(installDir, "Configurations");
        var cachePath = Path.Combine(configDir, "CACHE");
        if (!File.Exists(cachePath)) return;

        try
        {
            using var cacheDoc = JsonDocument.Parse(File.ReadAllText(cachePath));
            if (cacheDoc.RootElement.TryGetProperty("CurrentConfigFileName", out var fileProp))
            {
                var fileName = fileProp.GetString() ?? "";
                snapshot.FanControl.ActiveConfigName = fileName;
                var customFolder = cacheDoc.RootElement.TryGetProperty("CustomConfigFolder", out var folderProp)
                    ? folderProp.GetString()
                    : configDir;
                var cfgPath = Path.Combine(string.IsNullOrWhiteSpace(customFolder) ? configDir : customFolder, fileName);
                snapshot.FanControl.ActiveConfigPath = cfgPath;

                if (File.Exists(cfgPath))
                    ParseFanControlConfig(snapshot.FanControl, cfgPath);
            }
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"FanControl config warning: {ex.Message}");
        }
    }

    public static void ParseFanControlConfig(FanControlStatus status, string cfgPath)
    {
        using var doc = JsonDocument.Parse(File.ReadAllText(cfgPath));
        var root = doc.RootElement;

        if (root.TryGetProperty("Sensors", out var sensors))
        {
            if (sensors.TryGetProperty("AdlxWrapperSettings", out var adlx) && adlx.TryGetProperty("Enabled", out var adlxEn))
                status.AdlxWrapperEnabled = adlxEn.GetBoolean();
            if (sensors.TryGetProperty("LibreHardwareMonitorSettings", out var lhm) && lhm.TryGetProperty("GPU", out var gpuEn))
                status.LhmGpuEnabled = gpuEn.GetBoolean();
        }

        // Support both newer "FanControl" and older "Main" root section
        if (!root.TryGetProperty("FanControl", out var fc) && !root.TryGetProperty("Main", out fc))
            return;

        var definedCurves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (fc.TryGetProperty("FanCurves", out var curves) && curves.ValueKind == JsonValueKind.Array)
        {
            foreach (var curve in curves.EnumerateArray())
            {
                var name = curve.TryGetProperty("Name", out var np) ? np.GetString() ?? "" : "";
                if (!string.IsNullOrWhiteSpace(name))
                    definedCurves.Add(name);

                if (!status.AdlxWrapperEnabled
                    && curve.TryGetProperty("SelectedTempSource", out var src)
                    && src.ValueKind == JsonValueKind.Object
                    && src.TryGetProperty("Identifier", out var idProp))
                {
                    var id = idProp.GetString() ?? "";
                    if (id.StartsWith("ADLX/", StringComparison.OrdinalIgnoreCase))
                        status.MissingAdlxSensorCurves.Add($"{name} -> {id}");
                }
            }
        }

        if (fc.TryGetProperty("Controls", out var controls) && controls.ValueKind == JsonValueKind.Array)
        {
            foreach (var ctrl in controls.EnumerateArray())
            {
                var enabled = ctrl.TryGetProperty("Enable", out var ep) && ep.ValueKind == JsonValueKind.True;
                if (!enabled) continue;

                var nick = ctrl.TryGetProperty("NickName", out var np) ? np.GetString() ?? "Unnamed Fan" : "Unnamed Fan";
                if (ctrl.TryGetProperty("SelectedFanCurve", out var curveRef)
                    && curveRef.ValueKind == JsonValueKind.Object
                    && curveRef.TryGetProperty("Name", out var cn))
                {
                    var curveName = cn.GetString() ?? "";
                    if (!string.IsNullOrWhiteSpace(curveName) && !definedCurves.Contains(curveName))
                        status.MissingCurveControls.Add($"{nick} -> missing curve '{curveName}'");
                }
            }
        }
    }
}
