using System.Management;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using RigMedic.Core.Collectors;
using RigMedic.Core.Models;
using RigMedic.Core.Rules;

namespace RigMedic.Core.Fixes;

public sealed class SafeFixEngine
{
    private static readonly HashSet<string> ProtectedServices = new(StringComparer.OrdinalIgnoreCase)
    {
        "RpcSs", "DcomLaunch", "EventLog", "Winmgmt", "Schedule", "PlugPlay",
        "Power", "LSM", "SamSs", "BFE", "MpsSvc", "Dhcp", "Dnscache", "LanmanWorkstation",
        "WinDefend", "wuauserv", "TrustedInstaller", "CryptSvc"
    };

    private readonly RollbackStore _store;

    public SafeFixEngine(RollbackStore store)
    {
        _store = store;
    }

    public Task<FixExecutionResult> CreateRestorePointAsync(string description = "RigMedic Pre-Fix Restore Point")
    {
        return Task.Run(() =>
        {
            if (!HardwareCollector.CheckIsAdmin())
            {
                return new FixExecutionResult
                {
                    Success = false,
                    RequiresElevation = true,
                    Message = "Administrator permission is required to create a Windows System Restore Point."
                };
            }

            try
            {
                var scope = new ManagementScope(@"\\.\root\default");
                scope.Connect();
                using var srClass = new ManagementClass(scope, new ManagementPath("SystemRestore"), new ObjectGetOptions());
                using var inParams = srClass.GetMethodParameters("CreateRestorePoint");
                inParams["Description"] = description;
                inParams["RestorePointType"] = 12; // MODIFY_SETTINGS
                inParams["EventType"] = 100;       // BEGIN_SYSTEM_CHANGE

                using var outParams = srClass.InvokeMethod("CreateRestorePoint", inParams, null);
                var ret = Convert.ToUInt32(outParams["ReturnValue"]);
                if (ret == 0)
                {
                    return new FixExecutionResult
                    {
                        Success = true,
                        Message = $"System Restore Point created: '{description}'."
                    };
                }

                return new FixExecutionResult
                {
                    Success = false,
                    Message = $"Windows returned code {ret} when creating a restore point (System Protection may be disabled on C:, or one was already created within the last 24 hours)."
                };
            }
            catch (Exception ex)
            {
                return new FixExecutionResult
                {
                    Success = false,
                    Message = $"Could not create restore point: {ex.Message}"
                };
            }
        });
    }

    public Task<FixExecutionResult> ApplyFixAsync(FixActionDescriptor fix, ScanSnapshot snapshot)
    {
        return Task.Run(() =>
        {
            if (fix.Kind != FixKind.OneClick)
            {
                return new FixExecutionResult
                {
                    Success = false,
                    Message = "This is a guided fix — follow the step-by-step instructions."
                };
            }

            if (fix.RequiresAdmin && !HardwareCollector.CheckIsAdmin())
            {
                return new FixExecutionResult
                {
                    Success = false,
                    RequiresElevation = true,
                    Message = "Administrator permission is required to apply this fix. Click 'Restart as Administrator' to continue."
                };
            }

            try
            {
                if (fix.Id == FixIds.DisablePcieAspm)
                    return ApplyDisablePcieAspm(fix, snapshot);

                if (fix.Id == FixIds.DisableHags)
                    return ApplyRegistryDwordFix(fix, RegistryAndPowerCollector.GraphicsDriversKeyPath, "HwSchMode", 1, requiresRestart: true);

                if (fix.Id == FixIds.DisableMpo)
                    return ApplyRegistryDwordFix(fix, RegistryAndPowerCollector.DwmKeyPath, "OverlayTestMode", 5, requiresRestart: true);

                if (fix.Id == FixIds.DisableFastStartup)
                    return ApplyRegistryDwordFix(fix, RegistryAndPowerCollector.PowerKeyPath, "HiberbootEnabled", 0, requiresRestart: false);

                if (fix.Id == FixIds.DisableAmdUlps)
                    return ApplyDisableAmdUlps(fix, snapshot);

                if (fix.Id == FixIds.FixCrashDumpAndPagefile)
                    return ApplyCrashDumpAndPagefileFix(fix);

                if (fix.Id.StartsWith(FixIds.DisableOrphanedService + ":", StringComparison.OrdinalIgnoreCase))
                {
                    var svcName = !string.IsNullOrWhiteSpace(fix.TargetParameter)
                        ? fix.TargetParameter
                        : fix.Id[(FixIds.DisableOrphanedService.Length + 1)..];
                    return ApplyDisableService(fix, svcName);
                }

                if (fix.Id == FixIds.CleanFanControlConfig)
                    return ApplyCleanFanControlConfig(fix, snapshot);

                return new FixExecutionResult { Success = false, Message = $"Unknown fix ID: {fix.Id}" };
            }
            catch (UnauthorizedAccessException)
            {
                return new FixExecutionResult
                {
                    Success = false,
                    RequiresElevation = true,
                    Message = "Access denied. Please restart RigMedic as Administrator to apply this change."
                };
            }
            catch (Exception ex)
            {
                return new FixExecutionResult { Success = false, Message = $"Fix failed: {ex.Message}" };
            }
        });
    }

    public Task<FixExecutionResult> RevertAsync(RollbackEntry entry)
    {
        return Task.Run(() =>
        {
            if (entry.IsReverted)
                return new FixExecutionResult { Success = true, Message = "This change was already reverted." };

            if (!HardwareCollector.CheckIsAdmin())
            {
                return new FixExecutionResult
                {
                    Success = false,
                    RequiresElevation = true,
                    Message = "Administrator permission is required to undo this change."
                };
            }

            try
            {
                switch (entry.ActionType)
                {
                    case "RegistryDword":
                        using (var key = Registry.LocalMachine.OpenSubKey(entry.TargetKey, writable: true))
                        {
                            if (key == null)
                                return new FixExecutionResult { Success = false, Message = $"Registry key not found: {entry.TargetKey}" };

                            if (!entry.PreviousExisted)
                                key.DeleteValue(entry.TargetValueName, throwOnMissingValue: false);
                            else if (int.TryParse(entry.PreviousValue, out var prevInt))
                                key.SetValue(entry.TargetValueName, prevInt, RegistryValueKind.DWord);
                        }
                        break;

                    case "PowerCfgAspm":
                        var prevIdx = int.TryParse(entry.PreviousValue, out var p) ? p : 1;
                        RegistryAndPowerCollector.RunProcess("powercfg.exe", $"/setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM {prevIdx}");
                        RegistryAndPowerCollector.RunProcess("powercfg.exe", "/setactive SCHEME_CURRENT");
                        break;

                    case "ServiceStartMode":
                        using (var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{entry.TargetKey}", writable: true))
                        {
                            if (svcKey != null && int.TryParse(entry.PreviousValue, out var prevStart))
                                svcKey.SetValue("Start", prevStart, RegistryValueKind.DWord);
                        }
                        break;

                    case "FileBackup":
                        if (string.IsNullOrWhiteSpace(entry.BackupFilePath) || !File.Exists(entry.BackupFilePath))
                            return new FixExecutionResult { Success = false, Message = "Backup file not found." };
                        File.Copy(entry.BackupFilePath, entry.TargetKey, overwrite: true);
                        break;

                    default:
                        return new FixExecutionResult { Success = false, Message = $"Unsupported rollback action: {entry.ActionType}" };
                }

                _store.MarkReverted(entry.Id);
                return new FixExecutionResult
                {
                    Success = true,
                    RequiresRestart = entry.ActionType is "RegistryDword" or "ServiceStartMode",
                    Message = $"Successfully reverted: {entry.FixTitle}"
                };
            }
            catch (Exception ex)
            {
                return new FixExecutionResult { Success = false, Message = $"Undo failed: {ex.Message}" };
            }
        });
    }

    private FixExecutionResult ApplyDisablePcieAspm(FixActionDescriptor fix, ScanSnapshot snapshot)
    {
        var prev = snapshot.GraphicsPower.PcieAspmAcIndex ?? 1;
        RegistryAndPowerCollector.RunProcess("powercfg.exe", "/setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS ASPM 0");
        RegistryAndPowerCollector.RunProcess("powercfg.exe", "/setactive SCHEME_CURRENT");

        var entry = new RollbackEntry
        {
            FixId = fix.Id,
            FixTitle = fix.Title,
            Description = $"Changed PCIe Link State Power Management (AC) from {prev} to 0 (Off).",
            ActionType = "PowerCfgAspm",
            TargetKey = "SCHEME_CURRENT/SUB_PCIEXPRESS/ASPM",
            PreviousValue = prev.ToString(),
            PreviousExisted = true,
            NewValue = "0"
        };
        _store.AddEntry(entry);

        return new FixExecutionResult
        {
            Success = true,
            RequiresRestart = false,
            RollbackEntryId = entry.Id,
            Message = "PCIe Link State Power Management is now OFF."
        };
    }

    private FixExecutionResult ApplyRegistryDwordFix(
        FixActionDescriptor fix,
        string subKeyPath,
        string valueName,
        int newValue,
        bool requiresRestart)
    {
        using var key = Registry.LocalMachine.CreateSubKey(subKeyPath, writable: true);
        if (key == null)
            return new FixExecutionResult { Success = false, Message = $"Could not open registry key: {subKeyPath}" };

        var existing = key.GetValue(valueName);
        var entry = new RollbackEntry
        {
            FixId = fix.Id,
            FixTitle = fix.Title,
            Description = $"Set HKLM\\{subKeyPath}\\{valueName} = {newValue}",
            ActionType = "RegistryDword",
            TargetKey = subKeyPath,
            TargetValueName = valueName,
            PreviousExisted = existing != null,
            PreviousValue = existing?.ToString(),
            NewValue = newValue.ToString()
        };

        key.SetValue(valueName, newValue, RegistryValueKind.DWord);
        _store.AddEntry(entry);

        return new FixExecutionResult
        {
            Success = true,
            RequiresRestart = requiresRestart,
            RollbackEntryId = entry.Id,
            Message = requiresRestart
                ? $"{fix.Title} applied. Restart your PC for this change to take effect."
                : $"{fix.Title} applied."
        };
    }

    private FixExecutionResult ApplyDisableAmdUlps(FixActionDescriptor fix, ScanSnapshot snapshot)
    {
        var targets = snapshot.GpuRegistryEntries.Where(e => e.EnableUlps == 1).ToList();
        if (targets.Count == 0)
            return new FixExecutionResult { Success = true, Message = "AMD ULPS is already disabled." };

        string? lastId = null;
        int updated = 0;
        foreach (var target in targets)
        {
            using var key = Registry.LocalMachine.OpenSubKey(target.SubKeyPath, writable: true);
            if (key == null) continue;
            var prev = key.GetValue("EnableUlps");
            key.SetValue("EnableUlps", 0, RegistryValueKind.DWord);
            updated++;

            var entry = new RollbackEntry
            {
                FixId = fix.Id,
                FixTitle = $"{fix.Title} ({target.DriverDesc})",
                Description = $"Set HKLM\\{target.SubKeyPath}\\EnableUlps = 0",
                ActionType = "RegistryDword",
                TargetKey = target.SubKeyPath,
                TargetValueName = "EnableUlps",
                PreviousExisted = prev != null,
                PreviousValue = prev?.ToString() ?? "1",
                NewValue = "0"
            };
            _store.AddEntry(entry);
            lastId = entry.Id;
        }

        return new FixExecutionResult
        {
            Success = updated > 0,
            RequiresRestart = true,
            RollbackEntryId = lastId,
            Message = $"Disabled AMD ULPS on {updated} adapter entry(s). Restart your PC to apply."
        };
    }

    private FixExecutionResult ApplyDisableService(FixActionDescriptor fix, string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName) || ProtectedServices.Contains(serviceName))
        {
            return new FixExecutionResult
            {
                Success = false,
                Message = $"Refused to modify protected or invalid service '{serviceName}'."
            };
        }

        using var svcKey = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}", writable: true);
        if (svcKey == null)
            return new FixExecutionResult { Success = false, Message = $"Service '{serviceName}' was not found." };

        var prevStart = svcKey.GetValue("Start")?.ToString() ?? "2";
        svcKey.SetValue("Start", 4, RegistryValueKind.DWord); // 4 = Disabled

        try
        {
            using var sc = new ServiceController(serviceName);
            if (sc.Status != ServiceControllerStatus.Stopped && sc.Status != ServiceControllerStatus.StopPending)
            {
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
            }
        }
        catch { /* service may already be stopped or require reboot */ }

        var entry = new RollbackEntry
        {
            FixId = fix.Id,
            FixTitle = fix.Title,
            Description = $"Disabled service '{serviceName}' (previous Start value: {prevStart}).",
            ActionType = "ServiceStartMode",
            TargetKey = serviceName,
            TargetValueName = "Start",
            PreviousExisted = true,
            PreviousValue = prevStart,
            NewValue = "4"
        };
        _store.AddEntry(entry);

        return new FixExecutionResult
        {
            Success = true,
            RequiresRestart = false,
            RollbackEntryId = entry.Id,
            Message = $"Service '{serviceName}' has been stopped and disabled."
        };
    }

    private FixExecutionResult ApplyCrashDumpAndPagefileFix(FixActionDescriptor fix)
    {
        var regResult = ApplyRegistryDwordFix(fix, RegistryAndPowerCollector.CrashControlKeyPath, "CrashDumpEnabled", 3, requiresRestart: true);
        if (!regResult.Success) return regResult;

        try
        {
            using var cs = new ManagementObjectSearcher("SELECT * FROM Win32_ComputerSystem");
            foreach (ManagementObject obj in cs.Get())
            {
                obj["AutomaticManagedPagefile"] = true;
                obj.Put();
                break;
            }
        }
        catch { /* CrashDumpEnabled was still applied */ }

        regResult.Message = "Configured Small Memory Dumps and enabled System-Managed Pagefile. Restart to apply.";
        return regResult;
    }

    private FixExecutionResult ApplyCleanFanControlConfig(FixActionDescriptor fix, ScanSnapshot snapshot)
    {
        var cfgPath = !string.IsNullOrWhiteSpace(fix.TargetParameter)
            ? fix.TargetParameter
            : snapshot.FanControl.ActiveConfigPath;

        if (string.IsNullOrWhiteSpace(cfgPath) || !File.Exists(cfgPath))
            return new FixExecutionResult { Success = false, Message = "FanControl configuration file not found." };

        var backupName = $"fancontrol_{DateTime.Now:yyyyMMdd_HHmmss}_{Path.GetFileName(cfgPath)}.bak";
        var backupPath = Path.Combine(_store.BackupsDirectory, backupName);
        File.Copy(cfgPath, backupPath, overwrite: true);

        var root = JsonNode.Parse(File.ReadAllText(cfgPath))?.AsObject();
        if (root == null)
            return new FixExecutionResult { Success = false, Message = "Could not parse FanControl JSON." };

        var changes = CleanFanControlJsonObject(root);
        File.WriteAllText(cfgPath, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));

        var entry = new RollbackEntry
        {
            FixId = fix.Id,
            FixTitle = fix.Title,
            Description = $"Backed up and cleaned FanControl config ({string.Join("; ", changes)}).",
            ActionType = "FileBackup",
            TargetKey = cfgPath,
            BackupFilePath = backupPath,
            PreviousExisted = true,
            PreviousValue = backupPath,
            NewValue = cfgPath
        };
        _store.AddEntry(entry);

        return new FixExecutionResult
        {
            Success = true,
            RequiresRestart = false,
            RollbackEntryId = entry.Id,
            Message = $"Cleaned FanControl config ({string.Join(", ", changes)}). Backup saved to {backupName}."
        };
    }

    public static List<string> CleanFanControlJsonObject(JsonObject root)
    {
        var changes = new List<string>();

        if (root["Sensors"] is JsonObject sensors && sensors["AdlxWrapperSettings"] is JsonObject adlx)
        {
            if (adlx["Enabled"]?.GetValue<bool>() == true)
            {
                adlx["Enabled"] = false;
                changes.Add("Disabled ADLXWrapper");
            }
        }

        var fc = root["FanControl"] as JsonObject ?? root["Main"] as JsonObject;
        if (fc != null)
        {
            var curves = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (fc["FanCurves"] is JsonArray curveArr)
            {
                foreach (var c in curveArr)
                {
                    var name = c?["Name"]?.GetValue<string>();
                    if (!string.IsNullOrWhiteSpace(name)) curves.Add(name);
                }
            }

            if (fc["Controls"] is JsonArray ctrlArr)
            {
                foreach (var ctrl in ctrlArr)
                {
                    if (ctrl is not JsonObject ctrlObj) continue;
                    var enabled = ctrlObj["Enable"]?.GetValue<bool>() == true;
                    var curveName = ctrlObj["SelectedFanCurve"]?["Name"]?.GetValue<string>();
                    if (enabled && !string.IsNullOrWhiteSpace(curveName) && !curves.Contains(curveName))
                    {
                        ctrlObj["Enable"] = false;
                        ctrlObj["SelectedFanCurve"] = null;
                        var nick = ctrlObj["NickName"]?.GetValue<string>() ?? "Fan";
                        changes.Add($"Disabled broken control '{nick}'");
                    }
                }
            }
        }

        if (changes.Count == 0)
            changes.Add("Verified config");
        return changes;
    }
}
