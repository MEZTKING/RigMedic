using System.Management;
using System.Security.Principal;
using RigMedic.Core.Models;

namespace RigMedic.Core.Collectors;

public sealed class HardwareCollector
{
    public void Collect(ScanSnapshot snapshot, CancellationToken ct = default)
    {
        snapshot.IsAdministrator = CheckIsAdmin();

        CollectOs(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectCpuAndBoard(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectGpus(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectRam(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectVolumesAndDisks(snapshot);
        ct.ThrowIfCancellationRequested();
        CollectDriversServicesStartup(snapshot);
    }

    public static bool CheckIsAdmin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static void CollectOs(ScanSnapshot snapshot)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Caption, Version, BuildNumber, LastBootUpTime, TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem");
            foreach (ManagementObject obj in searcher.Get())
            {
                snapshot.Os.Caption = obj["Caption"]?.ToString()?.Trim() ?? "Windows";
                snapshot.Os.Version = obj["Version"]?.ToString() ?? "";
                snapshot.Os.BuildNumber = obj["BuildNumber"]?.ToString() ?? "";
                var bootRaw = obj["LastBootUpTime"]?.ToString();
                if (!string.IsNullOrEmpty(bootRaw))
                {
                    snapshot.Os.LastBootTime = ManagementDateTimeConverter.ToDateTime(bootRaw);
                }

                if (ulong.TryParse(obj["TotalVisibleMemorySize"]?.ToString(), out var totalKb))
                    snapshot.Os.TotalRamGb = Math.Round(totalKb / (1024.0 * 1024.0), 2);
                if (ulong.TryParse(obj["FreePhysicalMemory"]?.ToString(), out var freeKb))
                    snapshot.Os.FreeRamGb = Math.Round(freeKb / (1024.0 * 1024.0), 2);
                break;
            }
        }
        catch (Exception ex)
        {
            snapshot.CollectorWarnings.Add($"OS info warning: {ex.Message}");
        }

        try
        {
            using var cs = new ManagementObjectSearcher("SELECT AutomaticManagedPagefile FROM Win32_ComputerSystem");
            foreach (ManagementObject obj in cs.Get())
            {
                snapshot.GraphicsPower.IsPageFileAutoManaged = obj["AutomaticManagedPagefile"] is true;
                break;
            }

            using var pf = new ManagementObjectSearcher("SELECT AllocatedBaseSize FROM Win32_PageFileUsage");
            int totalMb = 0;
            foreach (ManagementObject obj in pf.Get())
            {
                if (int.TryParse(obj["AllocatedBaseSize"]?.ToString(), out var mb))
                    totalMb += mb;
            }
            snapshot.GraphicsPower.PageFileAllocatedMb = totalMb;
        }
        catch { /* non-fatal */ }
    }

    private static void CollectCpuAndBoard(ScanSnapshot snapshot)
    {
        try
        {
            using var cpu = new ManagementObjectSearcher("SELECT Name, NumberOfCores, MaxClockSpeed FROM Win32_Processor");
            foreach (ManagementObject obj in cpu.Get())
            {
                snapshot.Cpu.Name = obj["Name"]?.ToString()?.Trim() ?? "Unknown CPU";
                if (int.TryParse(obj["NumberOfCores"]?.ToString(), out var cores))
                    snapshot.Cpu.Cores = cores;
                if (int.TryParse(obj["MaxClockSpeed"]?.ToString(), out var mhz))
                    snapshot.Cpu.MaxClockMhz = mhz;
                break;
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"CPU warning: {ex.Message}"); }

        try
        {
            using var board = new ManagementObjectSearcher("SELECT Manufacturer, Product FROM Win32_BaseBoard");
            foreach (ManagementObject obj in board.Get())
            {
                snapshot.Motherboard.Manufacturer = obj["Manufacturer"]?.ToString()?.Trim() ?? "Unknown";
                snapshot.Motherboard.Product = obj["Product"]?.ToString()?.Trim() ?? "Unknown";
                break;
            }

            using var bios = new ManagementObjectSearcher("SELECT SMBIOSBIOSVersion, ReleaseDate FROM Win32_BIOS");
            foreach (ManagementObject obj in bios.Get())
            {
                snapshot.Motherboard.BiosVersion = obj["SMBIOSBIOSVersion"]?.ToString()?.Trim() ?? "Unknown";
                var relRaw = obj["ReleaseDate"]?.ToString();
                if (!string.IsNullOrEmpty(relRaw))
                    snapshot.Motherboard.BiosReleaseDate = ManagementDateTimeConverter.ToDateTime(relRaw);
                break;
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"Board/BIOS warning: {ex.Message}"); }
    }

    private static void CollectGpus(ScanSnapshot snapshot)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT DeviceName, DriverVersion, DriverDate, InfName, DriverProviderName FROM Win32_PnPSignedDriver WHERE DeviceClass = 'DISPLAY'");
            foreach (ManagementObject obj in searcher.Get())
            {
                var name = obj["DeviceName"]?.ToString()?.Trim() ?? "";
                if (string.IsNullOrEmpty(name)) continue;

                DateTime? date = null;
                var rawDate = obj["DriverDate"]?.ToString();
                if (!string.IsNullOrEmpty(rawDate))
                {
                    try { date = ManagementDateTimeConverter.ToDateTime(rawDate); } catch { }
                }

                snapshot.Gpus.Add(new GpuInfo
                {
                    Name = name,
                    DriverVersion = obj["DriverVersion"]?.ToString() ?? "",
                    DriverDate = date,
                    InfName = obj["InfName"]?.ToString() ?? "",
                    Provider = obj["DriverProviderName"]?.ToString() ?? "",
                    IsIntegrated = IsLikelyIntegratedGpu(name)
                });
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"GPU warning: {ex.Message}"); }
    }

    private static bool IsLikelyIntegratedGpu(string name)
    {
        var n = name.ToLowerInvariant();
        if (n.Contains("rx ") || n.Contains("rtx ") || n.Contains("gtx ") || n.Contains("arc a") || n.Contains("arc b") || n.Contains("radeon pro") || n.Contains("quadro"))
            return false;
        return n.Contains("radeon(tm) graphics")
            || n.Contains("uhd graphics")
            || n.Contains("iris")
            || n.Contains("hd graphics")
            || n.Contains("microsoft basic");
    }

    private static void CollectRam(ScanSnapshot snapshot)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT Manufacturer, PartNumber, Capacity, Speed, ConfiguredClockSpeed, DeviceLocator FROM Win32_PhysicalMemory");
            foreach (ManagementObject obj in searcher.Get())
            {
                ulong.TryParse(obj["Capacity"]?.ToString(), out var capBytes);
                int.TryParse(obj["Speed"]?.ToString(), out var speed);
                int.TryParse(obj["ConfiguredClockSpeed"]?.ToString(), out var cfgSpeed);

                snapshot.RamModules.Add(new RamModuleInfo
                {
                    Manufacturer = obj["Manufacturer"]?.ToString()?.Trim() ?? "",
                    PartNumber = obj["PartNumber"]?.ToString()?.Trim() ?? "",
                    CapacityGb = Math.Round(capBytes / (1024.0 * 1024.0 * 1024.0), 1),
                    SpeedMhz = speed,
                    ConfiguredSpeedMhz = cfgSpeed > 0 ? cfgSpeed : speed,
                    Slot = obj["DeviceLocator"]?.ToString()?.Trim() ?? ""
                });
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"RAM warning: {ex.Message}"); }
    }

    private static void CollectVolumesAndDisks(ScanSnapshot snapshot)
    {
        try
        {
            using var vol = new ManagementObjectSearcher("SELECT DeviceID, VolumeName, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3");
            foreach (ManagementObject obj in vol.Get())
            {
                ulong.TryParse(obj["Size"]?.ToString(), out var size);
                ulong.TryParse(obj["FreeSpace"]?.ToString(), out var free);
                if (size == 0) continue;

                snapshot.Volumes.Add(new VolumeInfo
                {
                    DriveLetter = obj["DeviceID"]?.ToString() ?? "",
                    Label = obj["VolumeName"]?.ToString() ?? "",
                    SizeGb = Math.Round(size / (1024.0 * 1024.0 * 1024.0), 1),
                    FreeGb = Math.Round(free / (1024.0 * 1024.0 * 1024.0), 1),
                    FreePercent = Math.Round(100.0 * free / size, 1)
                });
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"Volumes warning: {ex.Message}"); }

        try
        {
            var scope = new ManagementScope(@"\\.\root\Microsoft\Windows\Storage");
            scope.Connect();
            using var pd = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT FriendlyName, MediaType, BusType, HealthStatus, FirmwareVersion, Size, DeviceId FROM MSFT_PhysicalDisk"));
            foreach (ManagementObject obj in pd.Get())
            {
                ulong.TryParse(obj["Size"]?.ToString(), out var size);
                var disk = new DiskInfo
                {
                    Model = obj["FriendlyName"]?.ToString()?.Trim() ?? "Disk",
                    MediaType = MapMediaType(obj["MediaType"]),
                    BusType = MapBusType(obj["BusType"]),
                    HealthStatus = MapHealthStatus(obj["HealthStatus"]),
                    FirmwareVersion = obj["FirmwareVersion"]?.ToString()?.Trim() ?? "",
                    SizeGb = Math.Round(size / (1024.0 * 1024.0 * 1024.0), 1)
                };

                try
                {
                    foreach (ManagementObject rel in obj.GetRelated("MSFT_StorageReliabilityCounter"))
                    {
                        if (int.TryParse(rel["Temperature"]?.ToString(), out var t) && t > 0) disk.TemperatureC = t;
                        if (int.TryParse(rel["Wear"]?.ToString(), out var w)) disk.WearPercent = w;
                        if (long.TryParse(rel["ReadErrorsTotal"]?.ToString(), out var re)) disk.ReadErrors = re;
                        if (long.TryParse(rel["WriteErrorsTotal"]?.ToString(), out var we)) disk.WriteErrors = we;
                        break;
                    }
                }
                catch { /* reliability counters may require admin */ }

                snapshot.Disks.Add(disk);
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"PhysicalDisk warning: {ex.Message}"); }
    }

    private static void CollectDriversServicesStartup(ScanSnapshot snapshot)
    {
        try
        {
            using var drv = new ManagementObjectSearcher("SELECT Name, DisplayName, State, StartMode, PathName FROM Win32_SystemDriver WHERE State = 'Running'");
            foreach (ManagementObject obj in drv.Get())
            {
                snapshot.KernelDrivers.Add(new KernelDriverInfo
                {
                    Name = obj["Name"]?.ToString() ?? "",
                    DisplayName = obj["DisplayName"]?.ToString() ?? "",
                    State = obj["State"]?.ToString() ?? "",
                    StartMode = obj["StartMode"]?.ToString() ?? "",
                    PathName = obj["PathName"]?.ToString() ?? ""
                });
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"KernelDrivers warning: {ex.Message}"); }

        try
        {
            using var svc = new ManagementObjectSearcher("SELECT Name, DisplayName, State, StartMode, PathName FROM Win32_Service");
            foreach (ManagementObject obj in svc.Get())
            {
                snapshot.Services.Add(new ServiceInfo
                {
                    Name = obj["Name"]?.ToString() ?? "",
                    DisplayName = obj["DisplayName"]?.ToString() ?? "",
                    Status = obj["State"]?.ToString() ?? "",
                    StartMode = obj["StartMode"]?.ToString() ?? "",
                    PathName = obj["PathName"]?.ToString() ?? ""
                });
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"Services warning: {ex.Message}"); }

        try
        {
            using var su = new ManagementObjectSearcher("SELECT Name, Command, Location FROM Win32_StartupCommand");
            foreach (ManagementObject obj in su.Get())
            {
                snapshot.StartupItems.Add(new StartupItemInfo
                {
                    Name = obj["Name"]?.ToString() ?? "",
                    Command = obj["Command"]?.ToString() ?? "",
                    Location = obj["Location"]?.ToString() ?? ""
                });
            }
        }
        catch (Exception ex) { snapshot.CollectorWarnings.Add($"Startup warning: {ex.Message}"); }
    }

    private static string MapMediaType(object? val) => val?.ToString() switch
    {
        "3" => "HDD",
        "4" => "SSD",
        "5" => "SCM",
        _ => "Unknown"
    };

    private static string MapBusType(object? val) => val?.ToString() switch
    {
        "17" => "NVMe",
        "11" => "SATA",
        "7" => "USB",
        "8" => "RAID",
        _ => val?.ToString() ?? "Unknown"
    };

    private static string MapHealthStatus(object? val) => val?.ToString() switch
    {
        "0" => "Healthy",
        "1" => "Warning",
        "2" => "Unhealthy",
        _ => "Unknown"
    };
}
