namespace RigMedic.Core.Models;

public sealed class ScanSnapshot
{
    public DateTime ScannedAt { get; set; } = DateTime.Now;
    public string MachineName { get; set; } = Environment.MachineName;
    public bool IsAdministrator { get; set; }

    public OsInfo Os { get; set; } = new();
    public CpuInfo Cpu { get; set; } = new();
    public MotherboardInfo Motherboard { get; set; } = new();

    public List<GpuInfo> Gpus { get; set; } = [];
    public List<GpuRegistryEntry> GpuRegistryEntries { get; set; } = [];
    public List<RamModuleInfo> RamModules { get; set; } = [];
    public List<DiskInfo> Disks { get; set; } = [];
    public List<VolumeInfo> Volumes { get; set; } = [];

    public GraphicsPowerConfig GraphicsPower { get; set; } = new();

    public List<KernelDriverInfo> KernelDrivers { get; set; } = [];
    public List<ServiceInfo> Services { get; set; } = [];
    public List<StartupItemInfo> StartupItems { get; set; } = [];

    public List<KernelPowerCrashEvent> KernelPowerCrashes { get; set; } = [];
    public List<WerKernelIncident> WerIncidents { get; set; } = [];
    public List<SystemErrorSummary> TopSystemErrors { get; set; } = [];
    public List<AppCrashSummary> AppCrashes { get; set; } = [];
    public List<StorageErrorEvent> StorageErrors { get; set; } = [];
    public List<WheaErrorEvent> WheaErrors { get; set; } = [];
    public List<ServiceFailureEvent> ServiceFailures { get; set; } = [];
    public List<DateTime> UnexpectedShutdowns { get; set; } = [];
    public List<VolmgrDumpErrorEvent> DumpErrors { get; set; } = [];

    public FanControlStatus FanControl { get; set; } = new();
    public List<string> CollectorWarnings { get; set; } = [];
}

public sealed class OsInfo
{
    public string Caption { get; set; } = "Windows";
    public string Version { get; set; } = "";
    public string BuildNumber { get; set; } = "";
    public DateTime? LastBootTime { get; set; }
    public double TotalRamGb { get; set; }
    public double FreeRamGb { get; set; }
}

public sealed class CpuInfo
{
    public string Name { get; set; } = "Unknown CPU";
    public int Cores { get; set; }
    public int MaxClockMhz { get; set; }
}

public sealed class MotherboardInfo
{
    public string Manufacturer { get; set; } = "Unknown";
    public string Product { get; set; } = "Unknown";
    public string BiosVersion { get; set; } = "Unknown";
    public DateTime? BiosReleaseDate { get; set; }
}

public sealed class GpuInfo
{
    public string Name { get; set; } = "";
    public string DriverVersion { get; set; } = "";
    public DateTime? DriverDate { get; set; }
    public string InfName { get; set; } = "";
    public string Provider { get; set; } = "";
    public bool IsIntegrated { get; set; }
}

public sealed class GpuRegistryEntry
{
    public string SubKeyPath { get; set; } = "";
    public string DriverDesc { get; set; } = "";
    public string DriverVersion { get; set; } = "";
    public string RadeonSoftwareVersion { get; set; } = "";
    public int? EnableUlps { get; set; }
}

public sealed class RamModuleInfo
{
    public string Manufacturer { get; set; } = "";
    public string PartNumber { get; set; } = "";
    public double CapacityGb { get; set; }
    public int SpeedMhz { get; set; }
    public int ConfiguredSpeedMhz { get; set; }
    public string Slot { get; set; } = "";
}

public sealed class DiskInfo
{
    public string Model { get; set; } = "";
    public string MediaType { get; set; } = "";
    public string BusType { get; set; } = "";
    public string HealthStatus { get; set; } = "Unknown";
    public string OperationalStatus { get; set; } = "";
    public string FirmwareVersion { get; set; } = "";
    public double SizeGb { get; set; }
    public int? TemperatureC { get; set; }
    public int? WearPercent { get; set; }
    public long? ReadErrors { get; set; }
    public long? WriteErrors { get; set; }
}

public sealed class VolumeInfo
{
    public string DriveLetter { get; set; } = "";
    public string Label { get; set; } = "";
    public double SizeGb { get; set; }
    public double FreeGb { get; set; }
    public double FreePercent { get; set; }
}

public sealed class GraphicsPowerConfig
{
    public int? HwSchMode { get; set; }
    public int? TdrDelay { get; set; }
    public int? OverlayTestMode { get; set; }
    public int? HiberbootEnabled { get; set; }
    public string ActivePowerPlanName { get; set; } = "Unknown";
    public string ActivePowerPlanGuid { get; set; } = "";
    public int? PcieAspmAcIndex { get; set; }
    public int? PcieAspmDcIndex { get; set; }
    public int? CrashDumpEnabled { get; set; }
    public int PageFileAllocatedMb { get; set; }
    public bool IsPageFileAutoManaged { get; set; }
}

public sealed class KernelDriverInfo
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string State { get; set; } = "";
    public string StartMode { get; set; } = "";
    public string PathName { get; set; } = "";
}

public sealed class ServiceInfo
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public string Status { get; set; } = "";
    public string StartMode { get; set; } = "";
    public string PathName { get; set; } = "";
}

public sealed class StartupItemInfo
{
    public string Name { get; set; } = "";
    public string Command { get; set; } = "";
    public string Location { get; set; } = "";
}

public sealed class KernelPowerCrashEvent
{
    public DateTime TimeCreated { get; set; }
    public ulong BugcheckCode { get; set; }
    public string Param1 { get; set; } = "0x0";
    public string Param2 { get; set; } = "0x0";
    public string Param3 { get; set; } = "0x0";
    public string Param4 { get; set; } = "0x0";
    public ulong PowerButtonTimestamp { get; set; }
}

public sealed class WerKernelIncident
{
    public DateTime CreatedAt { get; set; }
    public string FolderName { get; set; } = "";
    public string Code { get; set; } = "";
    public string Category { get; set; } = "";
    public string PlainEnglish { get; set; } = "";
}

public sealed class SystemErrorSummary
{
    public string ProviderName { get; set; } = "";
    public int EventId { get; set; }
    public string Level { get; set; } = "";
    public int Count { get; set; }
    public DateTime LatestTime { get; set; }
    public string SampleMessage { get; set; } = "";
}

public sealed class AppCrashSummary
{
    public string ProcessName { get; set; } = "";
    public string FaultModule { get; set; } = "";
    public string ExceptionCode { get; set; } = "";
    public int EventId { get; set; }
    public int Count { get; set; }
    public DateTime LatestTime { get; set; }
    public string SampleMessage { get; set; } = "";
    public bool OccurredSinceLastBoot { get; set; }
}

public sealed class StorageErrorEvent
{
    public DateTime TimeCreated { get; set; }
    public string ProviderName { get; set; } = "";
    public int EventId { get; set; }
    public string Message { get; set; } = "";
}

public sealed class WheaErrorEvent
{
    public DateTime TimeCreated { get; set; }
    public int EventId { get; set; }
    public string Message { get; set; } = "";
}

public sealed class ServiceFailureEvent
{
    public DateTime TimeCreated { get; set; }
    public int EventId { get; set; }
    public string ServiceName { get; set; } = "";
    public string Message { get; set; } = "";
    public bool OccurredSinceLastBoot { get; set; }
}

public sealed class VolmgrDumpErrorEvent
{
    public DateTime TimeCreated { get; set; }
    public int EventId { get; set; }
    public string Message { get; set; } = "";
}

public sealed class FanControlStatus
{
    public bool IsInstalled { get; set; }
    public string InstallDirectory { get; set; } = "";
    public string ActiveConfigPath { get; set; } = "";
    public string ActiveConfigName { get; set; } = "";
    public bool AdlxWrapperEnabled { get; set; }
    public bool LhmGpuEnabled { get; set; }
    public string ServiceStatus { get; set; } = "";
    public bool ServiceFailedSinceBoot { get; set; }
    public List<string> MissingCurveControls { get; set; } = [];
    public List<string> MissingAdlxSensorCurves { get; set; } = [];
}
