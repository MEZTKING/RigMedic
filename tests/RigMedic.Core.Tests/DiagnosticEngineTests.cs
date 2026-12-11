using System.Text.Json.Nodes;
using RigMedic.Core.Analysis;
using RigMedic.Core.Collectors;
using RigMedic.Core.Export;
using RigMedic.Core.Fixes;
using RigMedic.Core.Models;
using RigMedic.Core.Rules;

namespace RigMedic.Core.Tests;

public sealed class DiagnosticEngineTests
{
    [Fact]
    public void Correlator_LinksGpuTimeoutAndBugcheck133IntoSingleEpisode()
    {
        var now = new DateTime(2026, 12, 11, 20, 27, 29);
        var snapshot = new ScanSnapshot
        {
            ScannedAt = now.AddMinutes(5),
            KernelPowerCrashes =
            [
                new KernelPowerCrashEvent { TimeCreated = now, BugcheckCode = 0x133, Param1 = "0x1" }
            ],
            WerIncidents =
            [
                new WerKernelIncident { CreatedAt = now.AddMinutes(-10), Code = "141", Category = "GPU", PlainEnglish = "GPU timeout" },
                new WerKernelIncident { CreatedAt = now.AddMinutes(-9), Code = "144", Category = "USB", PlainEnglish = "USB timeout" }
            ],
            DumpErrors =
            [
                new VolmgrDumpErrorEvent { TimeCreated = now.AddSeconds(-1), EventId = 161, Message = "Dump failed" }
            ]
        };

        var correlator = new CrashTimelineCorrelator();
        var episodes = correlator.Correlate(snapshot);

        Assert.Single(episodes);
        var ep = episodes[0];
        Assert.Equal("0x133", ep.BugcheckCodeHex);
        Assert.Contains("DPC_WATCHDOG_VIOLATION", ep.LikelyCause);
        Assert.Equal(4, ep.Events.Count);
        Assert.Equal("141", ep.Events[0].Code);
        Assert.Equal("0x133", ep.Events[^1].Code);
    }

    [Fact]
    public void Analyzer_DetectsOrphanedAsusDriversOnMsiBoard()
    {
        var snapshot = new ScanSnapshot
        {
            ScannedAt = new DateTime(2026, 12, 11, 21, 0, 0),
            Motherboard = new MotherboardInfo { Manufacturer = "Micro-Star International Co., Ltd.", Product = "MAG B850 TOMAHAWK MAX WIFI", BiosVersion = "2.A66", BiosReleaseDate = new DateTime(2026, 11, 18) },
            KernelDrivers =
            [
                new KernelDriverInfo { Name = "Asusgio3", State = "Running", StartMode = "System", PathName = @"C:\WINDOWS\system32\drivers\AsIO3.sys" }
            ],
            Services =
            [
                new ServiceInfo { Name = "asComSvc", DisplayName = "ASUS Com Service", Status = "Running", StartMode = "Auto", PathName = @"C:\Program Files (x86)\ASUS\AXSP\atkexComSvc.exe" }
            ]
        };

        var report = new DiagnosticAnalyzer().Analyze(snapshot);

        var finding = Assert.Single(report.Findings, f => f.Id == "orphaned-asus-drivers");
        Assert.Equal(FindingSeverity.Warning, finding.Severity);
        Assert.Contains(finding.Fixes, fx => fx.Id == $"{FixIds.DisableOrphanedService}:asComSvc" && fx.Kind == FixKind.OneClick);
    }

    [Fact]
    public void Analyzer_MarksCleanSystemSubsystemsAsHealthy()
    {
        var now = new DateTime(2026, 12, 11, 21, 0, 0);
        var snapshot = new ScanSnapshot
        {
            ScannedAt = now,
            Cpu = new CpuInfo { Name = "AMD Ryzen 7 9800X3D", Cores = 8 },
            Motherboard = new MotherboardInfo { Manufacturer = "MSI", Product = "MAG B850", BiosVersion = "2.A66", BiosReleaseDate = now.AddMonths(-1) },
            Gpus = [new GpuInfo { Name = "AMD Radeon RX 7900 XTX", DriverVersion = "32.0.32029.2010", IsIntegrated = false }],
            Disks = [new DiskInfo { Model = "Samsung SSD 990 PRO 4TB", HealthStatus = "Healthy", BusType = "NVMe", MediaType = "SSD", SizeGb = 3726 }],
            Volumes = [new VolumeInfo { DriveLetter = "C:", SizeGb = 930, FreeGb = 300, FreePercent = 32.2 }],
            GraphicsPower = new GraphicsPowerConfig { HwSchMode = 1, PcieAspmAcIndex = 0, HiberbootEnabled = 0 }
        };

        var report = new DiagnosticAnalyzer().Analyze(snapshot);

        Assert.Equal(100, report.HealthScore);
        Assert.Contains(report.Findings, f => f.Id == "gpu-healthy" && f.Severity == FindingSeverity.Healthy);
        Assert.Contains(report.Findings, f => f.Id == "storage-healthy" && f.Severity == FindingSeverity.Healthy);
        Assert.Contains(report.Findings, f => f.Id == "whea-healthy" && f.Severity == FindingSeverity.Healthy);
        Assert.Contains(report.Findings, f => f.Id == "bios-up-to-date" && f.Severity == FindingSeverity.Healthy);
    }

    [Fact]
    public void FanControlCleaner_DisablesAdlxAndBrokenControlsWithoutTouchingValidCurves()
    {
        const string sampleJson = """
        {
          "Sensors": {
            "AdlxWrapperSettings": { "Enabled": true },
            "LibreHardwareMonitorSettings": { "GPU": true }
          },
          "FanControl": {
            "Controls": [
              { "NickName": "CPU Fan", "Enable": true, "SelectedFanCurve": { "Name": "CPU" } },
              { "NickName": "DC Bottom Fan", "Enable": true, "SelectedFanCurve": { "Name": "Deleted Curve" } }
            ],
            "FanCurves": [
              { "Name": "CPU" }
            ]
          }
        }
        """;

        var obj = JsonNode.Parse(sampleJson)!.AsObject();
        var changes = SafeFixEngine.CleanFanControlJsonObject(obj);

        Assert.False(obj["Sensors"]!["AdlxWrapperSettings"]!["Enabled"]!.GetValue<bool>());
        Assert.True(obj["FanControl"]!["Controls"]![0]!["Enable"]!.GetValue<bool>());
        Assert.False(obj["FanControl"]!["Controls"]![1]!["Enable"]!.GetValue<bool>());
        Assert.Contains(changes, c => c.Contains("ADLXWrapper"));
        Assert.Contains(changes, c => c.Contains("DC Bottom Fan"));
    }

    [Fact]
    public void ReportComparison_IdentifiesResolvedIssuesAndScoreGain()
    {
        var prev = new DiagnosticReport
        {
            GeneratedAt = DateTime.Now.AddHours(-1),
            HealthScore = 60,
            Findings =
            [
                new DiagnosticFinding { Id = "bios-outdated", Title = "Old BIOS", Severity = FindingSeverity.Warning },
                new DiagnosticFinding { Id = "orphaned-asus-drivers", Title = "Leftover ASUS", Severity = FindingSeverity.Warning }
            ]
        };

        var curr = new DiagnosticReport
        {
            GeneratedAt = DateTime.Now,
            HealthScore = 82,
            Findings =
            [
                new DiagnosticFinding { Id = "orphaned-asus-drivers", Title = "Leftover ASUS", Severity = FindingSeverity.Warning }
            ]
        };

        var diff = DiagnosticAnalyzer.Compare(prev, curr);

        Assert.Equal(22, diff.ScoreDelta);
        Assert.Single(diff.ResolvedIssues, "Old BIOS");
        Assert.Empty(diff.NewIssues);
        Assert.Single(diff.PersistingIssues, "Leftover ASUS");
    }

    [Fact]
    public void RollbackStore_PersistsAndMarksReverted()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "RigMedicTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new RollbackStore(tempDir);
            var entry = new RollbackEntry { FixId = FixIds.DisableHags, FixTitle = "Disable HAGS", PreviousValue = "2", NewValue = "1" };
            store.AddEntry(entry);

            var loaded = store.LoadEntries();
            Assert.Single(loaded);
            Assert.False(loaded[0].IsReverted);

            store.MarkReverted(entry.Id);
            var after = store.LoadEntries();
            Assert.True(after[0].IsReverted);
            Assert.NotNull(after[0].RevertedAt);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ReportExporter_AnonymizesUserProfilePaths()
    {
        var sanitized = ReportExporter.Sanitize(@"C:\Users\Rakib\AppData\Local\Discord\Update.exe", anonymize: true);
        Assert.Equal(@"C:\Users\<User>\AppData\Local\Discord\Update.exe", sanitized);
    }

    [Fact]
    public void WerCodeExtractor_ParsesLiveKernelCodesAccurately()
    {
        Assert.Equal("141", EventLogAndWerCollector.ExtractWerKernelCode("Kernel_141_99f5e9168b4d5227f263be40d81c494a83a538ca_00000000_eca5"));
        Assert.Equal("a1000001", EventLogAndWerCollector.ExtractWerKernelCode("Kernel_a1000001_12345_00000000_abcd"));
        Assert.Equal("144", EventLogAndWerCollector.ExtractWerKernelCode("Kernel_144_670a6549430b0fe0b128aaf4b5dcd560d04e7e_00000000_e3c5"));
    }
}
