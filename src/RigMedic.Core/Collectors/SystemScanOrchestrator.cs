using RigMedic.Core.Models;

namespace RigMedic.Core.Collectors;

public sealed class SystemScanOrchestrator
{
    private readonly HardwareCollector _hardware = new();
    private readonly RegistryAndPowerCollector _regPower = new();
    private readonly EventLogAndWerCollector _events = new();
    private readonly FanControlCollector _fanControl = new();

    public Task<ScanSnapshot> ScanAsync(
        IProgress<(int Percent, string Status)>? progress = null,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var snapshot = new ScanSnapshot { ScannedAt = DateTime.Now };

            progress?.Report((10, "Inspecting hardware, BIOS, GPUs, disks, and drivers..."));
            _hardware.Collect(snapshot, ct);

            progress?.Report((35, "Checking Windows graphics, power plan, and crash dump settings..."));
            _regPower.Collect(snapshot, ct);

            progress?.Report((55, "Analyzing Windows Event Logs & WER crash/hang reports..."));
            _events.Collect(snapshot, lookbackDays: 60, ct);

            progress?.Report((85, "Checking fan/monitoring configs & correlating crash timelines..."));
            _fanControl.Collect(snapshot);

            progress?.Report((100, "Scan data collected."));
            return snapshot;
        }, ct);
    }
}
