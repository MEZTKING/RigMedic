using System.Text.Json;
using RigMedic.Core.Models;

namespace RigMedic.Core.Fixes;

public sealed class RollbackStore
{
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public string BaseDirectory { get; }
    public string RollbackFilePath => Path.Combine(BaseDirectory, "rollback.json");
    public string BackupsDirectory => Path.Combine(BaseDirectory, "Backups");
    public string ScansDirectory => Path.Combine(BaseDirectory, "Scans");

    public RollbackStore(string? customBaseDir = null)
    {
        BaseDirectory = customBaseDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RigMedic");
        Directory.CreateDirectory(BaseDirectory);
        Directory.CreateDirectory(BackupsDirectory);
        Directory.CreateDirectory(ScansDirectory);
    }

    public List<RollbackEntry> LoadEntries()
    {
        if (!File.Exists(RollbackFilePath)) return [];
        try
        {
            var json = File.ReadAllText(RollbackFilePath);
            return JsonSerializer.Deserialize<List<RollbackEntry>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    public void SaveEntries(List<RollbackEntry> entries)
    {
        var json = JsonSerializer.Serialize(entries, JsonOpts);
        File.WriteAllText(RollbackFilePath, json);
    }

    public void AddEntry(RollbackEntry entry)
    {
        var entries = LoadEntries();
        entries.Insert(0, entry);
        SaveEntries(entries);
    }

    public void MarkReverted(string entryId)
    {
        var entries = LoadEntries();
        var target = entries.FirstOrDefault(e => e.Id == entryId);
        if (target != null)
        {
            target.IsReverted = true;
            target.RevertedAt = DateTime.Now;
            SaveEntries(entries);
        }
    }

    public void SaveScanReport(DiagnosticReport report)
    {
        try
        {
            var path = Path.Combine(ScansDirectory, $"scan_{report.GeneratedAt:yyyyMMdd_HHmmss}.json");
            File.WriteAllText(path, JsonSerializer.Serialize(report, JsonOpts));

            // Keep latest 10 scans
            var files = Directory.GetFiles(ScansDirectory, "scan_*.json")
                .OrderByDescending(f => f)
                .Skip(10)
                .ToList();
            foreach (var old in files)
            {
                try { File.Delete(old); } catch { }
            }
        }
        catch { }
    }

    public DiagnosticReport? LoadPreviousScanReport(DateTime currentScanTime)
    {
        try
        {
            var files = Directory.GetFiles(ScansDirectory, "scan_*.json")
                .OrderByDescending(f => f)
                .ToList();

            foreach (var file in files)
            {
                var report = JsonSerializer.Deserialize<DiagnosticReport>(File.ReadAllText(file));
                if (report != null && Math.Abs((currentScanTime - report.GeneratedAt).TotalSeconds) > 5)
                    return report;
            }
        }
        catch { }
        return null;
    }
}
