namespace RigMedic.Core.Models;

public sealed class RollbackEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public DateTime AppliedAt { get; set; } = DateTime.Now;
    public string FixId { get; set; } = "";
    public string FixTitle { get; set; } = "";
    public string Description { get; set; } = "";
    public string ActionType { get; set; } = ""; // RegistryDword, PowerCfgAspm, ServiceStartMode, FileBackup
    public string TargetKey { get; set; } = "";
    public string TargetValueName { get; set; } = "";
    public string? PreviousValue { get; set; }
    public bool PreviousExisted { get; set; }
    public string? NewValue { get; set; }
    public string? BackupFilePath { get; set; }
    public bool IsReverted { get; set; }
    public DateTime? RevertedAt { get; set; }
}

public sealed class FixExecutionResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = "";
    public bool RequiresRestart { get; set; }
    public bool RequiresElevation { get; set; }
    public string? RollbackEntryId { get; set; }
}
