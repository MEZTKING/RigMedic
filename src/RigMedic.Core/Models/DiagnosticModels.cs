namespace RigMedic.Core.Models;

public enum FindingSeverity
{
    Critical = 0,
    Warning = 1,
    Info = 2,
    Healthy = 3
}

public enum FixKind
{
    OneClick,
    Guided
}

public sealed class FixActionDescriptor
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Description { get; set; } = "";
    public FixKind Kind { get; set; } = FixKind.OneClick;
    public bool RequiresAdmin { get; set; } = true;
    public bool RequiresRestart { get; set; }
    public string TargetParameter { get; set; } = "";
    public string RiskNote { get; set; } = "Reversible via History & Undo.";
    public List<string> GuidedSteps { get; set; } = [];
    public string? ExternalUrl { get; set; }
}

public sealed class DiagnosticFinding
{
    public string Id { get; set; } = "";
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public FindingSeverity Severity { get; set; }
    public string Summary { get; set; } = "";
    public string PlainEnglishWhy { get; set; } = "";
    public List<string> TechnicalEvidence { get; set; } = [];
    public List<FixActionDescriptor> Fixes { get; set; } = [];
    public string AffectedComponent { get; set; } = "";
}

public sealed class CrashTimelineEvent
{
    public DateTime Timestamp { get; set; }
    public string Category { get; set; } = "";
    public string Code { get; set; } = "";
    public string PlainEnglish { get; set; } = "";
    public string RawSource { get; set; } = "";
    public bool IsPrimaryTrigger { get; set; }
}

public sealed class CrashEpisode
{
    public string Id { get; set; } = "";
    public DateTime CrashTime { get; set; }
    public string Title { get; set; } = "";
    public string Outcome { get; set; } = "";
    public string BugcheckCodeHex { get; set; } = "0x0";
    public string LikelyCause { get; set; } = "";
    public List<CrashTimelineEvent> Events { get; set; } = [];
}

public sealed class DiagnosticReport
{
    public DateTime GeneratedAt { get; set; } = DateTime.Now;
    public ScanSnapshot Snapshot { get; set; } = new();
    public List<DiagnosticFinding> Findings { get; set; } = [];
    public List<CrashEpisode> CrashEpisodes { get; set; } = [];
    public int HealthScore { get; set; } = 100;
    public string VerdictTitle { get; set; } = "";
    public string VerdictSubtitle { get; set; } = "";
}

public sealed class ScanDiffSummary
{
    public DateTime PreviousScanTime { get; set; }
    public DateTime CurrentScanTime { get; set; }
    public int PreviousScore { get; set; }
    public int CurrentScore { get; set; }
    public int ScoreDelta => CurrentScore - PreviousScore;
    public List<string> ResolvedIssues { get; set; } = [];
    public List<string> NewIssues { get; set; } = [];
    public List<string> PersistingIssues { get; set; } = [];
}
