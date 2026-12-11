using RigMedic.Core.Models;
using RigMedic.Core.Rules;

namespace RigMedic.Core.Analysis;

public sealed class DiagnosticAnalyzer
{
    private readonly List<IDiagnosticRule> _rules;
    private readonly CrashTimelineCorrelator _correlator = new();

    public DiagnosticAnalyzer()
    {
        _rules =
        [
            new GpuTimeoutAndBlackScreenRule(),
            new GpuDriverHygieneRule(),
            new OrphanedAndCompetingDriversRule(),
            new CrashingAppsAndServicesRule(),
            new GraphicsAndPowerTriggersRule(),
            new BiosAndUsbStabilityRule(),
            new StorageHealthAndSpaceRule(),
            new WheaAndMemoryRule(),
            new FanControlConfigRule(),
            new StartupOverlayContentionRule()
        ];
    }

    public DiagnosticReport Analyze(ScanSnapshot snapshot)
    {
        var findings = _rules
            .SelectMany(r => r.Evaluate(snapshot))
            .OrderBy(f => f.Severity)
            .ThenBy(f => f.Category)
            .ToList();

        var episodes = _correlator.Correlate(snapshot);

        int score = 100;
        int criticalCount = findings.Count(f => f.Severity == FindingSeverity.Critical);
        int warningCount = findings.Count(f => f.Severity == FindingSeverity.Warning);
        int infoCount = findings.Count(f => f.Severity == FindingSeverity.Info);
        int healthyCount = findings.Count(f => f.Severity == FindingSeverity.Healthy);

        score -= criticalCount * 22;
        score -= warningCount * 9;
        score -= Math.Min(infoCount * 2, 10);
        score = Math.Clamp(score, 10, 100);

        string verdictTitle;
        string verdictSubtitle;

        if (criticalCount > 0)
        {
            verdictTitle = criticalCount == 1
                ? "1 Likely Root Cause Found"
                : $"{criticalCount} Likely Root Causes Found";
            verdictSubtitle = $"{warningCount} warning(s) • {healthyCount} major subsystem(s) confirmed healthy — review the top fix cards below.";
        }
        else if (warningCount > 0)
        {
            verdictTitle = $"{warningCount} Stability Warning(s) Found";
            verdictSubtitle = $"No critical failures right now • {healthyCount} major subsystem(s) confirmed healthy.";
        }
        else
        {
            verdictTitle = "Your PC Looks Healthy!";
            verdictSubtitle = $"No critical crashes or warnings detected • {healthyCount} subsystem(s) verified clean.";
        }

        return new DiagnosticReport
        {
            GeneratedAt = DateTime.Now,
            Snapshot = snapshot,
            Findings = findings,
            CrashEpisodes = episodes,
            HealthScore = score,
            VerdictTitle = verdictTitle,
            VerdictSubtitle = verdictSubtitle
        };
    }

    public static ScanDiffSummary Compare(DiagnosticReport previous, DiagnosticReport current)
    {
        var prevIssues = previous.Findings
            .Where(f => f.Severity is FindingSeverity.Critical or FindingSeverity.Warning)
            .ToDictionary(f => f.Id, f => f.Title, StringComparer.OrdinalIgnoreCase);

        var currIssues = current.Findings
            .Where(f => f.Severity is FindingSeverity.Critical or FindingSeverity.Warning)
            .ToDictionary(f => f.Id, f => f.Title, StringComparer.OrdinalIgnoreCase);

        return new ScanDiffSummary
        {
            PreviousScanTime = previous.GeneratedAt,
            CurrentScanTime = current.GeneratedAt,
            PreviousScore = previous.HealthScore,
            CurrentScore = current.HealthScore,
            ResolvedIssues = prevIssues.Where(kv => !currIssues.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            NewIssues = currIssues.Where(kv => !prevIssues.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(),
            PersistingIssues = currIssues.Where(kv => prevIssues.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList()
        };
    }
}
