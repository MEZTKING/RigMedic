using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using RigMedic.Core.Models;

namespace RigMedic.Core.Export;

public static partial class ReportExporter
{
    public static string ExportMarkdown(DiagnosticReport report, bool anonymize = true)
    {
        var sb = new StringBuilder();
        var s = report.Snapshot;

        sb.AppendLine("# RigMedic PC Diagnostic Report");
        sb.AppendLine($"- **Generated:** {report.GeneratedAt:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"- **Health Score:** {report.HealthScore}/100 — {report.VerdictTitle}");
        sb.AppendLine($"- **OS:** {s.Os.Caption} (Build {s.Os.BuildNumber})");
        sb.AppendLine($"- **CPU:** {s.Cpu.Name}");
        sb.AppendLine($"- **Motherboard:** {s.Motherboard.Manufacturer} {s.Motherboard.Product} (BIOS {s.Motherboard.BiosVersion}, {s.Motherboard.BiosReleaseDate?.ToString("yyyy-MM-dd") ?? "Unknown"})");
        sb.AppendLine($"- **GPUs:** {string.Join(" + ", s.Gpus.Select(g => $"{g.Name} ({g.DriverVersion})"))}");
        sb.AppendLine($"- **RAM:** {s.Os.TotalRamGb:0.0} GB ({string.Join(", ", s.RamModules.Select(m => $"{m.CapacityGb:0}GB@{m.ConfiguredSpeedMhz}MT/s"))})");
        sb.AppendLine();

        sb.AppendLine("## Findings");
        foreach (var f in report.Findings)
        {
            var icon = f.Severity switch
            {
                FindingSeverity.Critical => "[CRITICAL]",
                FindingSeverity.Warning => "[WARNING]",
                FindingSeverity.Info => "[INFO]",
                _ => "[HEALTHY]"
            };
            sb.AppendLine($"### {icon} {f.Title}");
            sb.AppendLine(Sanitize(f.Summary, anonymize));
            sb.AppendLine();
            sb.AppendLine($"> **Why it matters:** {Sanitize(f.PlainEnglishWhy, anonymize)}");
            if (f.TechnicalEvidence.Count > 0)
            {
                sb.AppendLine();
                foreach (var ev in f.TechnicalEvidence)
                    sb.AppendLine($"- `{Sanitize(ev, anonymize)}`");
            }
            sb.AppendLine();
        }

        if (report.CrashEpisodes.Count > 0)
        {
            sb.AppendLine("## Crash & Hang Timeline");
            foreach (var ep in report.CrashEpisodes.Take(10))
            {
                sb.AppendLine($"### {ep.CrashTime:yyyy-MM-dd HH:mm} — {ep.Title} ({ep.Outcome})");
                sb.AppendLine($"- **Likely cause:** {ep.LikelyCause}");
                foreach (var ev in ep.Events)
                    sb.AppendLine($"  - `{ev.Timestamp:HH:mm:ss}` [{ev.Code}] {Sanitize(ev.PlainEnglish, anonymize)}");
                sb.AppendLine();
            }
        }

        return sb.ToString();
    }

    public static string ExportHtml(DiagnosticReport report, bool anonymize = true)
    {
        var s = report.Snapshot;
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>RigMedic Report</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("body{font-family:'Segoe UI',system-ui,sans-serif;background:#0f172a;color:#e2e8f0;max-width:960px;margin:2rem auto;padding:0 1.5rem;line-height:1.5}");
        sb.AppendLine(".hero{background:#1e293b;border:1px solid #334155;border-radius:14px;padding:1.5rem;margin-bottom:1.5rem}");
        sb.AppendLine(".card{background:#1e293b;border-left:5px solid #64748b;border-radius:10px;padding:1rem 1.25rem;margin-bottom:1rem}");
        sb.AppendLine(".Critical{border-left-color:#ef4444}.Warning{border-left-color:#f59e0b}.Info{border-left-color:#38bdf8}.Healthy{border-left-color:#22c55e}");
        sb.AppendLine(".badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:.75rem;font-weight:700;margin-right:8px}");
        sb.AppendLine(".b-Critical{background:#7f1d1d;color:#fecaca}.b-Warning{background:#78350f;color:#fde68a}.b-Info{background:#0c4a6e;color:#bae6fd}.b-Healthy{background:#14532d;color:#bbf7d0}");
        sb.AppendLine("code{background:#0b1220;padding:2px 6px;border-radius:4px;font-size:.85rem;color:#cbd5e1}");
        sb.AppendLine("ul{margin:.5rem 0 0 1.2rem}");
        sb.AppendLine("</style></head><body>");

        sb.AppendLine("<div class='hero'>");
        sb.AppendLine($"<h1>RigMedic Diagnostic Report — {report.HealthScore}/100</h1>");
        sb.AppendLine($"<p><strong>{E(report.VerdictTitle)}</strong> — {E(report.VerdictSubtitle)}</p>");
        sb.AppendLine($"<p style='color:#94a3b8;font-size:.9rem'>{E(s.Cpu.Name)} | {E(s.Motherboard.Product)} (BIOS {E(s.Motherboard.BiosVersion)}) | {E(string.Join(" + ", s.Gpus.Select(g => g.Name)))} | Scanned {report.GeneratedAt:yyyy-MM-dd HH:mm}</p>");
        sb.AppendLine("</div>");

        sb.AppendLine("<h2>Diagnostic Findings</h2>");
        foreach (var f in report.Findings)
        {
            sb.AppendLine($"<div class='card {f.Severity}'>");
            sb.AppendLine($"<div><span class='badge b-{f.Severity}'>{f.Severity}</span><strong>{E(f.Title)}</strong></div>");
            sb.AppendLine($"<p>{E(Sanitize(f.Summary, anonymize))}</p>");
            sb.AppendLine($"<p style='color:#94a3b8'>{E(Sanitize(f.PlainEnglishWhy, anonymize))}</p>");
            if (f.TechnicalEvidence.Count > 0)
            {
                sb.AppendLine("<ul>");
                foreach (var ev in f.TechnicalEvidence)
                    sb.AppendLine($"<li><code>{E(Sanitize(ev, anonymize))}</code></li>");
                sb.AppendLine("</ul>");
            }
            sb.AppendLine("</div>");
        }

        if (report.CrashEpisodes.Count > 0)
        {
            sb.AppendLine("<h2>Crash &amp; Hang Timeline</h2>");
            foreach (var ep in report.CrashEpisodes.Take(10))
            {
                sb.AppendLine("<div class='card Warning'>");
                sb.AppendLine($"<div><strong>{ep.CrashTime:yyyy-MM-dd HH:mm} — {E(ep.Title)}</strong> ({E(ep.Outcome)})</div>");
                sb.AppendLine($"<p>{E(ep.LikelyCause)}</p><ul>");
                foreach (var ev in ep.Events)
                    sb.AppendLine($"<li><code>{ev.Timestamp:HH:mm:ss}</code> <strong>[{E(ev.Code)}]</strong> {E(Sanitize(ev.PlainEnglish, anonymize))}</li>");
                sb.AppendLine("</ul></div>");
            }
        }

        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    public static string Sanitize(string input, bool anonymize)
    {
        if (!anonymize || string.IsNullOrEmpty(input)) return input;
        return UserPathRegex().Replace(input, @"C:\Users\<User>");
    }

    private static string E(string s) => WebUtility.HtmlEncode(s);

    [GeneratedRegex(@"C:\\Users\\[^\\\/\s]+", RegexOptions.IgnoreCase)]
    private static partial Regex UserPathRegex();
}
