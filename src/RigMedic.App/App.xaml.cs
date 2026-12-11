using System.IO;
using System.Windows;
using RigMedic.Core.Analysis;
using RigMedic.Core.Collectors;
using RigMedic.Core.Export;

namespace RigMedic.App;

public partial class App : Application
{
    private async void Application_Startup(object sender, StartupEventArgs e)
    {
        if (e.Args.Any(a => a.Equals("--cli-scan", StringComparison.OrdinalIgnoreCase)))
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var outIdx = Array.FindIndex(e.Args, a => a.Equals("--out", StringComparison.OrdinalIgnoreCase));
                var outPath = (outIdx >= 0 && outIdx + 1 < e.Args.Length) ? e.Args[outIdx + 1] : null;

                var scanner = new SystemScanOrchestrator();
                var analyzer = new DiagnosticAnalyzer();
                var snapshot = await scanner.ScanAsync();
                var report = analyzer.Analyze(snapshot);
                var md = ReportExporter.ExportMarkdown(report, anonymize: true);

                if (!string.IsNullOrWhiteSpace(outPath))
                    File.WriteAllText(outPath, md);
                else
                    Console.WriteLine(md);

                Shutdown(0);
            }
            catch (Exception ex)
            {
                var outIdx = Array.FindIndex(e.Args, a => a.Equals("--out", StringComparison.OrdinalIgnoreCase));
                if (outIdx >= 0 && outIdx + 1 < e.Args.Length)
                    File.WriteAllText(e.Args[outIdx + 1], $"ERROR: {ex}");
                Shutdown(1);
            }
            return;
        }

        var win = new MainWindow();
        MainWindow = win;
        win.Show();
    }
}
