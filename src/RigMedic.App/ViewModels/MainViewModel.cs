using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using RigMedic.Core.Analysis;
using RigMedic.Core.Collectors;
using RigMedic.Core.Export;
using RigMedic.Core.Fixes;
using RigMedic.Core.Models;

namespace RigMedic.App.ViewModels;

public sealed class RelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public RelayCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute;
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged
    {
        add => CommandManager.RequerySuggested += value;
        remove => CommandManager.RequerySuggested -= value;
    }

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;
    public void Execute(object? parameter) => _execute(parameter);
}

public sealed class FindingViewModel
{
    public DiagnosticFinding Model { get; }

    public FindingViewModel(DiagnosticFinding model)
    {
        Model = model;
    }

    public string Title => Model.Title;
    public string Category => Model.Category;
    public string Summary => Model.Summary;
    public string PlainEnglishWhy => Model.PlainEnglishWhy;
    public string AffectedComponent => Model.AffectedComponent;
    public FindingSeverity Severity => Model.Severity;
    public string SeverityLabel => Model.Severity.ToString().ToUpperInvariant();
    public List<string> TechnicalEvidence => Model.TechnicalEvidence;
    public bool HasEvidence => Model.TechnicalEvidence.Count > 0;
    public List<FixActionDescriptor> Fixes => Model.Fixes;
    public bool HasFixes => Model.Fixes.Count > 0;

    public Brush AccentBrush => Model.Severity switch
    {
        FindingSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44)),
        FindingSeverity.Warning => new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)),
        FindingSeverity.Info => new SolidColorBrush(Color.FromRgb(0x38, 0xBD, 0xF8)),
        _ => new SolidColorBrush(Color.FromRgb(0x22, 0xC5, 0x5E))
    };

    public Brush BadgeBackgroundBrush => Model.Severity switch
    {
        FindingSeverity.Critical => new SolidColorBrush(Color.FromRgb(0x45, 0x0A, 0x0A)),
        FindingSeverity.Warning => new SolidColorBrush(Color.FromRgb(0x45, 0x1A, 0x03)),
        FindingSeverity.Info => new SolidColorBrush(Color.FromRgb(0x08, 0x2F, 0x49)),
        _ => new SolidColorBrush(Color.FromRgb(0x05, 0x2E, 0x16))
    };
}

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly SystemScanOrchestrator _scanner = new();
    private readonly DiagnosticAnalyzer _analyzer = new();
    private readonly RollbackStore _rollbackStore = new();
    private readonly SafeFixEngine _fixEngine;

    private DiagnosticReport? _currentReport;
    private bool _isScanning;
    private int _scanProgress;
    private string _scanStatus = "Ready to scan your PC (read-only — makes zero changes).";
    private string _selectedFilter = "All";
    private string _bannerMessage = "";
    private bool _hasBanner;
    private string _diffBannerText = "";
    private bool _hasDiffBanner;

    public MainViewModel()
    {
        _fixEngine = new SafeFixEngine(_rollbackStore);

        ScanCommand = new RelayCommand(async _ => await RunScanAsync(), _ => !IsScanning);
        FilterCommand = new RelayCommand(p => { SelectedFilter = p?.ToString() ?? "All"; RefreshFilteredFindings(); });
        ApplyFixCommand = new RelayCommand(async p => { if (p is FixActionDescriptor f) await HandleFixAsync(f); }, _ => !IsScanning);
        UndoEntryCommand = new RelayCommand(async p => { if (p is RollbackEntry e) await HandleUndoAsync(e); }, _ => !IsScanning);
        CreateRestorePointCommand = new RelayCommand(async _ => await HandleRestorePointAsync(), _ => !IsScanning);
        RestartAsAdminCommand = new RelayCommand(_ => RelaunchAsAdmin());
        ExportHtmlCommand = new RelayCommand(_ => ExportReport(isHtml: true), _ => _currentReport != null);
        ExportMarkdownCommand = new RelayCommand(_ => ExportReport(isHtml: false), _ => _currentReport != null);

        RefreshRollbackHistory();
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action<FixActionDescriptor>? GuidedFixRequested;

    public ICommand ScanCommand { get; }
    public ICommand FilterCommand { get; }
    public ICommand ApplyFixCommand { get; }
    public ICommand UndoEntryCommand { get; }
    public ICommand CreateRestorePointCommand { get; }
    public ICommand RestartAsAdminCommand { get; }
    public ICommand ExportHtmlCommand { get; }
    public ICommand ExportMarkdownCommand { get; }

    public ObservableCollection<FindingViewModel> FilteredFindings { get; } = [];
    public ObservableCollection<CrashEpisode> CrashEpisodes { get; } = [];
    public ObservableCollection<RollbackEntry> RollbackEntries { get; } = [];
    public ObservableCollection<KeyValuePair<string, string>> HardwareRows { get; } = [];
    public ObservableCollection<KeyValuePair<string, string>> ConfigRows { get; } = [];
    public ObservableCollection<string> LowLevelDrivers { get; } = [];
    public ObservableCollection<string> StartupSummary { get; } = [];

    public bool IsAdministrator => HardwareCollector.CheckIsAdmin();
    public string AdminStatusLabel => IsAdministrator ? "Admin Ready (Fixes Enabled)" : "Read-Only Mode (Safe Scan)";
    public Visibility ShowRestartAsAdmin => IsAdministrator ? Visibility.Collapsed : Visibility.Visible;

    public bool HasReport => _currentReport != null;
    public int HealthScore => _currentReport?.HealthScore ?? 0;
    public string VerdictTitle => _currentReport?.VerdictTitle ?? "Run a Scan to Diagnose Your PC";
    public string VerdictSubtitle => _currentReport?.VerdictSubtitle ?? "Checks Event Logs, GPU black-screen dumps, drivers, BIOS age, disks, and power settings in seconds.";
    public string LastScannedText => _currentReport == null ? "" : $"Last scanned {_currentReport.GeneratedAt:yyyy-MM-dd HH:mm:ss}";

    public Brush HealthScoreBrush
    {
        get
        {
            if (_currentReport == null) return new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B));
            if (_currentReport.HealthScore >= 85) return new SolidColorBrush(Color.FromRgb(0x22, 0xC5, 0x5E));
            if (_currentReport.HealthScore >= 60) return new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B));
            return new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44));
        }
    }

    public bool IsScanning
    {
        get => _isScanning;
        set { _isScanning = value; OnPropertyChanged(); CommandManager.InvalidateRequerySuggested(); }
    }

    public int ScanProgress
    {
        get => _scanProgress;
        set { _scanProgress = value; OnPropertyChanged(); }
    }

    public string ScanStatus
    {
        get => _scanStatus;
        set { _scanStatus = value; OnPropertyChanged(); }
    }

    public string SelectedFilter
    {
        get => _selectedFilter;
        set { _selectedFilter = value; OnPropertyChanged(); }
    }

    public string BannerMessage
    {
        get => _bannerMessage;
        set { _bannerMessage = value; OnPropertyChanged(); }
    }

    public bool HasBanner
    {
        get => _hasBanner;
        set { _hasBanner = value; OnPropertyChanged(); }
    }

    public string DiffBannerText
    {
        get => _diffBannerText;
        set { _diffBannerText = value; OnPropertyChanged(); }
    }

    public bool HasDiffBanner
    {
        get => _hasDiffBanner;
        set { _hasDiffBanner = value; OnPropertyChanged(); }
    }

    public async Task RunScanAsync()
    {
        IsScanning = true;
        HasBanner = false;
        ScanProgress = 5;
        ScanStatus = "Starting diagnostic scan...";

        try
        {
            var progress = new Progress<(int Percent, string Status)>(p =>
            {
                ScanProgress = p.Percent;
                ScanStatus = p.Status;
            });

            var snapshot = await _scanner.ScanAsync(progress);
            var report = await Task.Run(() => _analyzer.Analyze(snapshot));

            var previous = _rollbackStore.LoadPreviousScanReport(report.GeneratedAt);
            _rollbackStore.SaveScanReport(report);

            _currentReport = report;
            PopulateFromReport(report, previous);
            ScanStatus = $"Scan complete — {report.Findings.Count} diagnostic checks evaluated.";
        }
        catch (Exception ex)
        {
            ShowBanner($"Scan encountered an error: {ex.Message}");
            ScanStatus = "Scan failed.";
        }
        finally
        {
            IsScanning = false;
            OnPropertyChanged(nameof(HasReport));
            OnPropertyChanged(nameof(HealthScore));
            OnPropertyChanged(nameof(HealthScoreBrush));
            OnPropertyChanged(nameof(VerdictTitle));
            OnPropertyChanged(nameof(VerdictSubtitle));
            OnPropertyChanged(nameof(LastScannedText));
            CommandManager.InvalidateRequerySuggested();
        }
    }

    private void PopulateFromReport(DiagnosticReport report, DiagnosticReport? previous)
    {
        RefreshFilteredFindings();

        CrashEpisodes.Clear();
        foreach (var ep in report.CrashEpisodes)
            CrashEpisodes.Add(ep);

        HardwareRows.Clear();
        var s = report.Snapshot;
        HardwareRows.Add(new("Operating System", $"{s.Os.Caption} (Build {s.Os.BuildNumber})"));
        HardwareRows.Add(new("Last Boot", s.Os.LastBootTime?.ToString("yyyy-MM-dd HH:mm:ss") ?? "Unknown"));
        HardwareRows.Add(new("Processor (CPU)", $"{s.Cpu.Name} ({s.Cpu.Cores} cores)"));
        HardwareRows.Add(new("Motherboard", $"{s.Motherboard.Manufacturer} {s.Motherboard.Product}"));
        HardwareRows.Add(new("BIOS Version", $"{s.Motherboard.BiosVersion} ({s.Motherboard.BiosReleaseDate?.ToString("yyyy-MM-dd") ?? "Unknown"})"));
        foreach (var g in s.Gpus)
            HardwareRows.Add(new(g.IsIntegrated ? "Integrated GPU" : "Dedicated GPU", $"{g.Name} — Driver {g.DriverVersion} ({g.DriverDate?.ToString("yyyy-MM-dd") ?? "?"})"));
        HardwareRows.Add(new("Memory (RAM)", $"{s.Os.TotalRamGb:0.0} GB total ({s.RamModules.Count} stick(s) @ {s.RamModules.FirstOrDefault()?.ConfiguredSpeedMhz ?? 0} MT/s)"));
        foreach (var d in s.Disks)
            HardwareRows.Add(new($"Disk ({d.BusType} {d.MediaType})", $"{d.Model} — {d.SizeGb:0} GB • {d.HealthStatus}" + (string.IsNullOrEmpty(d.FirmwareVersion) ? "" : $" • FW {d.FirmwareVersion}")));
        foreach (var v in s.Volumes)
            HardwareRows.Add(new($"Volume {v.DriveLetter}", $"{v.FreeGb:F1} GB free of {v.SizeGb:F1} GB ({v.FreePercent:F1}% free)"));

        ConfigRows.Clear();
        var gp = s.GraphicsPower;
        ConfigRows.Add(new("Active Power Plan", gp.ActivePowerPlanName));
        ConfigRows.Add(new("PCIe Power Savings (ASPM)", gp.PcieAspmAcIndex switch { 0 => "Off (Recommended)", 1 => "Moderate Power Savings", 2 => "Maximum Power Savings", _ => "Unknown" }));
        ConfigRows.Add(new("Hardware GPU Scheduling (HAGS)", gp.HwSchMode switch { 2 => "Enabled (HwSchMode=2)", 1 => "Disabled (HwSchMode=1)", _ => "Default" }));
        ConfigRows.Add(new("Windows MPO", gp.OverlayTestMode == 5 ? "Disabled (OverlayTestMode=5)" : "Enabled (Default)"));
        ConfigRows.Add(new("Windows Fast Startup", gp.HiberbootEnabled == 1 ? "Enabled" : "Disabled"));
        ConfigRows.Add(new("AMD ULPS", s.GpuRegistryEntries.Any(e => e.EnableUlps == 1) ? "Enabled (1)" : "Disabled / N/A"));
        ConfigRows.Add(new("Pagefile & Crash Dump", $"{gp.PageFileAllocatedMb} MB (Auto={gp.IsPageFileAutoManaged}) • DumpMode={gp.CrashDumpEnabled?.ToString() ?? "?"}"));

        LowLevelDrivers.Clear();
        foreach (var d in s.KernelDrivers.Where(x =>
                     x.Name.Contains("amduw", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("amdkmd", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("amdfendr", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("nvldd", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("Asus", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("MSIO", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("PawnIO", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("Ring0", StringComparison.OrdinalIgnoreCase)
                     || x.Name.Contains("RyzenMaster", StringComparison.OrdinalIgnoreCase)))
        {
            LowLevelDrivers.Add($"{d.Name} [{d.StartMode}] — {d.PathName}");
        }

        StartupSummary.Clear();
        foreach (var item in s.StartupItems.OrderBy(i => i.Name))
            StartupSummary.Add($"{item.Name} — {item.Command}");

        if (previous != null)
        {
            var diff = DiagnosticAnalyzer.Compare(previous, report);
            var deltaStr = diff.ScoreDelta >= 0 ? $"+{diff.ScoreDelta}" : diff.ScoreDelta.ToString();
            var parts = new List<string> { $"Compared to previous scan ({diff.PreviousScanTime:MMM dd HH:mm}): Score {deltaStr} ({diff.PreviousScore} -> {diff.CurrentScore})" };
            if (diff.ResolvedIssues.Count > 0) parts.Add($"Resolved: {diff.ResolvedIssues.Count}");
            if (diff.NewIssues.Count > 0) parts.Add($"New: {diff.NewIssues.Count}");
            DiffBannerText = string.Join("  •  ", parts);
            HasDiffBanner = true;
        }
        else
        {
            HasDiffBanner = false;
        }
    }

    private void RefreshFilteredFindings()
    {
        FilteredFindings.Clear();
        if (_currentReport == null) return;

        IEnumerable<DiagnosticFinding> source = _currentReport.Findings;
        if (SelectedFilter == "Problems")
            source = source.Where(f => f.Severity is FindingSeverity.Critical or FindingSeverity.Warning);
        else if (SelectedFilter == "Healthy")
            source = source.Where(f => f.Severity == FindingSeverity.Healthy);

        foreach (var f in source)
            FilteredFindings.Add(new FindingViewModel(f));
    }

    private async Task HandleFixAsync(FixActionDescriptor fix)
    {
        if (fix.Kind == FixKind.Guided)
        {
            GuidedFixRequested?.Invoke(fix);
            return;
        }

        if (_currentReport == null) return;

        if (fix.RequiresAdmin && !IsAdministrator)
        {
            var res = MessageBox.Show(
                $"'{fix.Title}' requires Administrator permission.\n\nWould you like to restart RigMedic as Administrator now?",
                "Administrator Permission Needed",
                MessageBoxButton.YesNo,
                MessageBoxImage.Information);
            if (res == MessageBoxResult.Yes)
                RelaunchAsAdmin();
            return;
        }

        var confirm = MessageBox.Show(
            $"Apply safe fix:\n\n{fix.Title}\n\n{fix.Description}\n\nSafety note: {fix.RiskNote}",
            "Confirm Safe Fix",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        var result = await _fixEngine.ApplyFixAsync(fix, _currentReport.Snapshot);
        RefreshRollbackHistory();
        ShowBanner(result.Message);

        if (result.Success)
            await RunScanAsync();
    }

    private async Task HandleUndoAsync(RollbackEntry entry)
    {
        if (!IsAdministrator)
        {
            var res = MessageBox.Show("Undoing system changes requires Administrator permission. Restart as Administrator?", "Admin Required", MessageBoxButton.YesNo, MessageBoxImage.Information);
            if (res == MessageBoxResult.Yes) RelaunchAsAdmin();
            return;
        }

        var result = await _fixEngine.RevertAsync(entry);
        RefreshRollbackHistory();
        ShowBanner(result.Message);
        if (result.Success && _currentReport != null)
            await RunScanAsync();
    }

    private async Task HandleRestorePointAsync()
    {
        if (!IsAdministrator)
        {
            var res = MessageBox.Show("Creating a Windows System Restore Point requires Administrator permission. Restart as Administrator?", "Admin Required", MessageBoxButton.YesNo, MessageBoxImage.Information);
            if (res == MessageBoxResult.Yes) RelaunchAsAdmin();
            return;
        }

        ScanStatus = "Creating Windows System Restore Point...";
        var result = await _fixEngine.CreateRestorePointAsync();
        ShowBanner(result.Message);
        ScanStatus = result.Success ? "System Restore Point created." : "Restore point skipped.";
    }

    private void ExportReport(bool isHtml)
    {
        if (_currentReport == null) return;
        var dlg = new SaveFileDialog
        {
            Title = "Export Anonymized Support Report",
            Filter = isHtml ? "HTML Report (*.html)|*.html" : "Markdown Report (*.md)|*.md",
            FileName = $"RigMedic_Report_{DateTime.Now:yyyyMMdd_HHmm}.{(isHtml ? "html" : "md")}"
        };

        if (dlg.ShowDialog() == true)
        {
            var content = isHtml
                ? ReportExporter.ExportHtml(_currentReport, anonymize: true)
                : ReportExporter.ExportMarkdown(_currentReport, anonymize: true);
            File.WriteAllText(dlg.FileName, content);
            ShowBanner($"Exported anonymized report to {dlg.FileName}");
        }
    }

    private void RefreshRollbackHistory()
    {
        RollbackEntries.Clear();
        foreach (var e in _rollbackStore.LoadEntries())
            RollbackEntries.Add(e);
    }

    private void ShowBanner(string message)
    {
        BannerMessage = message;
        HasBanner = true;
    }

    private static void RelaunchAsAdmin()
    {
        try
        {
            var exePath = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exePath)) return;
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = true,
                Verb = "runas"
            });
            Application.Current.Shutdown();
        }
        catch { /* user cancelled UAC prompt */ }
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
