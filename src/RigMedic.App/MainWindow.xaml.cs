using System.Windows;
using RigMedic.App.ViewModels;
using RigMedic.App.Views;
using RigMedic.Core.Models;

namespace RigMedic.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm = new();

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _vm;
        _vm.GuidedFixRequested += OnGuidedFixRequested;
        Loaded += async (_, _) => await _vm.RunScanAsync();
    }

    private void OnGuidedFixRequested(FixActionDescriptor fix)
    {
        var dlg = new GuidedFixWindow(fix) { Owner = this };
        dlg.ShowDialog();
    }
}
