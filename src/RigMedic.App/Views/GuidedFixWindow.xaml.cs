using System.Diagnostics;
using System.Windows;
using RigMedic.Core.Models;

namespace RigMedic.App.Views;

public partial class GuidedFixWindow : Window
{
    private readonly string? _url;

    public GuidedFixWindow(FixActionDescriptor fix)
    {
        InitializeComponent();
        TitleText.Text = fix.Title;
        DescText.Text = fix.Description;
        StepsList.ItemsSource = fix.GuidedSteps;
        _url = fix.ExternalUrl;
        OpenLinkBtn.Visibility = string.IsNullOrWhiteSpace(_url) ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OpenLink_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_url)) return;
        try
        {
            Process.Start(new ProcessStartInfo(_url) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Could not open link: {ex.Message}", "Error", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
