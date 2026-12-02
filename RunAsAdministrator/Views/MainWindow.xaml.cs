using MahApps.Metro.Controls;
using MahApps.Metro.Controls.Dialogs;
using RunAsAdministrator.Core;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.Windows;

namespace RunAsAdministrator.Views
{
    /// <summary>
    /// Herramienta TI. Muestra la whitelist aprobada (B1), permite lanzar en lote
    /// para pruebas (con validación B2) y acceder a Policy/Audit.
    /// El flujo normal del dev es transparente (IFEO + servicio) y no pasa por aquí.
    /// </summary>
    public partial class MainWindow : MetroWindow
    {
        private readonly ObservableCollection<PolicyRow> _rows = new ObservableCollection<PolicyRow>();

        public MainWindow()
        {
            AdminGuard.RequireAdmin("abrir la consola TI");
            InitializeComponent();
            GlobalVars.Loggi.Information("Initialize program");
            this.Title += $" - v{Assembly.GetExecutingAssembly().GetName().Version.Major}.{Assembly.GetExecutingAssembly().GetName().Version.Minor}.{Assembly.GetExecutingAssembly().GetName().Version.Build}";
            AppsGrid.ItemsSource = _rows;
            InitializeUserRightInfoLabel();
        }

        #region Window events
        private void MetroWindow_ContentRendered(object sender, EventArgs e)
        {
            LoadPolicyRows();
        }

        private void ViewLogMenuItem_Click(object sender, RoutedEventArgs e)
        {
            new LogViewerWindow().Show();
        }
        private void ViewLogButton_Click(object sender, RoutedEventArgs e) => new LogViewerWindow().Show();
        #endregion

        #region Initialize
        public void InitializeUserRightInfoLabel()
        {
            try
            {
                UserRightsInfoLabel.Content =
                    $"Current user: {WindowsIdentity.GetCurrent().Name}" +
                    $"   |   Is Administrator: {UACHelper.UACHelper.IsAdministrator}" +
                    $"   |   Is Elevated: {UACHelper.UACHelper.IsElevated}";

                if (!UACHelper.UACHelper.IsAdministrator)
                {
                    LaunchSelectedButton.IsEnabled = false;
                }
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Error(ex, ex.Message);
            }
        }

        private void LoadPolicyRows()
        {
            try
            {
                _rows.Clear();
                if (PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
                {
                    foreach (var app in doc.Apps) _rows.Add(new PolicyRow(app));
                    PolicyStatusText.Text = $"VÁLIDA ✓ ({doc.Apps.Count} apps, issuedBy {doc.IssuedBy})";
                }
                else
                {
                    PolicyStatusText.Text = "SIN POLÍTICA VÁLIDA: " + reason;
                }
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Error(ex, ex.Message);
                PolicyStatusText.Text = "Error cargando política.";
            }
        }
        #endregion

        #region Buttons
        private void PolicyButton_Click(object sender, RoutedEventArgs e)
        {
            new PolicyWindow().ShowDialog();
            LoadPolicyRows();
        }

        private void AuditButton_Click(object sender, RoutedEventArgs e) => new AuditWindow().ShowDialog();

        private void RefreshButton_Click(object sender, RoutedEventArgs e) => LoadPolicyRows();

        private void SettingsButton_OnClick(object sender, RoutedEventArgs e)
        {
            new SettingsWindow().ShowDialog();
        }

        private async void LaunchSelectedButton_Click(object sender, RoutedEventArgs e)
        {
            var selected = _rows.Where(r => r.IsSelected).ToList();
            if (selected.Count == 0)
            {
                await this.ShowMessageAsync("Sin selección", "Marque al menos una aplicación.");
                return;
            }

            string caller = WindowsIdentity.GetCurrent().Name;
            int ok = 0, fail = 0;
            var details = new List<string>();

            foreach (var row in selected)
            {
                bool launched = Elevator.ElevateApp(row.App, row.Args ?? string.Empty, caller, out string reason);
                if (launched) ok++;
                else { fail++; details.Add($"{row.App.Name}: {reason}"); }
            }

            string msg = $"Lanzadas: {ok}";
            if (fail > 0) msg += $"\nFallidas: {fail}\n\n" + string.Join("\n", details);
            await this.ShowMessageAsync("Resultado", msg);
            LoadPolicyRows();
        }
        #endregion

        private void MetroWindow_Closing(object sender, System.ComponentModel.CancelEventArgs e)
        {
            try
            {
                GlobalVars.Loggi.Information("Application is shutting down gracefully");
                Application.Current.Shutdown();
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Error(ex, "Error during application shutdown");
                Environment.Exit(1);
            }
        }
    }
}
