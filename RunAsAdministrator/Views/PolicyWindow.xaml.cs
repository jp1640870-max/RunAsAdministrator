using MahApps.Metro.Controls;
using MahApps.Metro.Controls.Dialogs;
using RunAsAdministrator.Core;
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.ServiceProcess;
using System.Windows;

namespace RunAsAdministrator.Views
{
    public partial class PolicyWindow : MetroWindow
    {
        private PolicyDocument _doc = new PolicyDocument();
        private PolicyRow _selected;
        private readonly ObservableCollection<PolicyRow> _rows = new ObservableCollection<PolicyRow>();

        public PolicyWindow()
        {
            AdminGuard.RequireAdmin("abrir la consola de políticas");
            InitializeComponent();
            AppsGrid.ItemsSource = _rows;
            LoadPolicy();
            RefreshServiceStatus();
        }

        private void LoadPolicy()
        {
            _rows.Clear();
            if (PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
            {
                _doc = doc;
                PolicyStatusText.Text = $"VÁLIDA ✓  (policyId {_doc.PolicyId}, {_doc.Apps.Count} apps, issuedBy {_doc.IssuedBy})";
            }
            else
            {
                _doc = new PolicyDocument { IssuedBy = WindowsIdentity_Current() };
                PolicyStatusText.Text = "SIN POLÍTICA VÁLIDA: " + reason + "  (se creará una nueva al firmar)";
            }

            foreach (var app in _doc.Apps)
            {
                _rows.Add(new PolicyRow(app));
            }
        }

        private static string WindowsIdentity_Current()
        {
            try { using (var id = System.Security.Principal.WindowsIdentity.GetCurrent()) return id.Name; }
            catch { return Environment.UserName; }
        }

        private void AppsGrid_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            _selected = AppsGrid.SelectedItem as PolicyRow;
            if (_selected == null) return;
            var a = _selected.App;
            NameTextBox.Text = a.Name;
            PathTextBox.Text = a.Path;
            Sha256TextBox.Text = a.Sha256;
            ArgsRegexTextBox.Text = a.ArgsRegex;
            UsersTextBox.Text = string.Join("; ", a.Users ?? new List<string>());
            CompatCheckBox.IsChecked = string.Equals(a.CompatFlag, "NO COMPATIBLE", StringComparison.OrdinalIgnoreCase);
        }

        private void BrowseButton_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Filter = "Aplicación (*.exe)|*.exe|Todos los archivos|*.*",
                Title = "Seleccione la aplicación a aprobar",
                CheckFileExists = true
            };
            if (dlg.ShowDialog() == true)
            {
                PathTextBox.Text = dlg.FileName;
                if (string.IsNullOrWhiteSpace(NameTextBox.Text))
                    NameTextBox.Text = System.IO.Path.GetFileNameWithoutExtension(dlg.FileName);
                CalcHash_Click();
            }
        }

        private void CalcHashButton_Click(object sender, RoutedEventArgs e) => CalcHash_Click();

        private void CalcHash_Click()
        {
            try
            {
                using (var sha = System.Security.Cryptography.SHA256.Create())
                using (var fs = System.IO.File.OpenRead(PathTextBox.Text))
                {
                    Sha256TextBox.Text = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", string.Empty).ToLowerInvariant();
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "No se pudo calcular el hash: " + ex.Message, "Error");
            }
        }

        private void AddButton_Click(object sender, RoutedEventArgs e)
        {
            var app = new PolicyApp
            {
                Name = "Nueva app",
                GrantedBy = WindowsIdentity_Current(),
                GrantedAt = DateTime.UtcNow.ToString("o"),
                Users = new List<string>()
            };
            _doc.Apps.Add(app);
            var row = new PolicyRow(app);
            _rows.Add(row);
            AppsGrid.SelectedItem = row;
        }

        private void ApplyButton_Click(object sender, RoutedEventArgs e)
        {
            if (_selected == null) { MessageBox.Show(this, "Seleccione una app de la lista."); return; }

            var a = _selected.App;
            a.Name = NameTextBox.Text;
            a.Path = PathTextBox.Text;
            a.Sha256 = Sha256TextBox.Text;
            a.ArgsRegex = ArgsRegexTextBox.Text;
            a.Users = UsersTextBox.Text.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries)
                                       .Select(s => s.Trim()).Where(s => s.Length > 0).ToList();
            a.CompatFlag = CompatCheckBox.IsChecked == true ? "NO COMPATIBLE" : "OK";
            if (string.IsNullOrWhiteSpace(a.GrantedBy)) a.GrantedBy = WindowsIdentity_Current();
            a.GrantedAt = DateTime.UtcNow.ToString("o");

            _selected.Refresh();
            AppsGrid.Items.Refresh();
            MessageBox.Show(this, "Cambios aplicados en memoria. Pulse 'Firmar y guardar' para persistir.", "Aplicado");
        }

        private void RemoveButton_Click(object sender, RoutedEventArgs e)
        {
            if (_selected == null) return;
            _doc.Apps.Remove(_selected.App);
            _rows.Remove(_selected);
            _selected = null;
        }

        private async void SignSaveButton_Click(object sender, RoutedEventArgs e)
        {
            _doc.IssuedBy = string.IsNullOrWhiteSpace(_doc.IssuedBy) ? WindowsIdentity_Current() : _doc.IssuedBy;
            _doc.IssuedAt = DateTime.UtcNow.ToString("o");
            if (PolicyStore.TrySaveSigned(_doc, out string reason))
            {
                await this.ShowMessageAsync("Política guardada", $"Firmada y guardada en:\n{GlobalVars.PolicyPath}\n\n{_doc.Apps.Count} app(s).");
                LoadPolicy();
            }
            else
            {
                await this.ShowMessageAsync("Error al guardar", reason);
            }
        }

        private void ReloadButton_Click(object sender, RoutedEventArgs e) => LoadPolicy();

        private void AuditButton_Click(object sender, RoutedEventArgs e)
        {
            try { new AuditWindow().ShowDialog(); }
            catch (Exception ex) { MessageBox.Show(this, "Error abriendo auditoría: " + ex.Message); }
        }

        private void GenKeyButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                string src = KeyGen.TryFindSourceRoot();
                string pub = KeyGen.Generate(src, out string rewritten);
                string msg = rewritten != null
                    ? $"Par de llaves generado.\n\nPolicyPublicKey.cs reescrito en:\n{rewritten}\n\nRECOMPILE el proyecto para embeber la nueva clave pública."
                    : $"Par de llaves generado y llave privada guardada.\n\nNo se encontró el código fuente para reescribir PolicyPublicKey.cs.\nClave pública (embébrala y recompila):\n\n{pub}";
                MessageBox.Show(this, msg, "Llaves generadas");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Error generando llaves: " + ex.Message);
            }
        }

        private void SaveCredButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                ServiceCredentials.Save(CredDomainTextBox.Text, CredUserTextBox.Text, CredPasswordBox.Password);
                MessageBox.Show(this, "Credenciales de servicio guardadas (DPAPI LocalMachine).");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Error guardando credenciales: " + ex.Message);
            }
        }

        private void InstallServiceButton_Click(object sender, RoutedEventArgs e)
        {
            int rc = RunLauncher("--install-service");
            RefreshServiceStatus();
            MessageBox.Show(this, "Instalar servicio: " + (rc == 0 ? "OK" : "código " + rc));
        }

        private void UninstallServiceButton_Click(object sender, RoutedEventArgs e)
        {
            int rc = RunLauncher("--uninstall-service");
            RefreshServiceStatus();
            MessageBox.Show(this, "Desinstalar servicio: " + (rc == 0 ? "OK" : "código " + rc));
        }

        private void StartServiceButton_Click(object sender, RoutedEventArgs e) => ControlService(true);
        private void StopServiceButton_Click(object sender, RoutedEventArgs e) => ControlService(false);

        private void ControlService(bool start)
        {
            try
            {
                using (var sc = new ServiceController("RunAsAdministratorService"))
                {
                    if (start && sc.Status != ServiceControllerStatus.Running) { sc.Start(); sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(15)); }
                    if (!start && sc.Status != ServiceControllerStatus.Stopped) { sc.Stop(); sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(15)); }
                }
                MessageBox.Show(this, start ? "Servicio iniciado." : "Servicio detenido.");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "No se pudo controlar el servicio: " + ex.Message);
            }
            finally { RefreshServiceStatus(); }
        }

        private void RefreshServiceStatus()
        {
            try
            {
                using (var sc = new ServiceController("RunAsAdministratorService"))
                {
                    ServiceStatusText.Text = $"Servicio: {sc.Status}. Credenciales: {(ServiceCredentials.Exists ? "configuradas" : "NO configuradas")}.";
                }
            }
            catch
            {
                ServiceStatusText.Text = $"Servicio: NO INSTALADO. Credenciales: {(ServiceCredentials.Exists ? "configuradas" : "NO configuradas")}.";
            }
        }

        private static int RunLauncher(string args)
        {
            try
            {
                string exe = Environment.ProcessPath ?? GlobalVars.ExecutablePath;
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = args,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using (var p = System.Diagnostics.Process.Start(psi)) { p.WaitForExit(); return p.ExitCode; }
            }
            catch { return 1; }
        }
    }

    /// <summary>Fila de la UI para una entrada de la política.</summary>
    public class PolicyRow
    {
        public PolicyApp App { get; }
        public PolicyRow(PolicyApp app) { App = app; }

        /// <summary>Checkbox de selección (MainWindow, lote).</summary>
        public bool IsSelected { get; set; }
        /// <summary>Argumentos a pasar (MainWindow, por fila).</summary>
        public string Args { get; set; } = string.Empty;

        public string Name => App.Name;
        public string Path => App.Path;
        public string ArgsRegex => App.ArgsRegex;
        public string UsersText => App.Users == null ? string.Empty : string.Join("; ", App.Users);
        public string CompatDisplay =>
            string.Equals(App.CompatFlag, "NO COMPATIBLE", StringComparison.OrdinalIgnoreCase) || RuntimeCompat.IsIncompatible(App.Id)
                ? "NO COMPATIBLE" : "OK";
        public string GrantedBy => App.GrantedBy;

        public void Refresh() { /* las propiedades calculadas se refrescan con Items.Refresh() */ }
    }
}
