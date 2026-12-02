using MahApps.Metro.Controls;
using RunAsAdministrator.Core;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Windows;

namespace RunAsAdministrator.Views
{
    public partial class AuditWindow : MetroWindow
    {
        public AuditWindow()
        {
            AdminGuard.RequireAdmin("abrir la auditoría");
            InitializeComponent();
            LoadData();
        }

        private void LoadData()
        {
            try
            {
                if (PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
                {
                    AssignmentsGrid.ItemsSource = doc.Apps.Select(a => new
                    {
                        a.Name,
                        a.Path,
                        UsersText = a.Users == null ? string.Empty : string.Join("; ", a.Users),
                        a.GrantedBy,
                        GrantedAt = a.GrantedAt,
                        CompatDisplay = string.Equals(a.CompatFlag, "NO COMPATIBLE", StringComparison.OrdinalIgnoreCase) ? "NO COMPATIBLE" : "OK"
                    }).ToList();
                }
                else
                {
                    AssignmentsGrid.ItemsSource = new[] { new { Name = "(sin política válida)", Path = reason, UsersText = "", GrantedBy = "", GrantedAt = "", CompatDisplay = "" } };
                }

                TelemetryGrid.ItemsSource = ReadTelemetry().AsEnumerable().Reverse().Take(500)
                    .Select(l => new { Ts = l.GetValueOrDefault("ts"), Action = l.GetValueOrDefault("action"), AppName = l.GetValueOrDefault("appName"), Caller = l.GetValueOrDefault("caller"), Details = l.GetValueOrDefault("details") })
                    .ToList();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Error cargando auditoría: " + ex.Message);
            }
        }

        private static List<Dictionary<string, string>> ReadTelemetry()
        {
            var list = new List<Dictionary<string, string>>();
            try
            {
                if (!File.Exists(GlobalVars.TelemetryPath)) return list;
                foreach (string line in File.ReadAllLines(GlobalVars.TelemetryPath))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    try
                    {
                        using (var dr = JsonDocument.Parse(line))
                        {
                            var map = new Dictionary<string, string>();
                            foreach (var prop in dr.RootElement.EnumerateObject())
                                map[prop.Name] = prop.Value.ToString();
                            list.Add(map);
                        }
                    }
                    catch { }
                }
            }
            catch { }
            return list;
        }

        private void RefreshButton_Click(object sender, RoutedEventArgs e) => LoadData();

        private void ExportCsvButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var dlg = new Microsoft.Win32.SaveFileDialog
                {
                    Filter = "CSV (*.csv)|*.csv",
                    FileName = "audit-report-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".csv"
                };
                if (dlg.ShowDialog() != true) return;

                var sb = new StringBuilder();
                sb.AppendLine("Tipo,Nombre,Path/Detalle,Usuarios,OtorgadoPor/Accion,Fecha");
                if (PolicyReader.TryLoadVerified(out PolicyDocument doc, out _))
                {
                    foreach (var a in doc.Apps)
                        sb.AppendLine($"POLICY,\"{Esc(a.Name)}\",\"{Esc(a.Path)}\",\"{Esc(string.Join("; ", a.Users ?? new List<string>()))}\",\"{Esc(a.GrantedBy)}\",\"{Esc(a.GrantedAt)}\"");
                }
                foreach (var l in ReadTelemetry())
                    sb.AppendLine($"TELEMETRY,\"{Esc(l.GetValueOrDefault("appName"))}\",\"{Esc(l.GetValueOrDefault("details"))}\",\"{Esc(l.GetValueOrDefault("caller"))}\",\"{Esc(l.GetValueOrDefault("action"))}\",\"{Esc(l.GetValueOrDefault("ts"))}\"");

                File.WriteAllText(dlg.FileName, sb.ToString(), Encoding.UTF8);
                MessageBox.Show(this, "CSV exportado:\n" + dlg.FileName);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Error exportando CSV: " + ex.Message);
            }
        }

        private static string Esc(string s) => (s ?? string.Empty).Replace("\"", "\"\"");
    }
}
