using System;
using System.Diagnostics;
using System.IO;
using System.Windows;

namespace RunAsAdministrator
{
    /// <summary>
    /// Host legacy de la consola WPF. Los modos no visuales se delegan al agente
    /// para que la UI no sea la autoridad de servicio/ejecución/firma.
    /// </summary>
    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args == null || args.Length == 0)
            {
                RunUi();
                return 0;
            }

            return RunAsAdministrator.Agent.AgentCli.Run(args, GlobalVars.ExecutablePath);
        }

        private static void RunUi()
        {
            // La consola TI es una frontera administrativa: nunca abre con el token
            // filtrado de un usuario estándar. Se relanza con UAC y se sale.
            if (!Core.AdminGuard.IsAdministrator())
            {
                RelaunchElevated();
                return;
            }

            try
            {
                Core.ProtectedPaths.EnsureDirectories();
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "No se pudieron establecer los permisos de los almacenes locales.\n\n" +
                    ex.Message +
                    "\n\nLa consola no se abrirá hasta que la configuración sea segura.",
                    "RunAsAdministrator",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                return;
            }

            var app = new App();
            app.InitializeComponent();
            app.Run();
        }

        private static void RelaunchElevated()
        {
            string exe = Environment.ProcessPath;
            string arguments = null;

            // Si se arrancó con "dotnet RunAsAdministrator.dll", ProcessPath es
            // dotnet.exe: hay que relanzar el host con el DLL como argumento.
            if (!string.IsNullOrWhiteSpace(exe) &&
                string.Equals(Path.GetFileNameWithoutExtension(exe), "dotnet", StringComparison.OrdinalIgnoreCase))
            {
                string entryDll = System.Reflection.Assembly.GetEntryAssembly()?.Location;
                if (!string.IsNullOrWhiteSpace(entryDll) && File.Exists(entryDll))
                {
                    arguments = "\"" + entryDll + "\"";
                }
                else
                {
                    exe = null;
                }
            }

            if (string.IsNullOrWhiteSpace(exe)) exe = GlobalVars.ExecutablePath;
            if (string.IsNullOrWhiteSpace(exe))
            {
                MessageBox.Show("No se pudo determinar la ruta del ejecutable para solicitar elevación.",
                    "RunAsAdministrator", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                if (!string.IsNullOrWhiteSpace(arguments)) psi.Arguments = arguments;
                Process.Start(psi);
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                // El usuario canceló el consentimiento UAC. No hay nada que abrir.
                MessageBox.Show("La consola de TI requiere credenciales de administrador.",
                    "RunAsAdministrator", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("No se pudo iniciar la consola con elevación:\n\n" + ex.Message,
                    "RunAsAdministrator", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
    }
}
