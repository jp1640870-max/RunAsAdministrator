using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Rutas canónicas del producto. Este tipo no depende de la UI ni del servicio.
    /// </summary>
    public static class AppPaths
    {
        public const string AppName = "RunAsAdministrator";

        public static string ProgramData =>
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

        public static string ProgramDataAppPath => Path.Combine(ProgramData, AppName);
        public static string PolicyPath => Path.Combine(ProgramDataAppPath, "policy.json");
        public static string ConfigPath => Path.Combine(ProgramDataAppPath, "config");
        public static string LogsPath => Path.Combine(ProgramDataAppPath, "logs");
        public static string AuditPath => Path.Combine(ProgramDataAppPath, "audit");
        public static string StatePath => Path.Combine(ProgramDataAppPath, "state");

        public static string TelemetryPath => Path.Combine(AuditPath, "telemetry.jsonl");
        public static string RuntimeCompatPath => Path.Combine(StatePath, "runtime-compat.json");
        public static string IfeoTrackedPath => Path.Combine(StatePath, "ifeo-registered.txt");
        public static string ServiceCredentialsPath => Path.Combine(ConfigPath, "service-cred.bin");
        public static string SettingsPath => Path.Combine(ConfigPath, "settings.json");
        public static string LoggerPath => Path.Combine(LogsPath, "Logger_" + DateTime.Now.ToString("yyyy-MM-dd") + ".db");

        public static string PublicDocumentsWithAssemblyName =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), AppName);

        /// <summary>
        /// Ruta del ejecutable de entrada. En single-file no se usa Assembly.Location.
        /// </summary>
        public static string ExecutablePath
        {
            get
            {
                string location = null;
                try { location = Assembly.GetEntryAssembly()?.Location; } catch { }
                if (string.IsNullOrEmpty(location)) location = Environment.ProcessPath;

                if (string.IsNullOrEmpty(location))
                {
                    try { location = Process.GetCurrentProcess().MainModule?.FileName; } catch { }
                }

                if (string.IsNullOrEmpty(location))
                {
                    location = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, AppName + ".exe");
                }

                if (string.Equals(Path.GetExtension(location), ".dll", StringComparison.OrdinalIgnoreCase))
                {
                    string appHost = Path.ChangeExtension(location, ".exe");
                    if (File.Exists(appHost)) location = appHost;
                }

                return location;
            }
        }

        public static string BasePath
        {
            get
            {
                string exe = ExecutablePath;
                if (!string.IsNullOrWhiteSpace(exe)) return Path.GetDirectoryName(exe);
                return AppDomain.CurrentDomain.BaseDirectory
                    .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            }
        }
    }
}
