using Config.Net;
using Serilog;
using Serilog.Debugging;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;

namespace RunAsAdministrator
{
    public static class GlobalVars
    {

        #region Logger
        /// <summary>
        /// Returns the %ProgramData%\%AppName%\logs\Logger_Year-Month-Day.db file path.
        /// Los logs técnicos son de TI/servicio; no se escriben en Public Documents.
        /// </summary>
        public static string LoggerPath => LogsPath + "\\Logger_" + DateTime.Now.ToString("yyyy-MM-dd") + ".db";

        private static readonly object StorageLock = new object();
        private static bool _storageReady;

        /// <summary>
        /// Logger Serilog. Solo escribe si el proceso es admin/SYSTEM y el almacén
        /// ya está endurecido. Un cliente estándar (o un fallo de ACL) obtiene un
        /// logger sin sink en lugar de crear archivos en una ruta no confiable.
        /// </summary>
        public static ILogger Loggi
        {
            get
            {
                if (!Core.AdminGuard.IsAdministrator() && !Core.AdminGuard.IsSystem())
                    return new LoggerConfiguration().CreateLogger();

                if (!EnsureStorage())
                    return new LoggerConfiguration().CreateLogger();

                try
                {
                    return new LoggerConfiguration()
                        .WriteTo.LiteDB(LoggerPath)
                        .CreateLogger();
                }
                catch
                {
                    return new LoggerConfiguration().CreateLogger();
                }
            }
        }

        private static bool EnsureStorage()
        {
            if (_storageReady) return true;
            lock (StorageLock)
            {
                if (_storageReady) return true;
                try
                {
                    Core.ProtectedPaths.EnsureDirectories();
                    _storageReady = true;
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }
        #endregion

        #region Settings
        /// <summary>
        /// Settings de la consola TI. Se guardan en config (solo SYSTEM/Admins),
        /// porque el esquema heredado puede contener UserData.Password.
        /// </summary>
        public static string SettingsPath => Path.Combine(ConfigPath, "settings.json");

        private static ISettings _settings;

        /// <summary>
        /// Creates the ConfigurationBuilder with the ISettings Interface to get or set settings.
        /// Es lazy para no crear settings.json antes de endurecer la ACL de config.
        /// </summary>
        public static ISettings SettingsHelper
        {
            get
            {
                if (_settings != null) return _settings;
                try { Core.ProtectedPaths.EnsureConfigDirectory(); } catch { }
                _settings = new ConfigurationBuilder<ISettings>()
                    .UseJsonFile(SettingsPath)
                    .Build();
                return _settings;
            }
            set => _settings = value;
        }
        /// <summary>
        /// Contains all setting values
        /// </summary>
        public interface ISettings
        {
            [Option(Alias = "Design.Theme", DefaultValue = "Light")]
            string Theme { get; set; }
            [Option(Alias = "Design.Accent", DefaultValue = "Blue")]
            string Accent { get; set; }
            [Option(Alias = "UserData.Username", DefaultValue = null)]
            public string Username { get; set; }
            [Option(Alias = "UserData.Password", DefaultValue = null)]
            public string Password { get; set; }
            [Option(Alias = "UserData.Domain", DefaultValue = null)]
            public string Domain { get; set; }
        }
        #endregion

        #region Path and File List<>
        public static List<string> ListOfPaths => new List<string>
        {
            ProgramDataAppPath,
            ConfigPath,
            LogsPath,
            AuditPath,
            StatePath,
        };
        public static List<string> ListOfFiles => new List<string>
        {
            PolicyPath,
            LoggerPath,
            SettingsPath,
            TelemetryPath,
            ServiceCredentialsPath,
            RuntimeCompatPath,
            IfeoTrackedPath,
        };
        #endregion

        #region Policy and Service Paths (ProgramData - machine wide)
        /// <summary>
        /// Returns C:\ProgramData\RunAsAdministrator path (machine-wide, TI deploys here)
        /// </summary>
        public static string ProgramDataAppPath => Path.Combine(ProgramData, "RunAsAdministrator");
        /// <summary>
        /// Returns the signed policy.json file path (B1/B3)
        /// </summary>
        public static string PolicyPath => Path.Combine(ProgramDataAppPath, "policy.json");
        /// <summary>
        /// Returns the config subfolder (private key, service credentials, settings)
        /// </summary>
        public static string ConfigPath => Path.Combine(ProgramDataAppPath, "config");
        /// <summary>
        /// Returns the technical logs subfolder (TI/servicio; sin Users)
        /// </summary>
        public static string LogsPath => Path.Combine(ProgramDataAppPath, "logs");
        /// <summary>
        /// Returns the audit/telemetry subfolder (TI/servicio; sin Users)
        /// </summary>
        public static string AuditPath => Path.Combine(ProgramDataAppPath, "audit");
        /// <summary>
        /// Returns the mutable state subfolder (runtime-compat, IFEO tracked; sin Users)
        /// </summary>
        public static string StatePath => Path.Combine(ProgramDataAppPath, "state");
        /// <summary>
        /// Returns the append-only telemetry file (B5)
        /// </summary>
        public static string TelemetryPath => Path.Combine(AuditPath, "telemetry.jsonl");
        /// <summary>
        /// Returns the runtime compatibility state path (UI-only, no autorización)
        /// </summary>
        public static string RuntimeCompatPath => Path.Combine(StatePath, "runtime-compat.json");
        /// <summary>
        /// Returns the IFEO tracked-list path
        /// </summary>
        public static string IfeoTrackedPath => Path.Combine(StatePath, "ifeo-registered.txt");
        /// <summary>
        /// Returns the service-credentials file path (DPAPI LocalMachine)
        /// </summary>
        public static string ServiceCredentialsPath => Path.Combine(ConfigPath, "service-cred.bin");
        #endregion

        #region SpecialFolder Paths
        /// <summary>
        ///  Returns the AppData\Roaming Path
        /// </summary>
        public static string AppDataRoaming => Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        /// <summary>
        ///  Returns the AppData\Local Path
        /// </summary>
        public static string AppDataLocal => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        /// <summary>
        /// Returns the ProgramData Path
        /// </summary>
        public static string ProgramData => Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        /// <summary>
        /// Returns the Users\Public\Documents\%AppName% Path
        /// </summary>
        public static string PublicDocumentsWithAssemblyName => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), Assembly.GetEntryAssembly().GetName().Name);
        /// <summary>
        /// Returns the local Temp path
        /// </summary>
        public static string TempPath => Path.GetTempPath();
        /// <summary>
        /// Returns a temoprary file path thats created with a unique name and 0 bytes
        /// </summary>
        public static string TempFile => Path.GetTempFileName();
        /// <summary>
        /// Returns the AppData\Local\%AppName% Path
        /// </summary>
        public static string AppDataWithAssemblyName => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), Assembly.GetEntryAssembly().GetName().Name);
        /// <summary>
        /// Returns the AppData\Local\Temp\%AppName% Path
        /// </summary>
        public static string TempPathWithAssemblyName => Path.Combine(Path.GetTempPath(), Assembly.GetEntryAssembly().GetName().Name);

        /// <summary>
        /// Method to get special folders
        /// </summary>
        /// <param name="specialFolder">Selection of the special folder</param>
        /// <returns>Returns the folder path of the selected special folder</returns>
        public static string GetPath(Environment.SpecialFolder specialFolder)
        {
            return Environment.GetFolderPath(specialFolder);
        }
        /// <summary>
        /// Returns only the path of the application
        /// Handles single-file publish scenarios where Assembly.Location is empty
        /// </summary>
        public static string BasePath
        {
            get
            {
                // Try Assembly.Location first
                string location = Assembly.GetExecutingAssembly().Location;

                // Fallback 1: Environment.ProcessPath (available in .NET 6+)
                if (string.IsNullOrEmpty(location))
                {
                    location = Environment.ProcessPath;
                }

                // Fallback 2: Process.MainModule.FileName
                if (string.IsNullOrEmpty(location))
                {
                    try
                    {
                        location = Process.GetCurrentProcess().MainModule?.FileName;
                    }
                    catch
                    {
                        // Ignore - MainModule can throw in some scenarios
                    }
                }

                // Fallback 3: AppDomain.BaseDirectory
                if (string.IsNullOrEmpty(location))
                {
                    location = AppDomain.CurrentDomain.BaseDirectory;
                    // AppDomain.BaseDirectory already returns a directory, not a file
                    return location?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                }

                return !string.IsNullOrEmpty(location) ? Path.GetDirectoryName(location) : null;
            }
        }
        /// <summary>
        /// Returns the file path of the application
        /// Handles single-file publish scenarios where Assembly.Location is empty
        /// </summary>
        public static string ExecutablePath
        {
            get
            {
                // Try Assembly.Location first
                string location = Assembly.GetExecutingAssembly().Location;

                // Fallback 1: Environment.ProcessPath (available in .NET 6+)
                if (string.IsNullOrEmpty(location))
                {
                    location = Environment.ProcessPath;
                }

                // Fallback 2: Process.MainModule.FileName
                if (string.IsNullOrEmpty(location))
                {
                    try
                    {
                        location = Process.GetCurrentProcess().MainModule?.FileName;
                    }
                    catch
                    {
                        // Ignore - MainModule can throw in some scenarios
                    }
                }

                // Fallback 3: Construct from AppDomain.BaseDirectory + assembly name
                if (string.IsNullOrEmpty(location))
                {
                    string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                    string assemblyName = Assembly.GetExecutingAssembly().GetName().Name;
                    location = Path.Combine(baseDir, assemblyName + ".exe");
                }

                // En una app framework-dependent, Assembly.Location apunta al .dll.
                // El ejecutable que debe relanzarse con UAC es el apphost .exe vecino.
                if (!string.IsNullOrEmpty(location) &&
                    string.Equals(Path.GetExtension(location), ".dll", StringComparison.OrdinalIgnoreCase))
                {
                    string appHost = Path.ChangeExtension(location, ".exe");
                    if (File.Exists(appHost)) location = appHost;
                }

                return location;
            }
        }
        #endregion

        #region MahApps Style
        /// <summary>
        /// Theme Light/Dark enum
        /// </summary>
        public enum Themes
        {
            Light,
            Dark
        }
        /// <summary>
        /// All accent colors in one enum
        /// </summary>
        public enum Accents
        {
            Red,
            Green,
            Blue,
            Purple,
            Orange,
            Lime,
            Emerald,
            Teal,
            Cyan,
            Cobalt,
            Indigo,
            Violet,
            Pink,
            Magenta,
            Crimson,
            Amber,
            Yellow,
            Brown,
            Olive,
            Steel,
            Mauve,
            Taupe,
            Sienna
        }
        #endregion
    }
}
