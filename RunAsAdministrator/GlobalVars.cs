using Config.Net;
using Serilog;
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;

namespace RunAsAdministrator
{
    public static class GlobalVars
    {

        #region Logger
        /// <summary>
        /// Logger Serilog compartido con Core/Agent. La implementación vive en Core
        /// para que el agente no dependa de esta clase de UI.
        /// </summary>
        public static ILogger Loggi => Core.AppLog.Logger;

        /// <summary>
        /// Returns the %ProgramData%\%AppName%\logs\Logger_Year-Month-Day.db file path.
        /// </summary>
        public static string LoggerPath => Core.AppPaths.LoggerPath;
        #endregion

        #region Settings
        /// <summary>
        /// Settings de la consola TI. Se guardan en config (solo SYSTEM/Admins),
        /// porque el esquema heredado puede contener UserData.Password.
        /// </summary>
        public static string SettingsPath => Core.AppPaths.SettingsPath;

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
        public static string ProgramDataAppPath => Core.AppPaths.ProgramDataAppPath;
        public static string PolicyPath => Core.AppPaths.PolicyPath;
        public static string ConfigPath => Core.AppPaths.ConfigPath;
        public static string LogsPath => Core.AppPaths.LogsPath;
        public static string AuditPath => Core.AppPaths.AuditPath;
        public static string StatePath => Core.AppPaths.StatePath;
        public static string TelemetryPath => Core.AppPaths.TelemetryPath;
        public static string RuntimeCompatPath => Core.AppPaths.RuntimeCompatPath;
        public static string IfeoTrackedPath => Core.AppPaths.IfeoTrackedPath;
        public static string ServiceCredentialsPath => Core.AppPaths.ServiceCredentialsPath;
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
        public static string ProgramData => Core.AppPaths.ProgramData;
        /// <summary>
        /// Returns the Users\Public\Documents\%AppName% Path
        /// </summary>
        public static string PublicDocumentsWithAssemblyName => Core.AppPaths.PublicDocumentsWithAssemblyName;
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
        /// Returns only the path of the application.
        /// </summary>
        public static string BasePath => Core.AppPaths.BasePath;

        /// <summary>
        /// Returns the file path of the application.
        /// </summary>
        public static string ExecutablePath => Core.AppPaths.ExecutablePath;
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
