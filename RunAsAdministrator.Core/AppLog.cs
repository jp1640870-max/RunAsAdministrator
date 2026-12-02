using Serilog;
using System;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Logger técnico compartido por Core y Agent. Solo escribe si el proceso es
    /// elevado/SYSTEM y el almacén local ya está endurecido.
    /// </summary>
    public static class AppLog
    {
        private static readonly object StorageLock = new object();
        private static bool _storageReady;

        public static ILogger Logger
        {
            get
            {
                if (!AdminGuard.IsAdministrator() && !AdminGuard.IsSystem())
                    return new LoggerConfiguration().CreateLogger();

                if (!EnsureStorage())
                    return new LoggerConfiguration().CreateLogger();

                try
                {
                    return new LoggerConfiguration()
                        .WriteTo.LiteDB(AppPaths.LoggerPath)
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
                    ProtectedPaths.EnsureDirectories();
                    _storageReady = true;
                    return true;
                }
                catch
                {
                    return false;
                }
            }
        }
    }
}
