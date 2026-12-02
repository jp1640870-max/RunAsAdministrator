using System;

namespace RunAsAdministrator.Contracts
{
    /// <summary>
    /// Límites de tamaño y configuración para IPC.
    /// </summary>
    public static class IpcLimits
    {
        /// <summary>Máximo de bytes por trama de elevación.</summary>
        public const int ElevationMaxMessageSize = 64 * 1024; // 64 KiB

        /// <summary>Máximo de caracteres en appId.</summary>
        public const int MaxAppIdLength = 128;

        /// <summary>Máximo de bytes en argumentos.</summary>
        public const int MaxArgsLength = 32 * 1024; // 32 KiB

        /// <summary>Máximo de bytes por trama de administración.</summary>
        public const int AdminMaxMessageSize = 1024 * 1024; // 1 MiB

        /// <summary>Máximo de bytes por trama del pipe legacy (compatibilidad).</summary>
        public const int LegacyMaxMessageSize = 1024 * 1024; // 1 MiB

        /// <summary>Número máximo de conexiones concurrentes para elevación.</summary>
        public const int MaxConcurrentElevationConnections = 8;

        /// <summary>Tiempo máximo de espera para conexión (ms).</summary>
        public const int ConnectionTimeoutMs = 3000;

        /// <summary>Tiempo máximo de espera para lectura/escritura (ms).</summary>
        public const int IoTimeoutMs = 10000; // 10 segundos

        /// <summary>Tiempo máximo de espera para operación admin (ms).</summary>
        public const int AdminOperationTimeoutMs = 30000; // 30 segundos
    }

    /// <summary>
    /// Nombres de pipes IPC.
    /// </summary>
    public static class PipeNames
    {
        /// <summary>Pipe para elevación</summary>
        public const string ElevationPipe = "RunAsAdministrator.Elevation.v1";

        /// <summary>Pipe para operaciones administrativas</summary>
        public const string AdminPipe = "RunAsAdministrator.Admin.v1";

        /// <summary>Pipe legacy para compatibilidad (transicional)</summary>
        public const string LegacyPipe = "RunAsAdministratorElevate";
    }
}