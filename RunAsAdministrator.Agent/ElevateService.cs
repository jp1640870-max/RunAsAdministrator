using System;
using System.ServiceProcess;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Service
{
    /// <summary>
    /// Servicio de Windows que aloja el servidor de named pipe y eleva las apps
    /// de la whitelist con las credenciales guardadas. Corre como SYSTEM.
    /// Se inicia con: RunAsAdministrator.exe --service
    /// </summary>
    public class ElevateService : ServiceBase
    {
        public ElevateService()
        {
            ServiceName = "RunAsAdministratorService";
            CanStop = true;
            CanPauseAndContinue = false;
            AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            // El servicio corre como SYSTEM: es el único punto que puede reparar
            // las ACLs si el instalador no las aplica o si un archivo antiguo
            // conserva una DACL amplia. Si no se puede asegurar, no se inicia.
            Core.ProtectedPaths.EnsureDirectories();
            AuditStore.Compact();
            AuditStore.StartRetentionTimer();
            AppLog.Logger.Information("Servicio RunAsAdministrator iniciado");
            // Protocolo legacy (RunAsAdministratorElevate) para no romper la UI WPF
            // ni los shims existentes durante la migración a AdminApi.
            PipeServer.Start();
            ElevationPipeServer.Start();
            AdminPipeServer.Start();
        }

        protected override void OnStop()
        {
            AppLog.Logger.Information("Servicio RunAsAdministrator detenido");
            PipeServer.Stop();
            ElevationPipeServer.Stop();
            AdminPipeServer.Stop();
            AuditStore.StopRetentionTimer();
        }
    }
}
