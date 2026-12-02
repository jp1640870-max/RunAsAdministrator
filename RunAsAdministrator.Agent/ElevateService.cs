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
            // las ACLs si el instalador no las aplicó o si un archivo antiguo
            // conserva una DACL amplia. Si no se puede asegurar, no se inicia.
            Core.ProtectedPaths.EnsureDirectories();
            AppLog.Logger.Information("Servicio RunAsAdministrator iniciado");
            PipeServer.Start();
        }

        protected override void OnStop()
        {
            AppLog.Logger.Information("Servicio RunAsAdministrator detenido");
            PipeServer.Stop();
        }
    }
}
