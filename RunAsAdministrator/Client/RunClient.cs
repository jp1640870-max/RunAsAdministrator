using System;
using System.IO;
using System.IO.Pipes;
using System.Text;

namespace RunAsAdministrator.Client
{
    /// <summary>
    /// Cliente mínimo que habla con el servicio por named pipe. Usado por:
    ///  - Modo CLI:   RunAsAdministrator.exe --run <appId> [args]   (dev, sin UI)
    ///  - Modo shim:  RunAsAdministrator.exe --shim <path.exe> [args]  (IFEO)
    /// El cliente NO valida nada (eso lo hace el servicio, que es la única fuente
    /// de confianza y conoce la identidad real del operador por impersonación).
    /// </summary>
    public static class RunClient
    {
        /// <summary>Modo CLI: devuelve 0=ok, 1=denegado/error.</summary>
        public static int RunById(string appId, string args)
        {
            return SendAndReport(appId, args);
        }

        /// <summary>
        /// Modo shim (IFEO): recibe la ruta real del exe. La resuelve a un appId
        /// consultando la política y la eleva. Si el path no está en la whitelist,
        /// deniega (IFEO solo debe enrutar apps aprobadas, pero no confiamos en eso).
        /// </summary>
        public static int RunByPath(string exePath, string args)
        {
            // Resolver path -> appId usando la política verificada
            if (!Core.PolicyStore.TryLoadVerified(out Core.PolicyDocument doc, out string polReason))
            {
                Console.Error.WriteLine("Política inválida: " + polReason);
                return 1;
            }

            string full = System.IO.Path.GetFullPath(exePath ?? string.Empty);
            Core.PolicyApp match = doc.Apps.Find(a =>
                string.Equals(System.IO.Path.GetFullPath(a.Path), full, StringComparison.OrdinalIgnoreCase));

            if (match == null)
            {
                Console.Error.WriteLine("Ruta no está en la whitelist: " + full);
                return 1;
            }

            return SendAndReport(match.Id, args);
        }

        private static int SendAndReport(string appId, string args)
        {
            string caller = WindowsIdentityCompat();
            try
            {
                using (var pipe = new NamedPipeClientStream(".", Service.PipeProtocol.PipeName, PipeDirection.InOut))
                {
                    pipe.Connect(3000);
                    var request = new Service.PipeRequest { AppId = appId, Args = args ?? string.Empty, Caller = caller };
                    Service.PipeProtocol.WriteMessage(pipe, Service.PipeResponse.Serialize(request));

                    string respJson = Service.PipeProtocol.ReadMessage(pipe);
                    var resp = Service.PipeResponse.Deserialize(respJson);
                    if (resp != null && resp.Ok)
                    {
                        Console.WriteLine($"Elevado OK: {resp.AppName} ({appId})");
                        return 0;
                    }
                    Console.Error.WriteLine("Denegado: " + (resp?.Reason ?? "sin respuesta"));
                    return 1;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("No se pudo contactar al servicio: " + ex.Message);
                return 1;
            }
        }

        private static string WindowsIdentityCompat()
        {
            try
            {
                using (var id = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    return id.Name ?? string.Empty;
                }
            }
            catch
            {
                return Environment.UserDomainName + "\\" + Environment.UserName;
            }
        }
    }
}
