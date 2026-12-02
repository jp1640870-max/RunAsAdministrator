using System;
using System.IO;
using System.IO.Pipes;
using System.Text.Json;
using System.Threading;
using RunAsAdministrator.Contracts;
using RunAsAdministrator.Service;

namespace RunAsAdministrator.Client
{
    /// <summary>
    /// Cliente mínimo que habla con el servicio por named pipe. Usado por:
    ///  - Modo CLI:   RunAsAdministrator.exe --run &lt;appId&gt; [args]   (dev, sin UI)
    ///  - Modo shim:  RunAsAdministrator.exe --shim &lt;path.exe&gt; [args]  (IFEO)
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
            if (!Core.PolicyReader.TryLoadVerified(out PolicyDocument doc, out string polReason))
            {
                Console.Error.WriteLine("Política inválida: " + polReason);
                return 1;
            }

            string full = Path.GetFullPath(exePath ?? string.Empty);
            PolicyApp match = doc.Apps.Find(a =>
                string.Equals(Path.GetFullPath(a.Path), full, StringComparison.OrdinalIgnoreCase));

            if (match == null)
            {
                Console.Error.WriteLine("Ruta no está en la whitelist: " + full);
                return 1;
            }

            return SendAndReport(match.Id, args);
        }

        private static int SendAndReport(string appId, string args)
        {
            try
            {
                using (var pipe = new NamedPipeClientStream(".", PipeNames.ElevationPipe, PipeDirection.InOut, PipeOptions.Asynchronous))
                {
                    pipe.Connect(IpcLimits.ConnectionTimeoutMs);

                    var request = new ElevationRequest { AppId = appId, Args = args ?? string.Empty };
                    var envelope = IpcEnvelope.CreateRequest("elevate", request);
                    string json = JsonSerializer.Serialize(envelope);

                    FrameProtocol.WriteFrameAsync(pipe, json, CancellationToken.None).GetAwaiter().GetResult();
                    string responseJson = FrameProtocol.ReadFrameAsync(pipe, IpcLimits.ElevationMaxMessageSize, CancellationToken.None)
                        .GetAwaiter().GetResult();

                    var response = string.IsNullOrEmpty(responseJson)
                        ? null
                        : JsonSerializer.Deserialize<PipeResponse>(responseJson);

                    if (response != null && response.Ok)
                    {
                        Console.WriteLine($"Elevado OK: {response.AppName} ({appId})");
                        return 0;
                    }

                    Console.Error.WriteLine("Denegado: " + (response?.Reason ?? "sin respuesta"));
                    return 1;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("No se pudo contactar al servicio: " + ex.Message);
                return 1;
            }
        }
    }
}
