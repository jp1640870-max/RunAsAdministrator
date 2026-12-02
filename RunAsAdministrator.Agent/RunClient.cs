using System;
using System.IO.Pipes;
using System.Text;
using System.Threading.Tasks;
using RunAsAdministrator.Contracts;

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
            if (!Core.PolicyReader.TryLoadVerified(out Core.PolicyDocument doc, out string polReason))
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
            try
            {
                using (var pipe = new NamedPipeClientStream(".", PipeNames.ElevationPipe, PipeDirection.InOut))
                {
                    pipe.Connect(IpcLimits.ConnectionTimeoutMs);

                    var request = new ElevationRequest { AppId = appId, Args = args ?? string.Empty };
                    var envelope = IpcEnvelope.CreateRequest("elevate", request);
                    string json = System.Text.Json.JsonSerializer.Serialize(envelope);

                    // Enviar petición
                    byte[] payload = Encoding.UTF8.GetBytes(json);
                    byte[] len = BitConverter.GetBytes(payload.Length);
                    pipe.Write(len, 0, len.Length);
                    if (payload.Length > 0) 
                        pipe.Write(payload, 0, payload.Length);
                    pipe.Flush();

                    // Recibir respuesta
                    byte[] lenBuf = new byte[4];
                    int read = pipe.Read(lenBuf, 0, lenBuf.Length);
                    if (read <= 0) return 1;

                    int len = BitConverter.ToInt32(lenBuf, 0);
                    if (len < 0 || len > IpcLimits.ElevationMaxMessageSize) return 1;
                    
                    byte[] responsePayload = new byte[len];
                    read = pipe.Read(responsePayload, 0, responsePayload.Length);
                    if (read <= 0) return 1;

                    string respJson = Encoding.UTF8.GetString(responsePayload);
                    var resp = System.Text.Json.JsonSerializer.Deserialize<PipeResponse>(respJson);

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
    }
}