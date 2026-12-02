using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Service
{
    /// <summary>
    /// Servidor de named pipe que escucha peticiones de elevación de los clientes
    /// (CLI --run o shim IFEO). Usa impersonación para conocer la identidad REAL
    /// del operador (B2: users[]), que es lo único de confianza - nunca se acepta
    /// un usuario enviado por el cliente.
    /// </summary>
    public static class PipeServer
    {
        private static CancellationTokenSource _cts;

        public static void Start()
        {
            _cts = new CancellationTokenSource();
            Task.Run(() => ListenLoop(_cts.Token));
        }

        public static void Stop()
        {
            _cts?.Cancel();
        }

        private static void ListenLoop(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    using (var server = NamedPipeServerStreamAcl.Create(
                        PipeProtocol.PipeName,
                        PipeDirection.InOut,
                        NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        0,
                        0,
                        CreatePipeSecurity()))
                    {
                        server.WaitForConnectionAsync(token).GetAwaiter().GetResult();

                        string requestJson = PipeProtocol.ReadMessage(server);

                        // Identidad REAL del operador vía impersonación del pipe (B2).
                        // El servicio NUNCA confía en el usuario enviado por el cliente:
                        // si la impersonación falla, se deniega (no se acepta el valor del cliente).
                        string caller = GetCallerIdentity(server);

                        var request = PipeResponse.DeserializeRequest(requestJson) ?? new PipeRequest();

                        PipeResponse response;
                        if (string.IsNullOrWhiteSpace(caller))
                        {
                            response = new PipeResponse
                            {
                                Ok = false,
                                Reason = "No se pudo determinar la identidad del operador (impersonación fallida).",
                                AppId = request.AppId
                            };
                        }
                        else if (string.IsNullOrWhiteSpace(request.AppId)
                                 || request.AppId.Length > IpcLimits.MaxAppIdLength
                                 || (request.Args ?? string.Empty).Length > IpcLimits.MaxArgsLength)
                        {
                            response = new PipeResponse
                            {
                                Ok = false,
                                Reason = "Solicitud fuera de los límites permitidos.",
                                AppId = request.AppId
                            };
                        }
                        else
                        {
                            request.Caller = caller;
                            response = HandleElevation(request);
                        }

                        PipeProtocol.WriteMessage(server, PipeResponse.Serialize(response));
                    }
                }
                catch (OperationCanceledException) { /* shutdown */ }
                catch (Exception ex)
                {
                    AppLog.Logger.Error(ex, "PipeServer error: {Message}", ex.Message);
                    Thread.Sleep(500);
                }
            }
        }

        private static PipeResponse HandleElevation(PipeRequest request)
        {
            bool ok = Core.Elevator.TryElevateById(request.AppId, request.Args, request.Caller, out string reason);
            return new PipeResponse
            {
                Ok = ok,
                Reason = reason,
                AppId = request.AppId,
                AppName = string.Empty
            };
        }

        /// <summary>
        /// ACL del pipe: SYSTEM y administradores con control total; usuarios
        /// autenticados con lectura/escritura para poder CONECTAR (los devs no son
        /// admin). No se concede CreateNewInstance a los usuarios.
        /// </summary>
        private static PipeSecurity CreatePipeSecurity()
        {
            var security = new PipeSecurity();
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            return security;
        }

        private static string GetCallerIdentity(NamedPipeServerStream server)
        {
            try
            {
                string result = string.Empty;
                server.RunAsClient(() =>
                {
                    using (var id = WindowsIdentity.GetCurrent())
                    {
                        result = id.User?.Value ?? string.Empty;
                    }
                });
                return result;
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
