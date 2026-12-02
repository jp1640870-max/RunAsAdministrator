using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using RunAsAdministrator.Contracts;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Service
{
    /// <summary>
    /// Servidor de named pipe para elevación con seguridad mejorada.
    /// </summary>
    public static class ElevationPipeServer
    {
        private static CancellationTokenSource? _cts;
        private static SemaphoreSlim? _semaphore;

        public static void Start()
        {
            _cts = new CancellationTokenSource();
            _semaphore = new SemaphoreSlim(IpcLimits.MaxConcurrentElevationConnections, IpcLimits.MaxConcurrentElevationConnections);
            Task.Run(() => ListenLoop(_cts.Token));
        }

        public static void Stop()
        {
            _cts?.Cancel();
            _semaphore?.Dispose();
        }

        private static async Task ListenLoop(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    using (var server = NamedPipeServerStreamAcl.Create(
                        PipeNames.ElevationPipe,
                        PipeDirection.InOut,
                        NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        0,
                        0,
                        CreatePipeSecurity()))
                    {
                        // Esperar conexión con timeout
                        var connectTask = server.WaitForConnectionAsync(token);
                        var timeoutTask = Task.Delay(IpcLimits.ConnectionTimeoutMs, token);
                        
                        if (await Task.WhenAny(connectTask, timeoutTask) == timeoutTask)
                        {
                            continue; // Timeout de conexión
                        }
                        
                        await connectTask;
                        
                        // Limitar concurrencia
                        if (!await _semaphore.WaitAsync(0, token))
                        {
                            // Rechazar conexión si se alcanzó el límite
                            var errorResponse = IpcEnvelope.CreateError(string.Empty, IpcErrorCode.Busy, "Máximo de conexiones concurrentes alcanzado");
                            await FrameProtocol.WriteFrameAsync(server, 
                                System.Text.Json.JsonSerializer.Serialize(errorResponse), token);
                            continue;
                        }
                        
                        try
                        {
                            string? requestJson = await FrameProtocol.ReadFrameAsync(server, IpcLimits.ElevationMaxMessageSize, token);
                            
                            if (string.IsNullOrEmpty(requestJson))
                                continue;
                                
                            // Identidad REAL del operador vía impersonación
                            string caller = GetCallerIdentity(server);
                            
                            var elevationRequest = System.Text.Json.JsonSerializer.Deserialize<ElevationRequest>(requestJson) ?? 
                                new ElevationRequest();
                            
                            PipeResponse response;
                            if (string.IsNullOrWhiteSpace(caller))
                            {
                                response = new PipeResponse
                                {
                                    Ok = false,
                                    Reason = "No se pudo determinar la identidad del operador (impersonación fallida).",
                                    AppId = elevationRequest.AppId
                                };
                            }
                            else
                            {
                                // Usar solo el identificador de llamada obtenido mediante impersonación;
                                // no se acepta el campo caller del cliente como autenticación.
                                response = HandleElevation(elevationRequest, caller);
                            }

                            var jsonResponse = System.Text.Json.JsonSerializer.Serialize(response);
                            await FrameProtocol.WriteFrameAsync(server, jsonResponse, token);
                        }
                        finally
                        {
                            _semaphore.Release();
                        }
                    }
                }
                catch (OperationCanceledException) { /* shutdown */ }
                catch (Exception ex)
                {
                    AppLog.Logger.Error(ex, "Error en ElevationPipeServer: {Message}", ex.Message);
                    await Task.Delay(500, token);
                }
            }
        }

        private static PipeResponse HandleElevation(ElevationRequest request, string caller)
        {
            bool ok = Core.Elevator.TryElevateById(request.AppId, request.Args, caller, out string reason);
            return new PipeResponse
            {
                Ok = ok,
                Reason = reason,
                AppId = request.AppId,
                AppName = string.Empty // Se completará en la lógica de elevación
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
                        result = id.Name ?? string.Empty;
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