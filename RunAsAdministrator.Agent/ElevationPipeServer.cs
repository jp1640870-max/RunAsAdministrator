using System;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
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
        private static CancellationTokenSource _cts;
        private static SemaphoreSlim _semaphore;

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
                        var connectTask = server.WaitForConnectionAsync(token);
                        var timeoutTask = Task.Delay(IpcLimits.ConnectionTimeoutMs, token);

                        if (await Task.WhenAny(connectTask, timeoutTask) == timeoutTask)
                        {
                            continue;
                        }

                        await connectTask;

                        if (!await _semaphore.WaitAsync(0, token))
                        {
                            var busy = IpcEnvelope.CreateError(string.Empty, IpcErrorCode.Busy, "Máximo de conexiones concurrentes alcanzado");
                            await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(busy), token);
                            continue;
                        }

                        try
                        {
                            string requestJson = await FrameProtocol.ReadFrameAsync(server, IpcLimits.ElevationMaxMessageSize, token);
                            if (string.IsNullOrEmpty(requestJson))
                            {
                                continue;
                            }

                            string callerSid = GetCallerSid(server);

                            var envelope = JsonSerializer.Deserialize<IpcEnvelope>(requestJson);
                            if (envelope == null || !string.Equals(envelope.Operation, "elevate", StringComparison.OrdinalIgnoreCase))
                            {
                                var invalid = IpcEnvelope.CreateError(envelope?.RequestId ?? string.Empty, IpcErrorCode.InvalidRequest, "Operación inválida");
                                await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(invalid), token);
                                continue;
                            }

                            ElevationRequest elevationRequest;
                            try
                            {
                                elevationRequest = envelope.Payload.ValueKind == JsonValueKind.Undefined
                                    ? new ElevationRequest()
                                    : JsonSerializer.Deserialize<ElevationRequest>(envelope.Payload.GetRawText()) ?? new ElevationRequest();
                            }
                            catch
                            {
                                var invalid = IpcEnvelope.CreateError(envelope.RequestId, IpcErrorCode.InvalidRequest, "Payload inválido");
                                await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(invalid), token);
                                continue;
                            }

                            PipeResponse response;
                            if (string.IsNullOrWhiteSpace(callerSid))
                            {
                                response = new PipeResponse
                                {
                                    Ok = false,
                                    Reason = "No se pudo determinar la identidad del operador (impersonación fallida).",
                                    AppId = elevationRequest.AppId
                                };
                            }
                            else if (string.IsNullOrWhiteSpace(elevationRequest.AppId)
                                     || elevationRequest.AppId.Length > IpcLimits.MaxAppIdLength
                                     || (elevationRequest.Args ?? string.Empty).Length > IpcLimits.MaxArgsLength)
                            {
                                response = new PipeResponse
                                {
                                    Ok = false,
                                    Reason = "Solicitud fuera de los límites permitidos.",
                                    AppId = elevationRequest.AppId
                                };
                            }
                            else
                            {
                                response = HandleElevation(elevationRequest, callerSid);
                            }

                            await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(response), token);
                        }
                        finally
                        {
                            _semaphore.Release();
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    // shutdown
                }
                catch (Exception ex)
                {
                    AppLog.Logger.Error(ex, "Error en ElevationPipeServer: {Message}", ex.Message);
                    await Task.Delay(500, token);
                }
            }
        }

        private static PipeResponse HandleElevation(ElevationRequest request, string callerSid)
        {
            bool ok = Core.Elevator.TryElevateById(request.AppId, request.Args, callerSid, out string reason);
            return new PipeResponse
            {
                Ok = ok,
                Reason = reason,
                AppId = request.AppId,
                AppName = string.Empty
            };
        }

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

        private static string GetCallerSid(NamedPipeServerStream server)
        {
            try
            {
                string sid = string.Empty;
                server.RunAsClient(() =>
                {
                    using (var id = WindowsIdentity.GetCurrent())
                    {
                        sid = id.User?.Value ?? string.Empty;
                    }
                });
                return sid;
            }
            catch
            {
                return string.Empty;
            }
        }
    }
}
