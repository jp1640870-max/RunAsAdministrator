using System;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using RunAsAdministrator.Contracts;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Service
{
    /// <summary>
    /// Servidor de named pipe para operaciones administrativas.
    /// </summary>
    public static class AdminPipeServer
    {
        private static CancellationTokenSource _cts;
        private static SemaphoreSlim _semaphore;

        public static void Start()
        {
            _cts = new CancellationTokenSource();
            _semaphore = new SemaphoreSlim(2, 2);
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
                        PipeNames.AdminPipe,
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
                            var busy = AdminResponse.Fail(IpcErrorCode.Busy, "Máximo de conexiones concurrentes alcanzado");
                            await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(busy), token);
                            continue;
                        }

                        try
                        {
                            string requestJson = await FrameProtocol.ReadFrameAsync(server, IpcLimits.AdminMaxMessageSize, token);
                            if (string.IsNullOrEmpty(requestJson))
                            {
                                continue;
                            }

                            string clientSid;
                            bool isAdmin;
                            GetClientIdentity(server, out clientSid, out isAdmin);
                            if (!isAdmin)
                            {
                                Telemetry.Record("admin_denied", string.Empty, string.Empty, clientSid, string.Empty, "cliente no elevado");
                                var unauthorized = AdminResponse.Fail(IpcErrorCode.Unauthorized, "Acceso denegado. Requiere privilegios administrativos elevados.");
                                await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(unauthorized), token);
                                continue;
                            }

                            var envelope = JsonSerializer.Deserialize<IpcEnvelope>(requestJson);
                            if (envelope == null || string.IsNullOrEmpty(envelope.Operation))
                            {
                                var invalid = AdminResponse.Fail(IpcErrorCode.InvalidRequest, "Solicitud inválida");
                                await FrameProtocol.WriteFrameAsync(server, JsonSerializer.Serialize(invalid), token);
                                continue;
                            }

                            var response = HandleAdminOperation(envelope.Operation, envelope.Payload, clientSid);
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
                    AppLog.Logger.Error(ex, "Error en AdminPipeServer: {Message}", ex.Message);
                    await Task.Delay(500, token);
                }
            }
        }

        private static AdminResponse HandleAdminOperation(string operation, JsonElement payload, string clientSid)
        {
            try
            {
                switch (operation)
                {
                    case "getStatus":
                    case "getServiceStatus":
                        return AdminResponse.Success(GetServiceStatus());

                    case "getPolicy":
                        return AdminResponse.Success(GetPolicy());

                    case "savePolicy":
                        return SavePolicy(payload, clientSid);

                    case "getAudit":
                        return AdminResponse.Success(GetAudit(payload));

                    case "getAlerts":
                        return AdminResponse.Success(AuditStore.GetAlerts());

                    case "exportAuditCsv":
                        Telemetry.Record("admin_export_audit", string.Empty, string.Empty, clientSid, string.Empty, "ok");
                        return AdminResponse.Success(new { csv = AuditStore.ExportCsv() });

                    case "controlService":
                        var controlResponse = ControlService(payload);
                        string action = payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("action", out JsonElement a)
                            ? (a.GetString() ?? string.Empty)
                            : string.Empty;
                        Telemetry.Record("admin_control_service", string.Empty, string.Empty, clientSid, string.Empty,
                            (controlResponse.Ok ? "ok " : "fail ") + action);
                        return controlResponse;

                    default:
                        return AdminResponse.Fail(IpcErrorCode.NotFound, "Operación no encontrada");
                }
            }
            catch (Exception ex)
            {
                AppLog.Logger.Error(ex, "Error ejecutando operación admin {Operation}", operation);
                return AdminResponse.Fail(IpcErrorCode.Internal, "Error interno del agente");
            }
        }

        private static ServiceStatus GetServiceStatus()
        {
            bool policyValid = PolicyReader.TryLoadVerified(out PolicyDocument doc, out _);
            string status = "unknown";
            try
            {
                using (var sc = new ServiceController("RunAsAdministratorService"))
                {
                    status = sc.Status.ToString();
                }
            }
            catch
            {
                status = "unavailable";
            }

            return new ServiceStatus
            {
                Status = status,
                CredentialsPresent = ServiceCredentials.Exists,
                PolicyValid = policyValid,
                PolicyId = doc?.PolicyId ?? string.Empty,
                PolicyVersion = doc?.PolicyVersion ?? 0,
                PolicyIssuedBy = doc?.IssuedBy ?? string.Empty
            };
        }

        private static PolicyInfo GetPolicy()
        {
            if (PolicyReader.TryLoadVerified(out PolicyDocument doc, out _))
            {
                return new PolicyInfo
                {
                    PolicyVersion = doc.PolicyVersion,
                    PolicyId = doc.PolicyId,
                    IssuedBy = doc.IssuedBy,
                    IssuedAt = doc.IssuedAt,
                    AppCount = doc.Apps?.Count ?? 0
                };
            }
            return new PolicyInfo();
        }

        private static AdminResponse SavePolicy(JsonElement payload, string clientSid)
        {
            try
            {
                string policyJson = payload.ValueKind == JsonValueKind.Undefined
                    ? string.Empty
                    : payload.GetRawText();
                var doc = JsonSerializer.Deserialize<PolicyDocument>(policyJson);
                if (doc == null)
                {
                    return AdminResponse.Fail(IpcErrorCode.InvalidRequest, "Política inválida");
                }

                if (!PolicyStore.TrySaveSigned(doc, out string reason, clientSid))
                {
                    Telemetry.Record("admin_save_policy_failed", string.Empty, string.Empty, clientSid, string.Empty, reason);
                    return AdminResponse.Fail(IpcErrorCode.PolicyInvalid, reason);
                }

                Telemetry.Record("admin_save_policy", string.Empty, string.Empty, clientSid, string.Empty, "ok");
                return AdminResponse.Success(new { message = "Política guardada y firmada" });
            }
            catch (Exception ex)
            {
                AppLog.Logger.Error(ex, "Error guardando política");
                return AdminResponse.Fail(IpcErrorCode.Internal, "No se pudo guardar la política");
            }
        }

        private static AuditPage GetAudit(JsonElement payload)
        {
            int offset = 0;
            int limit = 100;
            if (payload.ValueKind == JsonValueKind.Object)
            {
                if (payload.TryGetProperty("offset", out JsonElement o) && o.TryGetInt32(out int parsedOffset))
                {
                    offset = parsedOffset;
                }
                if (payload.TryGetProperty("limit", out JsonElement l) && l.TryGetInt32(out int parsedLimit))
                {
                    limit = parsedLimit;
                }
            }
            return AuditStore.ReadPage(offset, limit);
        }

        private static AdminResponse ControlService(JsonElement payload)
        {
            string action = string.Empty;
            if (payload.ValueKind == JsonValueKind.Object && payload.TryGetProperty("action", out JsonElement a))
            {
                action = a.GetString() ?? string.Empty;
            }

            try
            {
                using (var sc = new ServiceController("RunAsAdministratorService"))
                {
                    if (string.Equals(action, "start", StringComparison.OrdinalIgnoreCase))
                    {
                        if (sc.Status != ServiceControllerStatus.Running)
                        {
                            sc.Start();
                            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
                        }
                        return AdminResponse.Success(new { status = sc.Status.ToString() });
                    }

                    if (string.Equals(action, "stop", StringComparison.OrdinalIgnoreCase))
                    {
                        // Detener el propio servicio desde una petición puede cortar la respuesta.
                        // Se acepta la orden y el servicio se detiene en segundo plano.
                        Task.Run(() =>
                        {
                            try
                            {
                                using (var stop = new ServiceController("RunAsAdministratorService"))
                                {
                                    stop.Stop();
                                }
                            }
                            catch { }
                        });
                        return AdminResponse.Success(new { status = "STOP_PENDING" });
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Logger.Warning(ex, "No se pudo controlar el servicio: {Message}", ex.Message);
                return AdminResponse.Fail(IpcErrorCode.Internal, "No se pudo controlar el servicio");
            }

            return AdminResponse.Fail(IpcErrorCode.InvalidRequest, "Acción no válida");
        }

        private static void GetClientIdentity(NamedPipeServerStream server, out string sid, out bool isAdmin)
        {
            string clientSid = string.Empty;
            bool admin = false;
            try
            {
                server.RunAsClient(() =>
                {
                    using (var id = WindowsIdentity.GetCurrent())
                    {
                        clientSid = id.User?.Value ?? string.Empty;
                        admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                    }
                });
            }
            catch
            {
                admin = false;
            }
            sid = clientSid;
            isAdmin = admin;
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
            return security;
        }
    }
}
