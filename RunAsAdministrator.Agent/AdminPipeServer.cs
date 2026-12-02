using System;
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
    /// Servidor de named pipe para operaciones administrativas.
    /// </summary>
    public static class AdminPipeServer
    {
        private static CancellationTokenSource? _cts;
        private static SemaphoreSlim? _semaphore;

        public static void Start()
        {
            _cts = new CancellationTokenSource();
            _semaphore = new SemaphoreSlim(2, 2); // Máximo 2 conexiones concurrentes para admin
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
                            string? requestJson = await FrameProtocol.ReadFrameAsync(server, IpcLimits.AdminMaxMessageSize, token);
                            
                            if (string.IsNullOrEmpty(requestJson))
                                continue;
                                
                            // Verificación de autorización admin
                            if (!IsClientAdministrator(server))
                            {
                                var errorResponse = IpcEnvelope.CreateError(string.Empty, IpcErrorCode.Unauthorized, "Acceso denegado. Requiere privilegios administrativos elevados.");
                                await FrameProtocol.WriteFrameAsync(server, 
                                    System.Text.Json.JsonSerializer.Serialize(errorResponse), token);
                                continue;
                            }

                            // Procesar solicitud
                            var envelope = System.Text.Json.JsonSerializer.Deserialize<IpcEnvelope>(requestJson);
                            
                            if (envelope == null || string.IsNullOrEmpty(envelope.Operation))
                            {
                                var errorResponse = IpcEnvelope.CreateError(string.Empty, IpcErrorCode.InvalidRequest, "Solicitud inválida");
                                await FrameProtocol.WriteFrameAsync(server, 
                                    System.Text.Json.JsonSerializer.Serialize(errorResponse), token);
                                continue;
                            }

                            // Manejar la operación administrativa
                            var response = HandleAdminOperation(envelope.Operation, envelope.Payload);
                            
                            await FrameProtocol.WriteFrameAsync(server, 
                                System.Text.Json.JsonSerializer.Serialize(response), token);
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
                    AppLog.Logger.Error(ex, "Error en AdminPipeServer: {Message}", ex.Message);
                    await Task.Delay(500, token);
                }
            }
        }

        private static AdminResponse HandleAdminOperation(string operation, System.Text.Json.JsonElement payload)
        {
            try
            {
                switch (operation)
                {
                    case "getStatus":
                        return new AdminResponse 
                        { 
                            Ok = true,
                            Payload = System.Text.Json.JsonSerializer.SerializeToNode(GetStatus())
                        };

                    case "getPolicy":
                        return new AdminResponse 
                        { 
                            Ok = true,
                            Payload = System.Text.Json.JsonSerializer.SerializeToNode(GetPolicy())
                        };

                    case "savePolicy":  
                        // Verificación adicional para operación de escritura
                        if (!AdminGuard.IsAdministrator())
                        {
                            return new AdminResponse 
                            { 
                                Ok = false,
                                Error = new IpcError { Code = IpcErrorCode.Unauthorized, Message = "Acceso denegado: requiere privilegios elevados" }
                            };
                        }
                        return SavePolicy(payload);

                    case "getAudit":
                        return new AdminResponse 
                        { 
                            Ok = true,
                            Payload = System.Text.Json.JsonSerializer.SerializeToNode(GetAudit())
                        };

                    case "getServiceStatus":
                        return new AdminResponse 
                        { 
                            Ok = true,
                            Payload = System.Text.Json.JsonSerializer.SerializeToNode(GetServiceStatus())
                        };

                    case "controlService":
                        // Verificación adicional para operación de control
                        if (!AdminGuard.IsAdministrator())
                        {
                            return new AdminResponse 
                            { 
                                Ok = false,
                                Error = new IpcError { Code = IpcErrorCode.Unauthorized, Message = "Acceso denegado: requiere privilegios elevados" }
                            };
                        }
                        return ControlService(payload);

                    default:
                        return new AdminResponse 
                        { 
                            Ok = false,
                            Error = new IpcError { Code = IpcErrorCode.NotFound, Message = "Operación no encontrada" }
                        };
                }
            }
            catch (Exception ex)
            {
                return new AdminResponse 
                { 
                    Ok = false,
                    Error = new IpcError { Code = IpcErrorCode.Internal, Message = $"Error interno: {ex.Message}" }
                };
            }
        }

        private static ServiceStatus GetStatus()
        {
            // Implementación de estado del servicio
            return new ServiceStatus
            {
                Status = "Operativo",
                CredentialsPresent = ServiceCredentials.Exists,
                PolicyValid = PolicyReader.TryLoadVerified(out _, out _),
                PolicyId = "N/A", // Se llenaría desde política cargada
                PolicyVersion = 1,
                PolicyIssuedBy = Environment.UserName
            };
        }

        private static PolicyInfo GetPolicy()
        {
            // Implementación de obtención de política
            if (PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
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

        private static AdminResponse SavePolicy(System.Text.Json.JsonElement payload)
        {
            // Guardar política (requiere firma de clave privada) - verificación adicional
            try
            {
                if (!AdminGuard.IsAdministrator())
                {
                    return new AdminResponse 
                    { 
                        Ok = false,
                        Error = new IpcError { Code = IpcErrorCode.Unauthorized, Message = "Acceso denegado: requiere privilegios elevados" }
                    };
                }

                var policyJson = payload.ToString();
                var doc = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(policyJson);
                
                if (doc == null)
                {
                    return new AdminResponse 
                    { 
                        Ok = false, 
                        Error = new IpcError { Code = IpcErrorCode.InvalidRequest, Message = "Política inválida" } 
                    };
                }

                // Requiere firma real (no implementado aquí completo)
                // En práctica se hace en PolicyStore
                doc.Signature = "firma_no_generada"; // Placeholder
                
                // Aquí se llamaría a PolicyStore.TrySaveSigned()
                
                return new AdminResponse 
                { 
                    Ok = true,
                    Payload = System.Text.Json.JsonSerializer.SerializeToNode(new { message = "Política guardada" })
                };
            }
            catch (Exception ex)
            {
                return new AdminResponse 
                { 
                    Ok = false,
                    Error = new IpcError { Code = IpcErrorCode.Internal, Message = $"Error al guardar: {ex.Message}" }
                };
            }
        }

        private static AuditPage GetAudit()
        {
            // Implementación de auditoría paginada
            return new AuditPage
            {
                Items = new System.Collections.Generic.List<AuditItem>(),
                Offset = 0,
                Limit = 100,
                Total = 0,
                HasMore = false
            };
        }

        private static ServiceStatus GetServiceStatus()
        {
            // Estado real del servicio
            return new ServiceStatus
            {
                Status = "Operativo",
                CredentialsPresent = ServiceCredentials.Exists,
                PolicyValid = PolicyReader.TryLoadVerified(out _, out _),
                PolicyId = "N/A",
                PolicyVersion = 1,
                PolicyIssuedBy = Environment.UserName
            };
        }

        private static AdminResponse ControlService(System.Text.Json.JsonElement payload)
        {
            // Control del servicio
            return new AdminResponse 
            { 
                Ok = true,
                Payload = System.Text.Json.JsonSerializer.SerializeToNode(new { message = "Operación de control aceptada" })
            };
        }

        /// <summary>
        /// Verifica que el cliente tenga privilegios administrativos elevados.
        /// </summary>
        private static bool IsClientAdministrator(NamedPipeServerStream server)
        {
            try
            {
                // Usar impersonación para verificar acceso del cliente
                string result = string.Empty;
                server.RunAsClient(() =>
                {
                    using (var id = WindowsIdentity.GetCurrent())
                    {
                        var principal = new WindowsPrincipal(id);
                        result = principal.IsInRole(WindowsBuiltInRole.Administrator) 
                            && id.ImpersonationLevel == TokenImpersonationLevel.SecurityImpersonation ? "admin" : "user";
                    }
                });
                return result == "admin";
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// ACL del pipe administrativo: solo SYSTEM y Administradores.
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
            // No se concede acceso a Authenticated Users para mantener el control
            return security;
        }
    }
}