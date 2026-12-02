using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using RunAsAdministrator.Contracts;

namespace RunAsAdministrator.Client
{
    /// <summary>
    /// Cliente para operaciones administrativas del servicio RunAsAdministrator.
    /// No decide autorización: solo envía solicitudes y muestra respuestas.
    /// </summary>
    public static class AdminApiClient
    {
        private const int DefaultTimeoutMs = 30000;

        public static async Task<ServiceStatus> GetServiceStatusAsync()
        {
            var request = IpcEnvelope.CreateRequest("getServiceStatus", null);
            var response = await SendAdminRequestAsync(request);

            if (response.Ok && response.Payload.ValueKind != JsonValueKind.Undefined)
            {
                return JsonSerializer.Deserialize<ServiceStatus>(response.Payload.GetRawText())
                    ?? new ServiceStatus();
            }

            throw new Exception($"Error al obtener estado del servicio: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        public static async Task<PolicyInfo> GetPolicyAsync()
        {
            var request = IpcEnvelope.CreateRequest("getPolicy", null);
            var response = await SendAdminRequestAsync(request);

            if (response.Ok && response.Payload.ValueKind != JsonValueKind.Undefined)
            {
                return JsonSerializer.Deserialize<PolicyInfo>(response.Payload.GetRawText())
                    ?? new PolicyInfo();
            }

            throw new Exception($"Error al obtener política: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        public static async Task<bool> SavePolicyAsync(PolicyDocument policy)
        {
            var request = IpcEnvelope.CreateRequest("savePolicy", policy);
            var response = await SendAdminRequestAsync(request);
            return response.Ok;
        }

        public static async Task<AuditPage> GetAuditAsync(int offset = 0, int limit = 100)
        {
            var request = IpcEnvelope.CreateRequest("getAudit", new { offset, limit });
            var response = await SendAdminRequestAsync(request);

            if (response.Ok && response.Payload.ValueKind != JsonValueKind.Undefined)
            {
                return JsonSerializer.Deserialize<AuditPage>(response.Payload.GetRawText())
                    ?? new AuditPage();
            }

            throw new Exception($"Error al obtener auditoría: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        public static async Task<AuditAlert[]> GetAlertsAsync()
        {
            var request = IpcEnvelope.CreateRequest("getAlerts", null);
            var response = await SendAdminRequestAsync(request);

            if (response.Ok && response.Payload.ValueKind != JsonValueKind.Undefined)
            {
                return JsonSerializer.Deserialize<AuditAlert[]>(response.Payload.GetRawText())
                    ?? Array.Empty<AuditAlert>();
            }

            throw new Exception($"Error al obtener alertas: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        public static async Task<string> ExportAuditCsvAsync()
        {
            var request = IpcEnvelope.CreateRequest("exportAuditCsv", null);
            var response = await SendAdminRequestAsync(request);

            if (response.Ok && response.Payload.ValueKind != JsonValueKind.Undefined)
            {
                using (var doc = JsonDocument.Parse(response.Payload.GetRawText()))
                {
                    if (doc.RootElement.TryGetProperty("csv", out JsonElement csv))
                    {
                        return csv.GetString() ?? string.Empty;
                    }
                }
            }

            throw new Exception($"Error al exportar auditoría: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        public static async Task<bool> ControlServiceAsync(string action)
        {
            var request = IpcEnvelope.CreateRequest("controlService", new { action });
            var response = await SendAdminRequestAsync(request);
            return response.Ok;
        }

        private static async Task<AdminResponse> SendAdminRequestAsync(IpcEnvelope request)
        {
            try
            {
                using (var pipe = new NamedPipeClientStream(".", PipeNames.AdminPipe, PipeDirection.InOut, PipeOptions.Asynchronous))
                {
                    await pipe.ConnectAsync(DefaultTimeoutMs);

                    byte[] payload = JsonSerializer.SerializeToUtf8Bytes(request);
                    byte[] frameLength = BitConverter.GetBytes(payload.Length);

                    await pipe.WriteAsync(frameLength, 0, frameLength.Length);
                    if (payload.Length > 0)
                    {
                        await pipe.WriteAsync(payload, 0, payload.Length);
                    }
                    await pipe.FlushAsync();

                    byte[] lengthBuffer = new byte[4];
                    await ReadExactAsync(pipe, lengthBuffer, 0, lengthBuffer.Length);

                    int responseLength = BitConverter.ToInt32(lengthBuffer, 0);
                    if (responseLength < 0 || responseLength > IpcLimits.AdminMaxMessageSize)
                    {
                        throw new Exception("Respuesta excede el tamaño máximo");
                    }

                    byte[] responsePayload = new byte[responseLength];
                    await ReadExactAsync(pipe, responsePayload, 0, responsePayload.Length);

                    return JsonSerializer.Deserialize<AdminResponse>(responsePayload)
                        ?? new AdminResponse { Ok = false };
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"Error en AdminApiClient: {ex.Message}");
            }
        }

        private static async Task ReadExactAsync(Stream stream, byte[] buffer, int offset, int count)
        {
            int total = 0;
            while (total < count)
            {
                int read = await stream.ReadAsync(buffer, offset + total, count - total);
                if (read <= 0)
                {
                    throw new Exception("Conexión cerrada");
                }
                total += read;
            }
        }
    }
}
