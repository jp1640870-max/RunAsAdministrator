using System;
using System.IO.Pipes;
using System.Text;
using System.Threading.Tasks;
using RunAsAdministrator.Contracts;

namespace RunAsAdministrator.Client
{
    /// <summary>
    /// Cliente para operaciones administrativas del servicio RunAsAdministrator.
    /// </summary>
    public static class AdminApiClient
    {
        private const int DefaultTimeoutMs = 30000; // 30 segundos por defecto

        /// <summary>
        /// Obtiene el estado actual del servicio.
        /// </summary>
        public static async Task<ServiceStatus> GetServiceStatusAsync()
        {
            var request = IpcEnvelope.CreateRequest("getServiceStatus", null);
            var response = await SendAdminRequestAsync(request);
            
            if (response.Ok && response.Payload != null)
            {
                return System.Text.Json.JsonSerializer.Deserialize<ServiceStatus>(response.Payload.ToString() ?? "{}") 
                    ?? new ServiceStatus();
            }
            
            throw new Exception($"Error al obtener estado del servicio: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        /// <summary>
        /// Obtiene la política actual.
        /// </summary>
        public static async Task<PolicyInfo> GetPolicyAsync()
        {
            var request = IpcEnvelope.CreateRequest("getPolicy", null);
            var response = await SendAdminRequestAsync(request);
            
            if (response.Ok && response.Payload != null)
            {
                return System.Text.Json.JsonSerializer.Deserialize<PolicyInfo>(response.Payload.ToString() ?? "{}") 
                    ?? new PolicyInfo();
            }
            
            throw new Exception($"Error al obtener política: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        /// <summary>
        /// Guarda una nueva política firmada.
        /// </summary>
        public static async Task<bool> SavePolicyAsync(PolicyDocument policy)
        {
            var request = IpcEnvelope.CreateRequest("savePolicy", policy);
            var response = await SendAdminRequestAsync(request);
            
            return response.Ok;
        }

        /// <summary>
        /// Obtiene auditoría paginada.
        /// </summary>
        public static async Task<AuditPage> GetAuditAsync(int offset = 0, int limit = 100)
        {
            var payload = new { offset, limit };
            var request = IpcEnvelope.CreateRequest("getAudit", payload);
            var response = await SendAdminRequestAsync(request);
            
            if (response.Ok && response.Payload != null)
            {
                return System.Text.Json.JsonSerializer.Deserialize<AuditPage>(response.Payload.ToString() ?? "{}") 
                    ?? new AuditPage();
            }
            
            throw new Exception($"Error al obtener auditoría: {response.Error?.Message ?? "Respuesta inválida"}");
        }

        /// <summary>
        /// Controla el servicio (start/stop).
        /// </summary>
        public static async Task<bool> ControlServiceAsync(string action)
        {
            var payload = new { action };
            var request = IpcEnvelope.CreateRequest("controlService", payload);
            var response = await SendAdminRequestAsync(request);
            
            return response.Ok;
        }

        private static async Task<AdminResponse> SendAdminRequestAsync(IpcEnvelope request)
        {
            try
            {
                using (var pipe = new NamedPipeClientStream(".", PipeNames.AdminPipe, PipeDirection.InOut))
                {
                    await pipe.ConnectAsync(DefaultTimeoutMs);
                    
                    string json = System.Text.Json.JsonSerializer.Serialize(request);
                    byte[] payload = Encoding.UTF8.GetBytes(json);
                    byte[] len = BitConverter.GetBytes(payload.Length);
                    
                    await pipe.WriteAsync(len, 0, len.Length);
                    if (payload.Length > 0) 
                        await pipe.WriteAsync(payload, 0, payload.Length);
                    await pipe.FlushAsync();
                    
                    // Leer respuesta
                    byte[] lenBuf = new byte[4];
                    int read = await pipe.ReadAsync(lenBuf, 0, lenBuf.Length);
                    if (read <= 0) throw new Exception("Conexión cerrada");
                    
                    int len = BitConverter.ToInt32(lenBuf, 0);
                    if (len < 0 || len > IpcLimits.AdminMaxMessageSize) 
                        throw new Exception("Respuesta excede el tamaño máximo");
                    
                    byte[] responsePayload = new byte[len];
                    read = await pipe.ReadAsync(responsePayload, 0, responsePayload.Length);
                    if (read <= 0) throw new Exception("Conexión cerrada");

                    string respJson = Encoding.UTF8.GetString(responsePayload);
                    return System.Text.Json.JsonSerializer.Deserialize<AdminResponse>(respJson) 
                        ?? new AdminResponse { Ok = false };
                }
            }
            catch (Exception ex)
            {
                throw new Exception($"Error en AdminApiClient: {ex.Message}");
            }
        }
    }
}