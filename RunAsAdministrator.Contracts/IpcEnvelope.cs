using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RunAsAdministrator.Contracts
{
    /// <summary>
    /// Contenedor de mensajes IPC versionados.
    /// </summary>
    public class IpcEnvelope
    {
        [JsonPropertyName("protocolVersion")]
        public string ProtocolVersion { get; set; } = "1.0";

        [JsonPropertyName("requestId")]
        public string RequestId { get; set; } = string.Empty;

        [JsonPropertyName("operation")]
        public string Operation { get; set; } = string.Empty;

        [JsonPropertyName("payload")]
        public JsonElement Payload { get; set; }

        [JsonPropertyName("error")]
        public IpcError? Error { get; set; }

        public static IpcEnvelope CreateRequest(string operation, object payload)
        {
            return new IpcEnvelope
            {
                Operation = operation ?? string.Empty,
                RequestId = Guid.NewGuid().ToString("N"),
                Payload = JsonSerializer.SerializeToElement(payload)
            };
        }

        public static IpcEnvelope CreateResponse(string requestId, object payload)
        {
            return new IpcEnvelope
            {
                RequestId = requestId ?? string.Empty,
                Payload = JsonSerializer.SerializeToElement(payload)
            };
        }

        public static IpcEnvelope CreateError(string requestId, IpcErrorCode code, string message)
        {
            return new IpcEnvelope
            {
                RequestId = requestId ?? string.Empty,
                Error = new IpcError { Code = code, Message = message ?? string.Empty }
            };
        }
    }

    public class IpcError
    {
        [JsonPropertyName("code")]
        public IpcErrorCode Code { get; set; }

        [JsonPropertyName("message")]
        public string Message { get; set; } = string.Empty;
    }

    public enum IpcErrorCode
    {
        InvalidRequest,
        UnsupportedVersion,
        Unauthorized,
        Busy,
        Timeout,
        PolicyInvalid,
        NotFound,
        Internal
    }
}
