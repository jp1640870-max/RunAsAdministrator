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
        public object Payload { get; set; }

        [JsonPropertyName("error")]
        public IpcError? Error { get; set; }

        public static IpcEnvelope CreateRequest(string operation, object payload)
        {
            return new IpcEnvelope
            {
                Operation = operation,
                RequestId = Guid.NewGuid().ToString("N"),
                Payload = payload
            };
        }

        public static IpcEnvelope CreateResponse(string requestId, object payload)
        {
            return new IpcEnvelope
            {
                RequestId = requestId,
                Payload = payload
            };
        }

        public static IpcEnvelope CreateError(string requestId, IpcErrorCode code, string message)
        {
            return new IpcEnvelope
            {
                RequestId = requestId,
                Error = new IpcError { Code = code, Message = message }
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