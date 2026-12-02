using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RunAsAdministrator.Contracts
{
    /// <summary>
    /// DTO para solicitud administrativa.
    /// </summary>
    public class AdminRequest
    {
        [JsonPropertyName("operation")]
        public string Operation { get; set; } = string.Empty;

        [JsonPropertyName("payload")]
        public JsonElement Payload { get; set; }
    }

    /// <summary>
    /// DTO para respuesta administrativa.
    /// </summary>
    public class AdminResponse
    {
        [JsonPropertyName("ok")]
        public bool Ok { get; set; }

        [JsonPropertyName("payload")]
        public JsonElement Payload { get; set; }

        [JsonPropertyName("error")]
        public IpcError? Error { get; set; }

        public static AdminResponse Success(object payload)
        {
            return new AdminResponse
            {
                Ok = true,
                Payload = JsonSerializer.SerializeToElement(payload)
            };
        }

        public static AdminResponse Fail(IpcErrorCode code, string message)
        {
            return new AdminResponse
            {
                Ok = false,
                Error = new IpcError { Code = code, Message = message ?? string.Empty }
            };
        }
    }

    /// <summary>
    /// Respuesta de estado del servicio.
    /// </summary>
    public class ServiceStatus
    {
        [JsonPropertyName("status")]
        public string Status { get; set; } = string.Empty;

        [JsonPropertyName("credentialsPresent")]
        public bool CredentialsPresent { get; set; }

        [JsonPropertyName("policyValid")]
        public bool PolicyValid { get; set; }

        [JsonPropertyName("policyId")]
        public string PolicyId { get; set; } = string.Empty;

        [JsonPropertyName("policyVersion")]
        public int PolicyVersion { get; set; }

        [JsonPropertyName("policyIssuedBy")]
        public string PolicyIssuedBy { get; set; } = string.Empty;
    }

    /// <summary>
    /// Información de auditoría paginada.
    /// </summary>
    public class AuditPage
    {
        [JsonPropertyName("items")]
        public List<AuditItem> Items { get; set; } = new List<AuditItem>();

        [JsonPropertyName("offset")]
        public int Offset { get; set; }

        [JsonPropertyName("limit")]
        public int Limit { get; set; }

        [JsonPropertyName("total")]
        public int Total { get; set; }

        [JsonPropertyName("hasMore")]
        public bool HasMore { get; set; }
    }

    /// <summary>
    /// Elemento de auditoría.
    /// </summary>
    public class AuditItem
    {
        [JsonPropertyName("timestamp")]
        public string Timestamp { get; set; } = string.Empty;

        [JsonPropertyName("action")]
        public string Action { get; set; } = string.Empty;

        [JsonPropertyName("appId")]
        public string AppId { get; set; } = string.Empty;

        [JsonPropertyName("appName")]
        public string AppName { get; set; } = string.Empty;

        [JsonPropertyName("callerSid")]
        public string CallerSid { get; set; } = string.Empty;

        [JsonPropertyName("callerAccount")]
        public string CallerAccount { get; set; } = string.Empty;

        [JsonPropertyName("details")]
        public string Details { get; set; } = string.Empty;
    }

    /// <summary>
    /// Información de política.
    /// </summary>
    public class PolicyInfo
    {
        [JsonPropertyName("policyVersion")]
        public int PolicyVersion { get; set; }

        [JsonPropertyName("policyId")]
        public string PolicyId { get; set; } = string.Empty;

        [JsonPropertyName("issuedBy")]
        public string IssuedBy { get; set; } = string.Empty;

        [JsonPropertyName("issuedAt")]
        public string IssuedAt { get; set; } = string.Empty;

        [JsonPropertyName("appCount")]
        public int AppCount { get; set; }
    }

    /// <summary>
    /// Alerta local de auditoría. No se envía a ningún servicio externo.
    /// </summary>
    public class AuditAlert
    {
        [JsonPropertyName("code")]
        public string Code { get; set; } = string.Empty;

        [JsonPropertyName("message")]
        public string Message { get; set; } = string.Empty;

        [JsonPropertyName("count")]
        public int Count { get; set; }
    }
}
