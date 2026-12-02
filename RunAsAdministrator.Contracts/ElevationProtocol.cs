using System;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RunAsAdministrator.Contracts
{
    /// <summary>
    /// DTO para solicitud de elevación.
    /// </summary>
    public class ElevationRequest
    {
        [JsonPropertyName("appId")]
        public string AppId { get; set; } = string.Empty;

        [JsonPropertyName("args")]
        public string Args { get; set; } = string.Empty;
    }

    /// <summary>
    /// DTO para respuesta de elevación.
    /// </summary>
    public class ElevationResponse
    {
        [JsonPropertyName("ok")]
        public bool Ok { get; set; }

        [JsonPropertyName("reason")]
        public string Reason { get; set; } = string.Empty;

        [JsonPropertyName("appId")]
        public string AppId { get; set; } = string.Empty;

        [JsonPropertyName("appName")]
        public string AppName { get; set; } = string.Empty;
    }
}