using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RunAsAdministrator.Contracts
{
    /// <summary>
    /// Modelo de la política firmada de whitelist (B1).
    /// La firma se calcula sobre la forma CANÓNICA de este objeto (serializado
    /// con orden de propiedades fijo y sin el campo Signature), por lo que el
    /// archivo en disco puede ser legible/indentado sin afectar la verificación.
    /// </summary>
    public class PolicyDocument
    {
        [JsonPropertyName("policyVersion")]
        public int PolicyVersion { get; set; } = 1;

        [JsonPropertyName("policyId")]
        public string PolicyId { get; set; } = Guid.NewGuid().ToString();

        [JsonPropertyName("issuedBy")]
        public string IssuedBy { get; set; } = string.Empty;

        /// <summary>Fecha ISO-8601 (string para garantizar determinismo canónico).</summary>
        [JsonPropertyName("issuedAt")]
        public string IssuedAt { get; set; } = DateTime.UtcNow.ToString("o");

        [JsonPropertyName("apps")]
        public List<PolicyApp> Apps { get; set; } = new List<PolicyApp>();

        /// <summary>Firma RSA (base64) calculada sobre la forma canónica (sin este campo).</summary>
        [JsonPropertyName("signature")]
        [JsonIgnore(Condition = JsonIgnoreCondition.Never)]
        public string Signature { get; set; } = string.Empty;

        // Orden de serialización canónica = orden de declaración de las propiedades.
        private static readonly JsonSerializerOptions CanonicalOptions = new JsonSerializerOptions
        {
            WriteIndented = false,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never
        };

        /// <summary>Devuelve los bytes canónicos (sin Signature) que se firman/verifican.</summary>
        public byte[] CanonicalBytes()
        {
            var clone = new PolicyDocument
            {
                PolicyVersion = PolicyVersion,
                PolicyId = PolicyId,
                IssuedBy = IssuedBy,
                IssuedAt = IssuedAt,
                Apps = Apps ?? new List<PolicyApp>(),
                Signature = string.Empty
            };
            return JsonSerializer.SerializeToUtf8Bytes(clone, CanonicalOptions);
        }
    }

    /// <summary>Entrada individual de la whitelist (B1/B2/B4/B5).</summary>
    public class PolicyApp
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = Guid.NewGuid().ToString();

        [JsonPropertyName("name")]
        public string Name { get; set; } = string.Empty;

        [JsonPropertyName("path")]
        public string Path { get; set; } = string.Empty;

        /// <summary>SHA-256 (hex) del binario aprobado.</summary>
        [JsonPropertyName("sha256")]
        public string Sha256 { get; set; } = string.Empty;

        /// <summary>Regex full-match de los argumentos permitidos. Vacío = sin argumentos.</summary>
        [JsonPropertyName("argsRegex")]
        public string ArgsRegex { get; set; } = string.Empty;

        /// <summary>Usuarios (DOMAIN\user o user) autorizados a elevar esta app.</summary>
        [JsonPropertyName("users")]
        public List<string> Users { get; set; } = new List<string>();

        /// <summary>"OK" o "NO COMPATIBLE" (badge B5).</summary>
        [JsonPropertyName("compatFlag")]
        public string CompatFlag { get; set; } = "OK";

        /// <summary>Registro de asignación (B4): quién autorizó.</summary>
        [JsonPropertyName("grantedBy")]
        public string GrantedBy { get; set; } = string.Empty;

        /// <summary>Registro de asignación (B4): fecha ISO-8601.</summary>
        [JsonPropertyName("grantedAt")]
        public string GrantedAt { get; set; } = DateTime.UtcNow.ToString("o");
    }
}
