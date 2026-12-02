using System;
using System.IO;
using System.Text.Json;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Carga la política firmada y verifica su firma. No firma ni guarda.
    /// </summary>
    public static class PolicyReader
    {
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        public static bool TryLoadVerified(out PolicyDocument doc, out string reason)
        {
            doc = null;
            reason = string.Empty;
            try
            {
                if (!File.Exists(AppPaths.PolicyPath))
                {
                    reason = "No existe policy.json en " + AppPaths.PolicyPath;
                    return false;
                }

                string json = File.ReadAllText(AppPaths.PolicyPath);
                doc = JsonSerializer.Deserialize<PolicyDocument>(json, JsonOptions);
                if (doc == null)
                {
                    reason = "policy.json no es JSON válido.";
                    return false;
                }

                if (!PolicySigner.Verify(doc, out reason))
                {
                    doc = null;
                    return false;
                }

                if (doc.Apps == null) doc.Apps = new System.Collections.Generic.List<PolicyApp>();
                return true;
            }
            catch (Exception ex)
            {
                reason = "Error leyendo política: " + ex.Message;
                doc = null;
                return false;
            }
        }
    }
}
