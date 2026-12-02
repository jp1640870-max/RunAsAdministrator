using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Firma (con la llave privada) y escribe la política a disco.
    /// La lectura/verificación vive en Core.PolicyReader.
    /// </summary>
    public static class PolicyStore
    {
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        public static bool TrySaveSigned(PolicyDocument doc, out string reason, string actorSid = "")
        {
            reason = string.Empty;
            try
            {
                AdminGuard.RequireAdmin("firmar y guardar la política");
                ProtectedPaths.EnsureDirectories();

                if (!PolicyKeyStore.TryLoadPrivateKey(out RSA priv, out reason))
                {
                    return false;
                }

                using (priv)
                {
                    doc.Signature = PolicySigner.Sign(doc, priv);
                }

                string json = JsonSerializer.Serialize(doc, JsonOptions);
                File.WriteAllText(AppPaths.PolicyPath, json);
                ProtectedPaths.HardenPolicyFile();
                if (string.IsNullOrWhiteSpace(actorSid))
                {
                    try
                    {
                        using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                            actorSid = identity.User?.Value ?? string.Empty;
                    }
                    catch { }
                }
                string details = $"policyId={doc.PolicyId} version={doc.PolicyVersion} apps={doc.Apps?.Count ?? 0}";
                Telemetry.Record("policy_saved", string.Empty, string.Empty, actorSid, string.Empty, details);
                AppLog.Logger.Information("Política firmada guardada: {Path} ({Count} apps)", AppPaths.PolicyPath, doc.Apps?.Count ?? 0);
                return true;
            }
            catch (Exception ex)
            {
                reason = "Error guardando política: " + ex.Message;
                return false;
            }
        }
    }
}
