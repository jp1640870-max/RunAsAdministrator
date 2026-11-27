using System;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Carga y guarda la política firmada en %ProgramData%\RunAsAdministrator\policy.json.
    /// La carga SIEMPRE verifica la firma contra la clave pública embebida (B3).
    /// </summary>
    public static class PolicyStore
    {
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true
        };

        /// <summary>
        /// Carga la política y verifica su firma. Si la firma no valida, devuelve null
        /// y expone la razón. El launcher/servicio NO debe confiar en una política inválida.
        /// </summary>
        public static bool TryLoadVerified(out PolicyDocument doc, out string reason)
        {
            doc = null;
            reason = string.Empty;
            try
            {
                if (!File.Exists(GlobalVars.PolicyPath))
                {
                    reason = "No existe policy.json en " + GlobalVars.PolicyPath;
                    return false;
                }

                string json = File.ReadAllText(GlobalVars.PolicyPath);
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

        /// <summary>Firma (con la llave privada) y escribe la política a disco.</summary>
        public static bool TrySaveSigned(PolicyDocument doc, out string reason)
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
                File.WriteAllText(GlobalVars.PolicyPath, json);
                ProtectedPaths.HardenPolicyFile();
                GlobalVars.Loggi.Information("Política firmada guardada: {Path} ({Count} apps)", GlobalVars.PolicyPath, doc.Apps?.Count ?? 0);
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
