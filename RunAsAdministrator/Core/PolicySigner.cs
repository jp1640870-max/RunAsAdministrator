using System;
using System.IO;
using System.Security.Cryptography;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Firma asimétrica (B3) de la política: RSA-3072 + SHA-256 con padding PSS.
    /// La LLAVE PÚBLICA va embebida en el binario (PolicyPublicKey) y solo
    /// verifica. La LLAVE PRIVADA solo se usa para firmar (TI) y se guarda
    /// protegida con DPAPI (ver KeyStore).
    /// </summary>
    public static class PolicySigner
    {
        /// <summary>Firma la política con la llave privada (solo TI/admin la tiene).</summary>
        public static string Sign(PolicyDocument doc, RSA privateKey)
        {
            byte[] canonical = doc.CanonicalBytes();
            byte[] sig = privateKey.SignData(canonical, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            return Convert.ToBase64String(sig);
        }

        /// <summary>
        /// Verifica la firma de la política contra la llave PÚBLICA embebida.
        /// Devuelve true solo si el sello es auténtico (B3).
        /// </summary>
        public static bool Verify(PolicyDocument doc, out string reason)
        {
            reason = string.Empty;
            if (doc == null)
            {
                reason = "Política nula.";
                return false;
            }
            if (string.IsNullOrWhiteSpace(doc.Signature))
            {
                reason = "La política no tiene firma (signature vacía).";
                return false;
            }

            byte[] embedded = Convert.FromBase64String(PolicyPublicKey.PublicKeyBase64);
            using (RSA pub = RSA.Create())
            {
                pub.ImportSubjectPublicKeyInfo(embedded, out _);
                byte[] canonical = doc.CanonicalBytes();
                byte[] sig;
                try
                {
                    sig = Convert.FromBase64String(doc.Signature);
                }
                catch (FormatException)
                {
                    reason = "Firma en base64 inválida.";
                    return false;
                }

                bool ok = pub.VerifyData(canonical, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
                if (!ok)
                {
                    reason = "La firma no coincide con la política (archivo alterado).";
                }
                return ok;
            }
        }

        /// <summary>Genera un par de llaves nuevo (RSA-3072). Usado por la herramienta gen-keypair.</summary>
        public static (string PublicKeyBase64, string PrivateKeyBase64) GenerateKeyPair()
        {
            using (RSA rsa = RSA.Create(3072))
            {
                byte[] pub = rsa.ExportSubjectPublicKeyInfo();
                byte[] priv = rsa.ExportPkcs8PrivateKey();
                return (Convert.ToBase64String(pub), Convert.ToBase64String(priv));
            }
        }

        /// <summary>Carga una llave privada desde base64 (PKCS#8).</summary>
        public static RSA LoadPrivateKey(string privateKeyBase64)
        {
            byte[] bytes = Convert.FromBase64String(privateKeyBase64);
            RSA rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(bytes, out _);
            return rsa;
        }
    }

    /// <summary>
    /// Almacén de la llave PRIVADA de firma. Protegida con DPAPI (CurrentUser)
    /// + ACL de carpeta. Solo el administrador que firmó puede leerla.
    /// </summary>
    public static class PolicyKeyStore
    {
        private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes("RunAsAdmin_Policy_Key_v1");

        public static string PrivateKeyPath => Path.Combine(GlobalVars.ConfigPath, "policy_private.key");

        public static void SavePrivateKey(string privateKeyBase64)
        {
            AdminGuard.RequireAdmin("guardar la llave privada de firma");
            ProtectedPaths.EnsureConfigDirectory();
            byte[] raw = Convert.FromBase64String(privateKeyBase64);
            byte[] protectedBytes = ProtectedData.Protect(raw, Entropy, DataProtectionScope.CurrentUser);
            // Cerrar una ACL heredada ANTES de sobrescribir la llave privada.
            ProtectedPaths.HardenFile(PrivateKeyPath, allowUsersRead: false);
            File.WriteAllBytes(PrivateKeyPath, protectedBytes);
            ProtectedPaths.HardenFile(PrivateKeyPath, allowUsersRead: false);
        }

        public static bool TryLoadPrivateKey(out RSA rsa, out string reason)
        {
            rsa = null;
            reason = string.Empty;
            try
            {
                AdminGuard.RequireAdmin("cargar la llave privada de firma");
                if (!File.Exists(PrivateKeyPath))
                {
                    reason = "No existe la llave privada de firma en esta máquina. Ejecute gen-keypair.ps1.";
                    return false;
                }
                ProtectedPaths.HardenFile(PrivateKeyPath, allowUsersRead: false);
                byte[] protectedBytes = File.ReadAllBytes(PrivateKeyPath);
                byte[] raw = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.CurrentUser);
                rsa = PolicySigner.LoadPrivateKey(Convert.ToBase64String(raw));
                return true;
            }
            catch (Exception ex)
            {
                reason = "No se pudo cargar la llave privada: " + ex.Message;
                return false;
            }
        }
    }
}
