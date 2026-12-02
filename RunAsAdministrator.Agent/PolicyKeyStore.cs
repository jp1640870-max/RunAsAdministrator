using System;
using System.IO;
using System.Security.Cryptography;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Almacén de la llave PRIVADA de firma. Protegida con DPAPI (CurrentUser)
    /// + ACL de carpeta. Solo el administrador que firmó puede leerla.
    /// Vive en Agent: la consola no custodia la llave privada.
    /// </summary>
    public static class PolicyKeyStore
    {
        private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes("RunAsAdmin_Policy_Key_v1");

        public static string PrivateKeyPath => Path.Combine(AppPaths.ConfigPath, "policy_private.key");

        public static void SavePrivateKey(string privateKeyBase64)
        {
            AdminGuard.RequireAdmin("guardar la llave privada de firma");
            ProtectedPaths.EnsureConfigDirectory();
            byte[] raw = Convert.FromBase64String(privateKeyBase64);
            byte[] protectedBytes = ProtectedData.Protect(raw, Entropy, DataProtectionScope.CurrentUser);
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
