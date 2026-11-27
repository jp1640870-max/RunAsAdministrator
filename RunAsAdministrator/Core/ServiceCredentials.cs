using System;
using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Credenciales de elevación del servicio, protegidas con DPAPI LocalMachine
    /// (a diferencia de Settings.json que usa CurrentUser, porque el servicio
    /// corre como SYSTEM y debe poder leerlas).
    /// </summary>
    public static class ServiceCredentials
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("RunAsAdmin_Service_Cred_v1");

        public static bool Exists => File.Exists(GlobalVars.ServiceCredentialsPath);

        public static void Save(string domain, string username, string password)
        {
            AdminGuard.RequireAdmin("guardar credenciales del servicio");
            ProtectedPaths.EnsureConfigDirectory();
            string payload = domain + "\u0001" + username + "\u0001" + password;
            byte[] raw = Encoding.UTF8.GetBytes(payload);
            byte[] protectedBytes = ProtectedData.Protect(raw, Entropy, DataProtectionScope.LocalMachine);
            // Cerrar una ACL heredada ANTES de sobrescribir el secreto.
            ProtectedPaths.HardenFile(GlobalVars.ServiceCredentialsPath, allowUsersRead: false);
            File.WriteAllBytes(GlobalVars.ServiceCredentialsPath, protectedBytes);
            ProtectedPaths.HardenFile(GlobalVars.ServiceCredentialsPath, allowUsersRead: false);
        }

        public static bool TryLoad(out string domain, out string username, out SecureString password, out string reason)
        {
            domain = string.Empty; username = string.Empty; password = null; reason = string.Empty;
            try
            {
                if (!Exists) { reason = "No hay credenciales de servicio configuradas."; return false; }
                ProtectedPaths.HardenFile(GlobalVars.ServiceCredentialsPath, allowUsersRead: false);
                byte[] protectedBytes = File.ReadAllBytes(GlobalVars.ServiceCredentialsPath);
                byte[] raw = ProtectedData.Unprotect(protectedBytes, Entropy, DataProtectionScope.LocalMachine);
                string[] parts = Encoding.UTF8.GetString(raw).Split('\u0001');
                if (parts.Length != 3) { reason = "Formato de credenciales inválido."; return false; }
                domain = parts[0]; username = parts[1];
                var ss = new SecureString();
                foreach (char c in parts[2]) ss.AppendChar(c);
                ss.MakeReadOnly();
                password = ss;
                return true;
            }
            catch (Exception ex)
            {
                reason = "No se pudieron cargar las credenciales (¿otro equipo/usuario?): " + ex.Message;
                return false;
            }
        }
    }
}
