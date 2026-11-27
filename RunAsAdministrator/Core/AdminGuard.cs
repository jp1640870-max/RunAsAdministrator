using System;
using System.Security.Principal;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Frontera administrativa local (T1). La UI y las operaciones que modifican
    /// política, credenciales, claves, servicio o IFEO solo pueden ejecutarse
    /// desde un token elevado. No se usa para autorizar al cliente de lanzamiento:
    /// esa decisión sigue siendo responsabilidad exclusiva del servicio.
    /// </summary>
    public static class AdminGuard
    {
        /// <summary>
        /// True solo si el token actual está elevado y pertenece al grupo
        /// Administradores. Un administrador con token filtrado (UAC sin elevar)
        /// devuelve false.
        /// </summary>
        public static bool IsAdministrator()
        {
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>True si el proceso corre como LocalSystem.</summary>
        public static bool IsSystem()
        {
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                    return identity.User != null && identity.User.Equals(system);
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Exige un token administrativo elevado. Lanza UnauthorizedAccessException
        /// con un mensaje apto para consola/UI; los llamadores deben capturarla.
        /// </summary>
        public static void RequireAdmin(string operation)
        {
            if (IsAdministrator()) return;

            string who;
            try { who = WindowsIdentity.GetCurrent().Name; }
            catch { who = Environment.UserName; }

            throw new UnauthorizedAccessException(
                $"La operación '{operation}' requiere un token de administrador elevado. " +
                $"Usuario actual: {who}. Ejecute la consola con UAC o desde una consola elevada.");
        }
    }
}
