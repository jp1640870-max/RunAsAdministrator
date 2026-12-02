using System;
using System.Security.Principal;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Identidad del llamador para autorización.
    /// </summary>
    public class CallerIdentity
    {
        /// <summary>
        /// SID del usuario (por ejemplo, S-1-5-21-1234567890-1234567890-1234567890-1001).
        /// </summary>
        public string Sid { get; set; } = string.Empty;

        /// <summary>
        /// Nombre de cuenta (por ejemplo, DOMAIN\user o user).
        /// </summary>
        public string AccountName { get; set; } = string.Empty;

        /// <summary>
        /// ID de sesión interactiva del usuario.
        /// </summary>
        public int SessionId { get; set; }

        /// <summary>
        /// Indica si el token está elevado (administrador).
        /// </summary>
        public bool IsElevated { get; set; }
    }

    /// <summary>
    /// Extensiones para obtener la identidad del llamador actual.
    /// </summary>
    public static class CallerIdentityExtensions
    {
        /// <summary>
        /// Obtiene la identidad del llamador desde un token de Windows impersonado.
        /// </summary>
        public static CallerIdentity GetCurrentCaller()
        {
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var caller = new CallerIdentity
                    {
                        Sid = identity.User?.Value ?? string.Empty,
                        AccountName = identity.Name ?? string.Empty,
                        SessionId = GetSessionId(identity),
                        IsElevated = IsTokenElevated(identity)
                    };
                    return caller;
                }
            }
            catch
            {
                return new CallerIdentity();
            }
        }

        private static int GetSessionId(WindowsIdentity identity)
        {
            try
            {
                // Puede usar una llamada interop para obtener el ID de sesión
                // Por ahora devolvemos 0 si no se puede determinar
                return 0;
            }
            catch
            {
                return 0;
            }
        }

        private static bool IsTokenElevated(WindowsIdentity identity)
        {
            try
            {
                // Verifica si el token actual está elevado (es administrador)
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }
}