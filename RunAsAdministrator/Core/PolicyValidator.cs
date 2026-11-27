using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace RunAsAdministrator.Core
{
    /// <summary>Resultado de la validación de una app antes de elevarla (B2).</summary>
    public class ValidationResult
    {
        public bool Allowed { get; set; }
        public string Reason { get; set; } = string.Empty;
        /// <summary>Acción de telemetría asociada (deny_hash, deny_args, ...).</summary>
        public string TelemetryAction { get; set; } = "deny";
    }

    /// <summary>
    /// Pipeline de validación compartido por el modo manual y el servicio (B2):
    ///   1. Ruta inmutable real (bajo Program Files / System32, sin symlink a zona escribible)
    ///   2. SHA-256 del binario == sha256 de la política
    ///   3. Argumentos full-match contra argsRegex
    ///   4. Usuario (SID) ∈ users[]
    /// (La firma de la política ya se verificó al cargarla - B3.)
    /// </summary>
    public static class PolicyValidator
    {
        /// <summary>Raíces "inmutables" permitidas para las apps de la whitelist.</summary>
        private static readonly string[] AllowedRoots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetEnvironmentVariable("ProgramW6432") ?? string.Empty,
            Environment.GetFolderPath(Environment.SpecialFolder.System)
        }.Where(r => !string.IsNullOrWhiteSpace(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        public static ValidationResult Validate(PolicyApp app, string args, string callerAccount)
        {
            // 1. Ruta inmutable
            if (!IsPathImmutable(app.Path, out string pathReason))
            {
                return new ValidationResult { Allowed = false, Reason = $"Ruta no inmutable: {pathReason}", TelemetryAction = "deny_path" };
            }

            // 2. Hash SHA-256
            if (!VerifyHash(app.Path, app.Sha256, out string hashReason))
            {
                return new ValidationResult { Allowed = false, Reason = $"Hash no coincide: {hashReason}", TelemetryAction = "deny_hash" };
            }

            // 3. Argumentos vs regex
            if (!VerifyArgs(app.ArgsRegex, args, out string argsReason))
            {
                return new ValidationResult { Allowed = false, Reason = $"Argumentos no permitidos: {argsReason}", TelemetryAction = "deny_args" };
            }

            // 4. Usuario autorizado
            if (!VerifyUser(app.Users, callerAccount, out string userReason))
            {
                return new ValidationResult { Allowed = false, Reason = $"Usuario no autorizado: {userReason}", TelemetryAction = "deny_user" };
            }

            return new ValidationResult { Allowed = true, Reason = "OK", TelemetryAction = "elevate_ok" };
        }

        /// <summary>
        /// La ruta FINAL (resolviendo symlinks/junctions) debe quedar bajo una raíz permitida.
        /// Evita sustituir por symlink a una zona escribible por el usuario.
        /// </summary>
        public static bool IsPathImmutable(string path, out string reason)
        {
            reason = string.Empty;
            try
            {
                if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                {
                    reason = "el archivo no existe";
                    return false;
                }

                // Resolver symlink / reparse point del archivo
                var fi = new FileInfo(path);
                string resolved = fi.ResolveLinkTarget(true)?.FullName ?? fi.FullName;
                string full = Path.GetFullPath(resolved);

                foreach (string root in AllowedRoots)
                {
                    string r = root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
                    if (full.StartsWith(r, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }

                reason = $"fuera de las raíces permitidas ({string.Join(", ", AllowedRoots)})";
                return false;
            }
            catch (Exception ex)
            {
                reason = ex.Message;
                return false;
            }
        }

        /// <summary>Compara el SHA-256 real del archivo con el declarado en la política.</summary>
        public static bool VerifyHash(string path, string expectedSha256, out string reason)
        {
            reason = string.Empty;
            try
            {
                if (!File.Exists(path)) { reason = "archivo no existe"; return false; }
                using (var sha = SHA256.Create())
                using (var stream = File.OpenRead(path))
                {
                    byte[] hash = sha.ComputeHash(stream);
                    string actual = BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
                    string expected = (expectedSha256 ?? string.Empty).Replace("-", string.Empty).ToLowerInvariant();
                    if (actual == expected) return true;
                    reason = $"esperado {expected}, obtenido {actual}";
                    return false;
                }
            }
            catch (Exception ex)
            {
                reason = ex.Message;
                return false;
            }
        }

        /// <summary>Full-match de los argumentos contra la regex. Vacío = sin argumentos permitidos.</summary>
        public static bool VerifyArgs(string argsRegex, string args, out string reason)
        {
            reason = string.Empty;
            // Anclamos SIEMPRE con \A ... \z para garantizar match COMPLETO, aunque el
            // autor de la política no incluya ^/$ (evita que 'run' acepte 'run -v C:\:...').
            string userRegex = string.IsNullOrWhiteSpace(argsRegex) ? string.Empty : argsRegex;
            string effectiveRegex = "\\A(?:" + userRegex + ")\\z";
            string effectiveArgs = args ?? string.Empty;
            try
            {
                if (Regex.IsMatch(effectiveArgs, effectiveRegex, RegexOptions.None, TimeSpan.FromSeconds(2)))
                {
                    return true;
                }
                // No incluir los argumentos en el motivo: pueden contener secretos
                // y este texto termina en telemetría/errores visibles.
                reason = "los argumentos no cumplen la política";
                return false;
            }
            catch (Exception ex)
            {
                reason = "regex inválida: " + ex.Message;
                return false;
            }
        }

        /// <summary>
        /// El usuario (cuenta DOMAIN\user o user) debe estar en la lista autorizada.
        /// Si la entrada de users[] incluye dominio, se exige coincidencia COMPLETA
        /// (evita que "OTRO\dev1" case con "DOMINIO\dev1"); si no, se compara por nombre.
        /// </summary>
        public static bool VerifyUser(List<string> allowedUsers, string callerAccount, out string reason)
        {
            reason = string.Empty;
            if (allowedUsers == null || allowedUsers.Count == 0)
            {
                reason = "la app no tiene usuarios autorizados (users[] vacío)";
                return false;
            }
            if (string.IsNullOrWhiteSpace(callerAccount))
            {
                reason = "cuenta del operador desconocida";
                return false;
            }

            string callerShort = callerAccount.Contains('\\') ? callerAccount.Split('\\').Last() : callerAccount;
            foreach (string allowed in allowedUsers)
            {
                if (string.IsNullOrWhiteSpace(allowed)) continue;

                if (allowed.Contains('\\'))
                {
                    // Entrada con dominio: exigir coincidencia completa.
                    if (string.Equals(callerAccount, allowed, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                else
                {
                    // Entrada sin dominio: comparar solo por nombre de cuenta.
                    if (string.Equals(callerShort, allowed, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
            reason = $"'{callerAccount}' no está en users[]";
            return false;
        }
    }
}
