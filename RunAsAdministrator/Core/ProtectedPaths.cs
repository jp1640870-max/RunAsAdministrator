using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// ACLs de los almacenes locales del producto (T1).
    ///
    /// Modelo:
    ///   %ProgramData%\RunAsAdministrator\         SYSTEM/Admins Full; Users Read (solo policy.json)
    ///   %ProgramData%\RunAsAdministrator\config\  SYSTEM/Admins Full; sin Users
    ///   %ProgramData%\RunAsAdministrator\logs\    SYSTEM/Admins Full; sin Users
    ///   %ProgramData%\RunAsAdministrator\audit\   SYSTEM/Admins Full; sin Users
    ///   %ProgramData%\RunAsAdministrator\state\   SYSTEM/Admins Full; sin Users
    ///
    /// La herencia se deshabilita para que una ACL amplia de ProgramData no vuelva
    /// a abrir estos directorios. La política se deja legible para el shim mientras
    /// T2 mueve la resolución de rutas al servicio; luego se podrá cerrar también.
    /// </summary>
    public static class ProtectedPaths
    {
        private static SecurityIdentifier SystemSid =>
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

        private static SecurityIdentifier AdminsSid =>
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        private static SecurityIdentifier UsersSid =>
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        /// <summary>
        /// Propietario de los objetos endurecidos. Se usa la cuenta elevada actual
        /// (TI o SYSTEM), no el usuario estándar que pudo haber creado el archivo.
        /// Asignar el grupo Administradores como owner exige privilegios extra y
        /// puede fallar; la cuenta elevada es suficiente y estable en la práctica.
        /// </summary>
        private static SecurityIdentifier OwnerSid
        {
            get
            {
                try
                {
                    var sid = WindowsIdentity.GetCurrent().User;
                    if (sid != null) return sid;
                }
                catch { }
                return AdminsSid;
            }
        }

        /// <summary>Crea y endurece todos los directorios/archivos conocidos.</summary>
        public static void EnsureDirectories()
        {
            EnsureDirectory(GlobalVars.ProgramDataAppPath, allowUsersRead: true);
            EnsureDirectory(GlobalVars.ConfigPath, allowUsersRead: false);
            EnsureDirectory(GlobalVars.LogsPath, allowUsersRead: false);
            EnsureDirectory(GlobalVars.AuditPath, allowUsersRead: false);
            EnsureDirectory(GlobalVars.StatePath, allowUsersRead: false);

            MigrateLegacyPublicData();
            HardenKnownFiles();
        }

        public static void EnsureConfigDirectory()
        {
            EnsureDirectory(GlobalVars.ConfigPath, allowUsersRead: false);
            HardenFilesIn(GlobalVars.ConfigPath, allowUsersRead: false);
        }

        public static void EnsureLogsDirectory()
        {
            EnsureDirectory(GlobalVars.LogsPath, allowUsersRead: false);
        }

        public static void EnsureAuditDirectory()
        {
            EnsureDirectory(GlobalVars.AuditPath, allowUsersRead: false);
        }

        public static void EnsureStateDirectory()
        {
            EnsureDirectory(GlobalVars.StatePath, allowUsersRead: false);
        }

        public static void HardenPolicyFile()
        {
            HardenFile(GlobalVars.PolicyPath, allowUsersRead: true);
        }

        /// <summary>
        /// Aplica una DACL explícita a un archivo existente. No crea archivos.
        /// </summary>
        public static void HardenFile(string path, bool allowUsersRead)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return;

            ThrowIfReparsePoint(path);

            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            // El propietario puede reescribir la DACL aunque no tenga permiso explícito.
            // Los archivos heredados pueden ser propiedad de un usuario estándar.
            security.SetOwner(OwnerSid);
            security.AddAccessRule(new FileSystemAccessRule(
                SystemSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                AdminsSid,
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            if (allowUsersRead)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    UsersSid,
                    FileSystemRights.ReadAndExecute,
                    AccessControlType.Allow));
            }

            new FileInfo(path).SetAccessControl(security);
        }

        /// <summary>
        /// Migración T1: los logs/settings antiguos vivían en Public Documents,
        /// donde cualquier usuario podía leerlos/modificarlos. Se copian al almacén
        /// protegido y, si algo no se puede mover, se cierra el acceso a Users.
        /// Es best-effort: nunca impide arrancar por un archivo bloqueado.
        /// </summary>
        private static void MigrateLegacyPublicData()
        {
            var candidates = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try { candidates.Add(GlobalVars.PublicDocumentsWithAssemblyName); }
            catch { }

            try
            {
                // Fork anterior: los settings/credenciales podían quedar en RunAsAdmin.
                string commonDocs = Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments);
                if (!string.IsNullOrWhiteSpace(commonDocs))
                    candidates.Add(Path.Combine(commonDocs, "RunAsAdmin"));
            }
            catch { }

            foreach (string legacy in candidates)
                MigrateLegacyFolder(legacy);
        }

        private static void MigrateLegacyFolder(string legacy)
        {
            if (string.IsNullOrWhiteSpace(legacy) || !Directory.Exists(legacy)) return;

            try
            {
                // Public Documents es escribible por usuarios: no seguir un junction
                // plantado allí (podría hacer que un admin copie/borre archivos ajenos).
                ThrowIfReparsePoint(legacy);

                foreach (string file in Directory.GetFiles(legacy, "Logger_*.db"))
                {
                    try
                    {
                        ThrowIfReparsePoint(file);
                        string dest = Path.Combine(GlobalVars.LogsPath, Path.GetFileName(file));
                        if (!File.Exists(dest))
                        {
                            File.Copy(file, dest, overwrite: false);
                            File.Delete(file);
                        }
                        // Si ya existe un log con ese nombre, se conserva el legacy
                        // (abajo se le quita el acceso a Users) para no perder datos.
                    }
                    catch { /* se cierra el acceso abajo */ }
                }

                string oldSettings = Path.Combine(legacy, "Settings.json");
                if (File.Exists(oldSettings) && !File.Exists(GlobalVars.SettingsPath))
                {
                    try
                    {
                        ThrowIfReparsePoint(oldSettings);
                        File.Move(oldSettings, GlobalVars.SettingsPath);
                    }
                    catch { /* se cierra el acceso abajo */ }
                }
            }
            catch { /* best-effort */ }

            try
            {
                // Cualquier resto legacy deja de ser accesible para usuarios estándar.
                EnsureDirectory(legacy, allowUsersRead: false);
                HardenFilesIn(legacy, allowUsersRead: false);
            }
            catch { /* best-effort; la migración no debe tumbar el arranque */ }
        }

        private static void HardenKnownFiles()
        {
            // Archivos del directorio raíz: policy.json es el único legible por Users.
            foreach (string file in Directory.GetFiles(GlobalVars.ProgramDataAppPath))
            {
                bool isPolicy = string.Equals(file, GlobalVars.PolicyPath, StringComparison.OrdinalIgnoreCase);
                HardenFile(file, allowUsersRead: isPolicy);
            }

            HardenFilesIn(GlobalVars.ConfigPath, allowUsersRead: false);
            HardenFilesIn(GlobalVars.LogsPath, allowUsersRead: false);
            HardenFilesIn(GlobalVars.AuditPath, allowUsersRead: false);
            HardenFilesIn(GlobalVars.StatePath, allowUsersRead: false);
        }

        private static void HardenFilesIn(string directory, bool allowUsersRead)
        {
            if (!Directory.Exists(directory)) return;
            foreach (string file in Directory.GetFiles(directory))
                HardenFile(file, allowUsersRead);
        }

        private static void EnsureDirectory(string path, bool allowUsersRead)
        {
            Directory.CreateDirectory(path);
            ThrowIfReparsePoint(path);

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            // Evita que un usuario estándar propietario recupere el control cambiando la DACL.
            security.SetOwner(OwnerSid);
            security.AddAccessRule(new FileSystemAccessRule(
                SystemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                AdminsSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            if (allowUsersRead)
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    UsersSid,
                    FileSystemRights.ReadAndExecute,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            new DirectoryInfo(path).SetAccessControl(security);
        }

        private static void ThrowIfReparsePoint(string path)
        {
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("La ruta protegida es un punto de reparse y no se puede asegurar: " + path);
        }
    }
}
