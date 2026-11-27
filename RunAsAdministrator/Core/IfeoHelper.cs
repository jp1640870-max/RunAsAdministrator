using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using System.Threading;
using Microsoft.Win32;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Gestión del enrutamiento por IFEO (Image File Execution Options).
    ///
    /// Para cada app de la whitelist se registra, en
    ///   HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\&lt;exe&gt;
    /// el valor "Debugger" apuntando a "RunAsAdministrator.exe --shim". Así, cuando
    /// el dev ejecuta la app (desde terminal o acceso directo), Windows lanza el
    /// shim, que valida y delega la elevación al servicio - todo transparente.
    ///
    /// IMPORTANTE (recursión): cuando el SERVICIO lanza la app real ya elevada,
    /// IFEO volvería a redirigir ese lanzamiento al shim (bucle infinito). Por eso
    /// <see cref="LaunchBypassingIfeo"/> quita temporalmente el valor "Debugger"
    /// (bajo un mutex global) durante el CreateProcess y lo restaura enseguida: el
    /// redireccionamiento se decide en la creación del proceso, por lo que basta
    /// con tener el valor ausente en ese instante.
    ///
    /// NOTA: el "Debugger" de IFEO es una técnica de persistencia monitoreada por
    /// EDR (p.ej. [REFERENCIA EDR ELIMINADA]). Coordinar con Seguridad antes de producción.
    /// </summary>
    public static class IfeoHelper
    {
        private const string IfeoBase =
            @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

        public static string ImageNameOf(string imagePath) =>
            System.IO.Path.GetFileName(imagePath ?? string.Empty);

        /// <summary>Devuelve el comando "Debugger" registrado para la imagen, si existe.</summary>
        public static bool TryGetDebugger(string imageName, out string debugger)
        {
            debugger = null;
            if (string.IsNullOrWhiteSpace(imageName)) return false;
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBase}\{imageName}", writable: false))
                {
                    debugger = key?.GetValue("Debugger") as string;
                    return !string.IsNullOrWhiteSpace(debugger);
                }
            }
            catch
            {
                return false;
            }
        }

        /// <summary>Registra el enrutamiento IFEO para una imagen (launcher = este exe).</summary>
        public static bool Register(string imagePath, string launcherExe)
        {
            AdminGuard.RequireAdmin("registrar enrutamiento IFEO");
            string imageName = ImageNameOf(imagePath);
            if (string.IsNullOrWhiteSpace(imageName)) return false;
            // Nunca enrutar nuestro propio binario (evita bucles).
            if (string.Equals(imageName, System.IO.Path.GetFileName(launcherExe), StringComparison.OrdinalIgnoreCase))
                return false;

            try
            {
                using (var key = Registry.LocalMachine.CreateSubKey($@"{IfeoBase}\{imageName}", writable: true))
                {
                    key.SetValue("Debugger", $"\"{launcherExe}\" --shim", RegistryValueKind.String);
                }
                TrackRegistered(imageName, add: true);
                GlobalVars.Loggi.Information("IFEO registrado: {Image} -> shim", imageName);
                return true;
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Warning(ex, "No se pudo registrar IFEO para {Image}: {Message}", imageName, ex.Message);
                return false;
            }
        }

        /// <summary>Quita el enrutamiento IFEO de una imagen.</summary>
        public static bool Unregister(string imagePath)
        {
            AdminGuard.RequireAdmin("quitar enrutamiento IFEO");
            string imageName = ImageNameOf(imagePath);
            if (string.IsNullOrWhiteSpace(imageName)) return false;
            try
            {
                using (var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBase}\{imageName}", writable: true))
                {
                    if (key != null && key.GetValue("Debugger") != null)
                        key.DeleteValue("Debugger", throwOnMissingValue: false);
                }
                TrackRegistered(imageName, add: false);
                GlobalVars.Loggi.Information("IFEO eliminado: {Image}", imageName);
                return true;
            }
            catch (Exception ex)
            {
                GlobalVars.Loggi.Warning(ex, "No se pudo quitar IFEO para {Image}: {Message}", imageName, ex.Message);
                return false;
            }
        }

        /// <summary>True si la imagen tiene un "Debugger" IFEO registrado actualmente.</summary>
        public static bool IsRegistered(string imagePath) => TryGetDebugger(ImageNameOf(imagePath), out _);

        /// <summary>
        /// Lanza la app REAL puenteando temporalmente el Debugger de IFEO para evitar
        /// recursión. Serializado con un mutex global por imagen.
        /// </summary>
        public static Process LaunchBypassingIfeo(string imagePath, string args, ProcessStartInfo template, out string error)
        {
            error = string.Empty;
            string imageName = ImageNameOf(imagePath);
            string mutexName = "Global\\RunAsAdmin_Ifeo_" + imageName.Replace("\\", "_");

            using (var mutex = new Mutex(false, mutexName))
            {
                bool held = false;
                string savedDebugger = null;
                bool hadDebugger = false;
                try
                {
                    try { held = mutex.WaitOne(TimeSpan.FromSeconds(15)); }
                    catch (AbandonedMutexException) { held = true; }

                    if (!held)
                    {
                        error = "No se pudo adquirir el mutex de IFEO (otro lanzamiento en curso).";
                        return null;
                    }

                    // 1. Quitar temporalmente el Debugger
                    try
                    {
                        using (var key = Registry.LocalMachine.OpenSubKey($@"{IfeoBase}\{imageName}", writable: true))
                        {
                            if (key != null && key.GetValue("Debugger") != null)
                            {
                                savedDebugger = key.GetValue("Debugger") as string;
                                hadDebugger = true;
                                key.DeleteValue("Debugger", throwOnMissingValue: false);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        error = "No se pudo puentear IFEO: " + ex.Message;
                        return null;
                    }

                    // 2. Lanzar el proceso real (IFEO evaluado justo ahora, con el valor ausente)
                    var psi = new ProcessStartInfo
                    {
                        FileName = imagePath,
                        Arguments = args ?? string.Empty,
                        Domain = template.Domain,
                        UserName = template.UserName,
                        Password = template.Password,
                        LoadUserProfile = template.LoadUserProfile,
                        UseShellExecute = false,
                        CreateNoWindow = false,
                        WindowStyle = ProcessWindowStyle.Normal
                    };

                    Process proc = null;
                    try
                    {
                        proc = Process.Start(psi);
                    }
                    catch (Exception ex)
                    {
                        error = ex.Message;
                    }

                    // 3. Restaurar el Debugger inmediatamente (ya se decidió el enrutamiento)
                    if (hadDebugger)
                    {
                        try
                        {
                            using (var key = Registry.LocalMachine.CreateSubKey($@"{IfeoBase}\{imageName}", writable: true))
                            {
                                key.SetValue("Debugger", savedDebugger, RegistryValueKind.String);
                            }
                        }
                        catch (Exception ex)
                        {
                            GlobalVars.Loggi.Error(ex, "No se pudo restaurar IFEO para {Image}: {Message}", imageName, ex.Message);
                        }
                    }

                    return proc;
                }
                finally
                {
                    if (held) { try { mutex.ReleaseMutex(); } catch { } }
                }
            }
        }

        private static void TrackRegistered(string imageName, bool add)
        {
            try
            {
                string path = GlobalVars.IfeoTrackedPath;
                ProtectedPaths.EnsureStateDirectory();
                // El listado de enrutados es entrada de confianza para borrar IFEO:
                // cerrar una ACL heredada antes de leerlo.
                ProtectedPaths.HardenFile(path, allowUsersRead: false);
                var set = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (System.IO.File.Exists(path))
                {
                    foreach (var line in System.IO.File.ReadAllLines(path))
                        if (!string.IsNullOrWhiteSpace(line)) set.Add(line.Trim());
                }
                if (add) set.Add(imageName); else set.Remove(imageName);
                System.IO.File.WriteAllLines(path, set);
                ProtectedPaths.HardenFile(path, allowUsersRead: false);
            }
            catch { /* best-effort */ }
        }

        /// <summary>Devuelve las imágenes que hemos enrutado por IFEO (según el registro local).</summary>
        public static System.Collections.Generic.List<string> GetTracked()
        {
            var list = new System.Collections.Generic.List<string>();
            try
            {
                string path = GlobalVars.IfeoTrackedPath;
                if (System.IO.File.Exists(path))
                {
                    ProtectedPaths.EnsureStateDirectory();
                    ProtectedPaths.HardenFile(path, allowUsersRead: false);
                    foreach (var line in System.IO.File.ReadAllLines(path))
                        if (!string.IsNullOrWhiteSpace(line)) list.Add(line.Trim());
                }
            }
            catch { }
            return list;
        }
    }
}
