using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Estado runtime de compatibilidad (B5). La política está firmada/read-only,
    /// así que el badge "NO COMPATIBLE" detectado en runtime se persiste aquí
    /// (archivo local sin firma, solo afecta a la UI, no a la autorización).
    /// </summary>
    public static class RuntimeCompat
    {
        private static string StatePath => GlobalVars.RuntimeCompatPath;
        private static readonly object FileLock = new object();

        private static Dictionary<string, CompatEntry> Load()
        {
            try
            {
                if (File.Exists(StatePath))
                {
                    ProtectedPaths.EnsureStateDirectory();
                    ProtectedPaths.HardenFile(StatePath, allowUsersRead: false);
                    return JsonSerializer.Deserialize<Dictionary<string, CompatEntry>>(File.ReadAllText(StatePath))
                           ?? new Dictionary<string, CompatEntry>();
                }
            }
            catch { /* estado corrupto = empezar limpio */ }
            return new Dictionary<string, CompatEntry>();
        }

        public static void Set(string appId, bool incompatible, string reason)
        {
            lock (FileLock)
            {
                try
                {
                    var map = Load();
                    map[appId ?? string.Empty] = new CompatEntry { Incompatible = incompatible, Reason = reason, Since = DateTime.UtcNow.ToString("o") };
                    ProtectedPaths.EnsureStateDirectory();
                    ProtectedPaths.HardenFile(StatePath, allowUsersRead: false);
                    File.WriteAllText(StatePath, JsonSerializer.Serialize(map, new JsonSerializerOptions { WriteIndented = true }));
                    ProtectedPaths.HardenFile(StatePath, allowUsersRead: false);
                }
                catch (Exception ex)
                {
                    // El badge es informativo: no debe tumbar una elevación.
                    GlobalVars.Loggi.Warning(ex, "No se pudo guardar runtime-compat: {Message}", ex.Message);
                }
            }
        }

        public static bool IsIncompatible(string appId)
        {
            lock (FileLock)
            {
                var map = Load();
                return map.TryGetValue(appId ?? string.Empty, out var e) && e.Incompatible;
            }
        }

        public static string GetReason(string appId)
        {
            lock (FileLock)
            {
                var map = Load();
                return map.TryGetValue(appId ?? string.Empty, out var e) ? e.Reason : string.Empty;
            }
        }

        private class CompatEntry
        {
            public bool Incompatible { get; set; }
            public string Reason { get; set; } = string.Empty;
            public string Since { get; set; } = string.Empty;
        }
    }
}
