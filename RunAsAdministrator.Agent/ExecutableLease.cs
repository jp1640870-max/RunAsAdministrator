using System;
using System.IO;
using System.Security.Cryptography;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Representa un fichero ejecutable protegido por un handle de archivo para evitar TOCTOU.
    /// </summary>
    public class ExecutableLease : IDisposable
    {
        private FileStream? _fileStream;
        private readonly string _filePath;
        private readonly string _expectedHash;

        private ExecutableLease(string filePath, string expectedHash)
        {
            _filePath = filePath;
            _expectedHash = expectedHash;
        }

        /// <summary>
        /// Abre una licencia para un ejecutable protegido por TOCTOU.
        /// </summary>
        public static ExecutableLease? OpenRead(string filePath, string expectedSha256)
        {
            try
            {
                // Abrir el archivo con archivo compartido solo lectura para evitar sustitución
                var fileStream = new FileStream(
                    filePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.Read,
                    4096, // Buffer pequeño para reducir uso de memoria
                    FileOptions.SequentialScan);

                // Validar el hash antes de devolver el handle
                using (var sha = SHA256.Create())
                {
                    byte[] hash = sha.ComputeHash(fileStream);
                    string actual = BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
                    string expected = expectedSha256.Replace("-", string.Empty).ToLowerInvariant();

                    if (actual == expected)
                    {
                        // Resetear el puntero al inicio para lectura
                        fileStream.Position = 0;
                        return new ExecutableLease(filePath, expectedSha256)
                        {
                            _fileStream = fileStream
                        };
                    }
                }

                fileStream.Dispose();
            }
            catch
            {
                // En caso de cualquier problema, devolver null
            }
            return null;
        }

        /// <summary>
        /// Devuelve la ruta del ejecutable protegido.
        /// </summary>
        public string FilePath => _filePath;

        /// <summary>
        /// Verifica que el hash aún coincida con el original y devuelve un identificador para evitar TOCTOU.
        /// </summary>
        public bool ValidateAndKeepAlive(out string actualHash)
        {
            actualHash = string.Empty;
            if (_fileStream == null) return false;

            try
            {
                using (var sha = SHA256.Create())
                {
                    // Recalcular el hash desde la posición actual del stream
                    _fileStream.Position = 0;
                    byte[] hash = sha.ComputeHash(_fileStream);
                    actualHash = BitConverter.ToString(hash).Replace("-", string.Empty).ToLowerInvariant();
                    return actualHash == _expectedHash;
                }
            }
            catch
            {
                return false;
            }
        }

        public void Dispose()
        {
            _fileStream?.Dispose();
            _fileStream = null;
        }
    }
}