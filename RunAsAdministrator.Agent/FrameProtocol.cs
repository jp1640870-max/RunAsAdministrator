using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using RunAsAdministrator.Contracts;

namespace RunAsAdministrator.Service
{
    /// <summary>
    /// Protocolo de marco para IPC con límites, timeout y cancelación.
    /// </summary>
    public static class FrameProtocol
    {
        private const int ReadWriteTimeoutMs = IpcLimits.IoTimeoutMs;
        
        /// <summary>
        /// Lee un marco desde el stream con tamaño limitado y timeout.
        /// Devuelve null si la conexión se cerró o se alcanzó el timeout.
        /// </summary>
        public static async Task<string?> ReadFrameAsync(Stream stream, int maxBytes, CancellationToken ct)
        {
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(ReadWriteTimeoutMs);
                try
                {
                    // Leer longitud (4 bytes little-endian)
                    byte[] lenBuf = new byte[4];
                    if (!await ReadExactAsync(stream, lenBuf, timeout.Token))
                        return null;

                    int len = BitConverter.ToInt32(lenBuf, 0);
                    if (len < 0 || len > maxBytes)
                        return null;

                    if (len == 0)
                        return string.Empty;

                    // Leer contenido
                    byte[] payload = new byte[len];
                    if (!await ReadExactAsync(stream, payload, timeout.Token))
                        return null;

                    return Encoding.UTF8.GetString(payload);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    // Timeout de lectura: se trata como conexión inválida.
                    return null;
                }
            }
        }

        /// <summary>
        /// Escribe un marco al stream: longitud (4 bytes LE) + payload UTF-8.
        /// </summary>
        public static async Task WriteFrameAsync(Stream stream, string message, CancellationToken ct)
        {
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                timeout.CancelAfter(ReadWriteTimeoutMs);
                try
                {
                    byte[] payload = Encoding.UTF8.GetBytes(message ?? string.Empty);
                    byte[] len = BitConverter.GetBytes(payload.Length);

                    await stream.WriteAsync(len, 0, len.Length, timeout.Token);
                    if (payload.Length > 0)
                        await stream.WriteAsync(payload, 0, payload.Length, timeout.Token);
                    await stream.FlushAsync(timeout.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    // Timeout de escritura: el llamador decide cerrar la conexión.
                }
            }
        }

        private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer, offset, buffer.Length - offset, ct);
                if (read <= 0) return false;
                offset += read;
            }
            return true;
        }
    }
}