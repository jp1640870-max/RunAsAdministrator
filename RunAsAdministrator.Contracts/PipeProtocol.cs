using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace RunAsAdministrator.Contracts
{
    /// <summary>
    /// Mensaje del protocolo de named pipe entre el cliente (CLI/shim) y el servicio.
    /// Canal: \\.\pipe\RunAsAdministratorElevate
    /// Formato de trama: [4 bytes longitud little-endian][payload UTF-8].
    /// </summary>
    public class PipeRequest
    {
        [JsonPropertyName("appId")]
        public string AppId { get; set; } = string.Empty;

        [JsonPropertyName("args")]
        public string Args { get; set; } = string.Empty;

        /// <summary>Informativo (para logs). La identidad autoritativa la toma el
        /// servicio por impersonación del pipe; este campo NO se usa para autorizar.</summary>
        [JsonPropertyName("caller")]
        public string Caller { get; set; } = string.Empty;
    }

    public class PipeResponse
    {
        [JsonPropertyName("ok")]
        public bool Ok { get; set; }

        [JsonPropertyName("reason")]
        public string Reason { get; set; } = string.Empty;

        [JsonPropertyName("appId")]
        public string AppId { get; set; } = string.Empty;

        [JsonPropertyName("appName")]
        public string AppName { get; set; } = string.Empty;

        public static string Serialize(PipeResponse r) => JsonSerializer.Serialize(r);
        public static PipeResponse Deserialize(string s) => JsonSerializer.Deserialize<PipeResponse>(s);
        public static string Serialize(PipeRequest r) => JsonSerializer.Serialize(r);
        public static PipeRequest DeserializeRequest(string s) => JsonSerializer.Deserialize<PipeRequest>(s);
    }

    public static class PipeProtocol
    {
        public const string PipeName = "RunAsAdministratorElevate";

        /// <summary>Escribe una trama: longitud (4 bytes LE) + payload UTF-8.</summary>
        public static void WriteMessage(Stream stream, string message)
        {
            byte[] payload = Encoding.UTF8.GetBytes(message ?? string.Empty);
            byte[] len = BitConverter.GetBytes(payload.Length);
            stream.Write(len, 0, len.Length);
            if (payload.Length > 0) stream.Write(payload, 0, payload.Length);
            stream.Flush();
        }

        /// <summary>Lee una trama completa. Devuelve null si la conexión se cerró.</summary>
        public static string ReadMessage(Stream stream)
        {
            byte[] lenBuf = ReadExact(stream, 4);
            if (lenBuf == null) return null;
            int len = BitConverter.ToInt32(lenBuf, 0);
            if (len < 0 || len > IpcLimits.LegacyMaxMessageSize) return null; // límite de seguridad
            if (len == 0) return string.Empty;
            byte[] payload = ReadExact(stream, len);
            return payload == null ? null : Encoding.UTF8.GetString(payload);
        }

        private static byte[] ReadExact(Stream stream, int count)
        {
            byte[] buffer = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int read = stream.Read(buffer, offset, count - offset);
                if (read <= 0) return null;
                offset += read;
            }
            return buffer;
        }
    }
}
