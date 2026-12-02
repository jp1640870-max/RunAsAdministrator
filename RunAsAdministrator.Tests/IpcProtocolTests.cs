using System;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Xunit;
using RunAsAdministrator.Contracts;
using RunAsAdministrator.Service;

namespace RunAsAdministrator.Tests
{
    public class IpcProtocolTests
    {
        [Fact]
        public void IpcEnvelope_Roundtrip_Preserva_Payload()
        {
            var request = IpcEnvelope.CreateRequest("elevate", new ElevationRequest { AppId = "app-1", Args = "--flag" });

            string json = JsonSerializer.Serialize(request);
            var parsed = JsonSerializer.Deserialize<IpcEnvelope>(json);

            Assert.NotNull(parsed);
            Assert.Equal("elevate", parsed.Operation);
            Assert.False(string.IsNullOrWhiteSpace(parsed.RequestId));
            var payload = JsonSerializer.Deserialize<ElevationRequest>(parsed.Payload.GetRawText());
            Assert.Equal("app-1", payload.AppId);
            Assert.Equal("--flag", payload.Args);
        }

        [Fact]
        public void AdminResponse_Fail_No_Expone_Payload()
        {
            var response = AdminResponse.Fail(IpcErrorCode.Unauthorized, "Acceso denegado");

            Assert.False(response.Ok);
            Assert.Equal(IpcErrorCode.Unauthorized, response.Error.Code);
            Assert.Equal(JsonValueKind.Undefined, response.Payload.ValueKind);
        }

        [Fact]
        public async Task FrameProtocol_Rechaza_Trama_Mayor_Al_Limite()
        {
            byte[] payload = Encoding.UTF8.GetBytes(new string('x', 100));
            byte[] frame = new byte[4 + payload.Length];
            BitConverter.GetBytes(payload.Length).CopyTo(frame, 0);
            payload.CopyTo(frame, 4);

            using (var stream = new MemoryStream(frame))
            {
                string result = await FrameProtocol.ReadFrameAsync(stream, maxBytes: 10, CancellationToken.None);
                Assert.Null(result);
            }
        }

        [Fact]
        public async Task FrameProtocol_Roundtrip_Con_Limite_Valido()
        {
            using (var stream = new MemoryStream())
            {
                await FrameProtocol.WriteFrameAsync(stream, "hola", CancellationToken.None);
                stream.Position = 0;
                string result = await FrameProtocol.ReadFrameAsync(stream, maxBytes: 1024, CancellationToken.None);
                Assert.Equal("hola", result);
            }
        }

        [Fact]
        public async Task FrameProtocol_No_Lanza_Con_Bytes_Aleatorios()
        {
            var random = new Random(12345);
            for (int i = 0; i < 100; i++)
            {
                byte[] data = new byte[random.Next(0, 256)];
                random.NextBytes(data);
                using (var stream = new MemoryStream(data))
                {
                    // No importa el resultado: no debe lanzar excepción no controlada.
                    await FrameProtocol.ReadFrameAsync(stream, maxBytes: 1024, CancellationToken.None);
                }
            }
        }

        [Fact]
        public void IpcEnvelope_Json_Malformado_Es_Rechazado_Por_Deserializador()
        {
            Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<IpcEnvelope>("{"));
        }

        [Fact]
        public void IpcLimits_Son_Pequenos_Y_Positivos()
        {
            Assert.InRange(IpcLimits.ElevationMaxMessageSize, 1, 1024 * 1024);
            Assert.InRange(IpcLimits.AdminMaxMessageSize, 1, 4 * 1024 * 1024);
            Assert.InRange(IpcLimits.ConnectionTimeoutMs, 500, 30000);
            Assert.InRange(IpcLimits.MaxConcurrentElevationConnections, 1, 64);
        }
    }
}
