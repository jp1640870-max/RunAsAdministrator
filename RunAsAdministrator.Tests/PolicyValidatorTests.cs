using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using Xunit;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Tests
{
    public class PolicyValidatorTests
    {
        [Theory]
        [InlineData(null, "", true)]
        [InlineData("", "", true)]
        [InlineData("--flag", "--flag", true)]
        [InlineData("--flag", "--flag extra", false)]
        [InlineData("--flag", " --flag", false)]
        public void VerifyArgs_Exige_Match_Completo(string regex, string args, bool expected)
        {
            bool ok = PolicyValidator.VerifyArgs(regex, args, out _);
            Assert.Equal(expected, ok);
        }

        [Fact]
        public void VerifyArgs_Rechaza_Regex_Invalida()
        {
            bool ok = PolicyValidator.VerifyArgs("(", "x", out string reason);

            Assert.False(ok);
            Assert.Contains("regex", reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void VerifyUser_Acepta_Coincidencia_Completa_Con_Dominio()
        {
            var users = new List<string> { "DOM\\alice" };

            Assert.True(PolicyValidator.VerifyUser(users, "DOM\\alice", out _));
            Assert.False(PolicyValidator.VerifyUser(users, "OTRO\\alice", out _));
        }

        [Fact]
        public void VerifyUser_Acepta_Nombre_Sin_Dominio()
        {
            var users = new List<string> { "alice" };

            Assert.True(PolicyValidator.VerifyUser(users, "DOM\\alice", out _));
            Assert.False(PolicyValidator.VerifyUser(users, "DOM\\bob", out _));
        }

        [Fact]
        public void VerifyUser_Rechaza_Lista_Vacia()
        {
            Assert.False(PolicyValidator.VerifyUser(new List<string>(), "DOM\\alice", out string reason));
            Assert.Contains("users", reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void VerifyHash_Compara_Sha256()
        {
            string path = Path.GetTempFileName();
            try
            {
                File.WriteAllText(path, "contenido de prueba");
                string hash;
                using (var sha = SHA256.Create())
                using (var stream = File.OpenRead(path))
                {
                    hash = BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", string.Empty).ToLowerInvariant();
                }

                Assert.True(PolicyValidator.VerifyHash(path, hash, out _));
                Assert.False(PolicyValidator.VerifyHash(path, new string('0', 64), out _));
            }
            finally
            {
                try { File.Delete(path); } catch { }
            }
        }

        [Fact]
        public void IsPathImmutable_Rechaza_Ruta_Temporal()
        {
            string path = Path.GetTempFileName();
            try
            {
                File.WriteAllText(path, "x");

                Assert.False(PolicyValidator.IsPathImmutable(path, out string reason));
                Assert.False(string.IsNullOrWhiteSpace(reason));
            }
            finally
            {
                try { File.Delete(path); } catch { }
            }
        }

        [Fact]
        public void PolicySigner_Genera_Par_Valido()
        {
            var pair = PolicySigner.GenerateKeyPair();

            Assert.False(string.IsNullOrWhiteSpace(pair.PublicKeyBase64));
            Assert.False(string.IsNullOrWhiteSpace(pair.PrivateKeyBase64));

            using (RSA privateKey = PolicySigner.LoadPrivateKey(pair.PrivateKeyBase64))
            {
                Assert.Equal(3072, privateKey.KeySize);
            }
        }
    }
}
