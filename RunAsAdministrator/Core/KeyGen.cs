using System;
using System.IO;

namespace RunAsAdministrator.Core
{
    /// <summary>
    /// Genera el par de llaves de firma (B3) y reescribe la clave pública embebida
    /// en Core/PolicyPublicKey.cs (requiere recompilar). La privada se guarda
    /// protegida con DPAPI en %ProgramData%.
    /// </summary>
    public static class KeyGen
    {
        /// <summary>
        /// Genera el par de llaves. Si sourceRoot apunta a un árbol de fuentes con
        /// RunAsAdministrator\Core\PolicyPublicKey.cs, reescribe el archivo.
        /// Devuelve la clave pública (base64) y la ruta del .cs reescrito (o null).
        /// </summary>
        public static string Generate(string sourceRoot, out string rewrittenPath)
        {
            AdminGuard.RequireAdmin("generar el par de llaves de firma");
            ProtectedPaths.EnsureConfigDirectory();

            rewrittenPath = null;
            var (pub, priv) = PolicySigner.GenerateKeyPair();
            PolicyKeyStore.SavePrivateKey(priv);

            if (!string.IsNullOrWhiteSpace(sourceRoot))
            {
                string cs = Path.Combine(sourceRoot, "RunAsAdministrator", "Core", "PolicyPublicKey.cs");
                if (File.Exists(cs))
                {
                    string content =
                        "namespace RunAsAdministrator.Core\n" +
                        "{\n" +
                        "    /// <summary>\n" +
                        "    /// LLAVE PUBLICA EMBEBIDA en el binario (B3).\n" +
                        "    /// NO editar a mano: es reescrita por tools/gen-keypair.ps1.\n" +
                        "    /// </summary>\n" +
                        "    public static class PolicyPublicKey\n" +
                        "    {\n" +
                        "        public const string PublicKeyBase64 = \"" + pub + "\";\n" +
                        "    }\n" +
                        "}\n";
                    File.WriteAllText(cs, content);
                    rewrittenPath = cs;
                }
            }

            GlobalVars.Loggi.Information("Par de llaves generado. Clave pública embebida actualizada: {Path}", rewrittenPath ?? "(no reescrita - recompile manualmente)");
            return pub;
        }

        /// <summary>Intenta localizar la raíz de fuentes (repo) subiendo desde el binario.</summary>
        public static string TryFindSourceRoot()
        {
            try
            {
                var dir = new DirectoryInfo(AppDomain.CurrentDomain.BaseDirectory);
                for (int i = 0; i < 8 && dir != null; i++)
                {
                    string candidate = Path.Combine(dir.FullName, "RunAsAdministrator", "Core", "PolicyPublicKey.cs");
                    if (File.Exists(candidate)) return dir.FullName;
                    dir = dir.Parent;
                }
            }
            catch { }
            return null;
        }
    }
}
