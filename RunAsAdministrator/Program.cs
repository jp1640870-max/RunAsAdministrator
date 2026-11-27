using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Windows;

namespace RunAsAdministrator
{
    /// <summary>
    /// Punto de entrada único. Un solo binario con varios modos:
    ///   (sin args)                    -> UI WPF (herramienta TI, protegida por UAC)
    ///   --service                     -> Servicio de Windows (SYSTEM, named pipe)
    ///   --run &lt;appId&gt; [args]          -> Cliente CLI (dev, sin UI)
    ///   --shim &lt;path.exe&gt; [args]      -> Shim IFEO (enrutado transparente)
    ///   --install-service             -> Instala el servicio (requiere admin)
    ///   --uninstall-service           -> Desinstala el servicio (requiere admin)
    ///   --gen-keypair [sourceRoot]    -> Genera el par de llaves de firma (B3)
    ///   --sign-policy &lt;path&gt;          -> Firma una política existente con la llave privada
    ///   --verify-policy &lt;path&gt;        -> Verifica la firma de una política
    ///   --apply-ifeo                  -> Registra el enrutamiento IFEO para la whitelist actual
    ///   --remove-ifeo                 -> Quita el enrutamiento IFEO de todas las imágenes enrutadas
    ///   --configure-security          -> Crea/endurece ACLs de los almacenes locales (admin)
    ///   --status                      -> Muestra estado de política/servicio/credenciales
    /// </summary>
    public static class Program
    {
        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);
        private const int ATTACH_PARENT_PROCESS = -1;

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int nStdHandle);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint GetFileType(IntPtr hFile);
        private const int STD_OUTPUT_HANDLE = -11;
        private const uint FILE_TYPE_DISK = 0x0001;
        private const uint FILE_TYPE_PIPE = 0x0003;

        [STAThread]
        public static int Main(string[] args)
        {
            bool cli = args != null && args.Length > 0;
            if (cli)
            {
                AttachParentConsole();
            }

            try
            {
                if (args == null || args.Length == 0)
                {
                    RunUi();
                    return 0;
                }

                string mode = args[0].ToLowerInvariant();
                switch (mode)
                {
                    case "--service":
                        return RunService();
                    case "--run":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --run <appId> [args]"); return 1; }
                        return Client.RunClient.RunById(args[1], RebuildArgs(args, 2));
                    case "--shim":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --shim <path.exe> [args]"); return 1; }
                        return Client.RunClient.RunByPath(args[1], RebuildArgs(args, 2));
                    case "--install-service":
                        return InstallService(true);
                    case "--uninstall-service":
                        return InstallService(false);
                    case "--gen-keypair":
                        return GenKeyPair(args.Length > 1 ? args[1] : null);
                    case "--sign-policy":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --sign-policy <path>"); return 1; }
                        return SignPolicy(args[1]);
                    case "--verify-policy":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --verify-policy <path>"); return 1; }
                        return VerifyPolicy(args[1]);
                    case "--apply-ifeo":
                        return ApplyIfeo();
                    case "--remove-ifeo":
                        return RemoveIfeo();
                    case "--configure-security":
                        return ConfigureSecurity();
                    case "--status":
                        return Status();
                    case "--pipe-foreground":
                        return PipeForeground();
                    case "--check":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --check <appId|ruta.exe> [args]"); return 1; }
                        return Check(args[1], RebuildArgs(args, 2));
                    default:
                        Console.Error.WriteLine("Modo desconocido: " + args[0]);
                        return 1;
                }
            }
            catch (Exception ex)
            {
                try { GlobalVars.Loggi.Fatal(ex, "Error fatal: {Message}", ex.Message); } catch { }
                Console.Error.WriteLine("Error fatal: " + ex.Message);
                return 1;
            }
        }

        private static void AttachParentConsole()
        {
            try
            {
                // Si la salida ya está redirigida a archivo/pipe, NO adjuntamos consola:
                // AttachConsole la sobreescribiría con la consola y se perdería la salida.
                if (StdoutIsFileOrPipe()) return;

                AttachConsole(ATTACH_PARENT_PROCESS);
                Console.OutputEncoding = System.Text.Encoding.UTF8;
                var stdout = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
                var stderr = new StreamWriter(Console.OpenStandardError()) { AutoFlush = true };
                Console.SetOut(stdout);
                Console.SetError(stderr);
            }
            catch { /* sin consola: solo importa el exit code */ }
        }

        private static bool StdoutIsFileOrPipe()
        {
            try
            {
                IntPtr h = GetStdHandle(STD_OUTPUT_HANDLE);
                if (h == IntPtr.Zero || h == new IntPtr(-1)) return false;
                uint type = GetFileType(h);
                return type == FILE_TYPE_DISK || type == FILE_TYPE_PIPE;
            }
            catch { return false; }
        }

        /// <summary>Reconstruye los args preservando comillas para los que llevan espacios.</summary>
        private static string RebuildArgs(string[] args, int startIndex) =>
            args.Length <= startIndex ? string.Empty
            : string.Join(" ", args.Skip(startIndex).Select(a =>
                string.IsNullOrEmpty(a) ? "\"\"" : (a.Contains(' ') ? "\"" + a + "\"" : a)));

        /// <summary>Hash abreviado para correlación sin exponer argumentos.</summary>
        private static string ShortHash(string text)
        {
            try
            {
                using (var sha = System.Security.Cryptography.SHA256.Create())
                {
                    byte[] h = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(text ?? string.Empty));
                    return BitConverter.ToString(h).Replace("-", string.Empty).Substring(0, 16).ToLowerInvariant();
                }
            }
            catch { return string.Empty; }
        }

        private static void RunUi()
        {
            // La consola TI es una frontera administrativa: nunca abre con el token
            // filtrado de un usuario estándar. Se relanza con UAC y se sale.
            if (!Core.AdminGuard.IsAdministrator())
            {
                RelaunchElevated();
                return;
            }

            try
            {
                Core.ProtectedPaths.EnsureDirectories();
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "No se pudieron establecer los permisos de los almacenes locales.\n\n" +
                    ex.Message +
                    "\n\nLa consola no se abrirá hasta que la configuración sea segura.",
                    "RunAsAdministrator",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                return;
            }

            var app = new App();
            app.InitializeComponent();
            app.Run();
        }

        private static void RelaunchElevated()
        {
            string exe = Environment.ProcessPath;
            string arguments = null;

            // Si se arrancó con "dotnet RunAsAdministrator.dll", ProcessPath es
            // dotnet.exe: hay que relanzar el host con el DLL como argumento.
            if (!string.IsNullOrWhiteSpace(exe) &&
                string.Equals(Path.GetFileNameWithoutExtension(exe), "dotnet", StringComparison.OrdinalIgnoreCase))
            {
                string entryDll = System.Reflection.Assembly.GetEntryAssembly()?.Location;
                if (!string.IsNullOrWhiteSpace(entryDll) && File.Exists(entryDll))
                {
                    arguments = "\"" + entryDll + "\"";
                }
                else
                {
                    exe = null;
                }
            }

            if (string.IsNullOrWhiteSpace(exe)) exe = GlobalVars.ExecutablePath;
            if (string.IsNullOrWhiteSpace(exe))
            {
                MessageBox.Show("No se pudo determinar la ruta del ejecutable para solicitar elevación.",
                    "RunAsAdministrator", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                if (!string.IsNullOrWhiteSpace(arguments)) psi.Arguments = arguments;
                Process.Start(psi);
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
            {
                // El usuario canceló el consentimiento UAC. No hay nada que abrir.
                MessageBox.Show("La consola de TI requiere credenciales de administrador.",
                    "RunAsAdministrator", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("No se pudo iniciar la consola con elevación:\n\n" + ex.Message,
                    "RunAsAdministrator", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static int RunService()
        {
            ServiceBase.Run(new Service.ElevateService());
            return 0;
        }

        private static int InstallService(bool install)
        {
            Core.AdminGuard.RequireAdmin(install ? "instalar el servicio" : "desinstalar el servicio");
            string exe = Environment.ProcessPath ?? GlobalVars.ExecutablePath;
            string binPath = $"\"{exe}\" --service";

            try
            {
                if (install)
                {
                    Core.ProtectedPaths.EnsureDirectories();
                    int rc = RunSc($"create RunAsAdministratorService binPath= {binPath} start= auto DisplayName= \"RunAs Administrator Elevate Service\"");
                    if (rc != 0) { Console.Error.WriteLine("sc create devolvió " + rc + " (¿ya existe? ¿admin?)"); return rc; }
                    RunSc("description RunAsAdministratorService \"Whitelist elevate service (RunAsAdministrator).\"");
                    rc = RunSc("start RunAsAdministratorService");
                    Console.WriteLine(rc == 0 ? "Servicio instalado e iniciado." : "Servicio instalado pero no se pudo iniciar.");
                    return rc == 0 ? 0 : 1;
                }
                else
                {
                    RunSc("stop RunAsAdministratorService");
                    int rc = RunSc("delete RunAsAdministratorService");
                    Console.WriteLine(rc == 0 ? "Servicio desinstalado." : "sc delete devolvió " + rc);
                    return rc;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error instalando servicio: " + ex.Message);
                return 1;
            }
        }

        private static int RunSc(string arguments)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            using (var p = Process.Start(psi))
            {
                string outp = p.StandardOutput.ReadToEnd();
                string err = p.StandardError.ReadToEnd();
                p.WaitForExit();
                if (!string.IsNullOrWhiteSpace(outp)) Console.WriteLine(outp.Trim());
                if (!string.IsNullOrWhiteSpace(err)) Console.Error.WriteLine(err.Trim());
                return p.ExitCode;
            }
        }

        private static int GenKeyPair(string sourceRoot)
        {
            Core.AdminGuard.RequireAdmin("generar el par de llaves de firma");
            Core.ProtectedPaths.EnsureDirectories();
            if (string.IsNullOrWhiteSpace(sourceRoot)) sourceRoot = Core.KeyGen.TryFindSourceRoot();
            string pub = Core.KeyGen.Generate(sourceRoot, out string rewritten);
            Console.WriteLine("Par de llaves RSA-3072 generado.");
            Console.WriteLine("Llave privada (DPAPI CurrentUser): " + Core.PolicyKeyStore.PrivateKeyPath);
            Console.WriteLine(rewritten != null
                ? "PolicyPublicKey.cs reescrito: " + rewritten + "  -> RECOMPILE el proyecto."
                : "No se encontró el código fuente. Clave pública (embébrala y recompila):\n" + pub);
            return 0;
        }

        private static int SignPolicy(string path)
        {
            try
            {
                Core.AdminGuard.RequireAdmin("firmar la política");
                Core.ProtectedPaths.EnsureDirectories();
                if (!File.Exists(path)) { Console.Error.WriteLine("No existe: " + path); return 1; }
                var doc = System.Text.Json.JsonSerializer.Deserialize<Core.PolicyDocument>(File.ReadAllText(path));
                if (!Core.PolicyKeyStore.TryLoadPrivateKey(out var priv, out string reason))
                {
                    Console.Error.WriteLine(reason);
                    return 1;
                }
                using (priv)
                {
                    doc.Signature = Core.PolicySigner.Sign(doc, priv);
                }
                File.WriteAllText(path, System.Text.Json.JsonSerializer.Serialize(doc,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
                try
                {
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(GlobalVars.PolicyPath),
                        StringComparison.OrdinalIgnoreCase))
                        Core.ProtectedPaths.HardenPolicyFile();
                }
                catch { /* la ruta puede no ser la política canónica */ }
                Console.WriteLine("Política firmada: " + path);
                return 0;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error firmando: " + ex.Message);
                return 1;
            }
        }

        private static int VerifyPolicy(string path)
        {
            try
            {
                var doc = System.Text.Json.JsonSerializer.Deserialize<Core.PolicyDocument>(File.ReadAllText(path));
                bool ok = Core.PolicySigner.Verify(doc, out string reason);
                Console.WriteLine(ok ? "FIRMA VÁLIDA ✓" : "FIRMA INVÁLIDA ✗: " + reason);
                return ok ? 0 : 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Error verificando: " + ex.Message);
                return 1;
            }
        }

        private static int ApplyIfeo()
        {
            Core.AdminGuard.RequireAdmin("aplicar enrutamiento IFEO");
            Core.ProtectedPaths.EnsureDirectories();
            string exe = Environment.ProcessPath ?? GlobalVars.ExecutablePath;
            if (!Core.PolicyStore.TryLoadVerified(out Core.PolicyDocument doc, out string reason))
            {
                Console.Error.WriteLine("Política inválida: " + reason);
                return 1;
            }

            // Enrutar todas las apps actuales
            var wanted = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var app in doc.Apps)
            {
                if (Core.IfeoHelper.Register(app.Path, exe))
                    wanted.Add(Core.IfeoHelper.ImageNameOf(app.Path));
            }

            // Quitar las que ya no están en la whitelist
            foreach (var img in Core.IfeoHelper.GetTracked().ToList())
            {
                if (!wanted.Contains(img))
                    Core.IfeoHelper.Unregister(img);
            }

            Console.WriteLine($"IFEO aplicado para {wanted.Count} imagen(es).");
            return 0;
        }

        private static int RemoveIfeo()
        {
            Core.AdminGuard.RequireAdmin("quitar enrutamiento IFEO");
            Core.ProtectedPaths.EnsureDirectories();
            foreach (var img in Core.IfeoHelper.GetTracked().ToList())
                Core.IfeoHelper.Unregister(img);
            Console.WriteLine("IFEO eliminado de todas las imágenes enrutadas.");
            return 0;
        }

        private static int Check(string idOrPath, string args)
        {
            Core.AdminGuard.RequireAdmin("ejecutar el diagnóstico de política");
            if (!Core.PolicyStore.TryLoadVerified(out Core.PolicyDocument doc, out string reason))
            {
                Console.Error.WriteLine("Política inválida: " + reason);
                return 1;
            }

            Core.PolicyApp app = doc.Apps.Find(a => string.Equals(a.Id, idOrPath, StringComparison.OrdinalIgnoreCase));
            if (app == null)
            {
                string full;
                try { full = System.IO.Path.GetFullPath(idOrPath); } catch { full = idOrPath; }
                app = doc.Apps.Find(a =>
                {
                    try { return string.Equals(System.IO.Path.GetFullPath(a.Path), full, StringComparison.OrdinalIgnoreCase); }
                    catch { return false; }
                });
            }

            if (app == null)
            {
                Console.Error.WriteLine("No encontrado en la whitelist: " + idOrPath);
                return 1;
            }

            string caller;
            try { using (var w = System.Security.Principal.WindowsIdentity.GetCurrent()) caller = w.Name; }
            catch { caller = Environment.UserDomainName + "\\" + Environment.UserName; }

            var vr = Core.PolicyValidator.Validate(app, args, caller);
            Console.WriteLine("App      : " + app.Name + " (" + app.Id + ")");
            Console.WriteLine("Ruta     : " + app.Path);
            Console.WriteLine("Caller   : " + caller);
            // No volcar los argumentos: pueden contener secretos. Solo longitud+hash.
            Console.WriteLine("Args     : " + (string.IsNullOrEmpty(args)
                ? "(vacío)"
                : $"<{args.Length} chars, sha256={ShortHash(args)}>"));
            Console.WriteLine("Resultado: " + (vr.Allowed ? "PERMITIDO" : "DENEGADO") + " [" + vr.TelemetryAction + "]");
            Console.WriteLine("Motivo   : " + vr.Reason);
            return vr.Allowed ? 0 : 2;
        }

        private static int PipeForeground()
        {
            Core.AdminGuard.RequireAdmin("ejecutar el pipe en primer plano");
            Core.ProtectedPaths.EnsureDirectories();
            Console.WriteLine("Escuchando named pipe en primer plano (díagnóstico). Pipe: " + Service.PipeProtocol.PipeName);
            Console.WriteLine("Pulse Ctrl+C para salir.");
            Service.PipeServer.Start();
            var wait = new System.Threading.ManualResetEvent(false);
            Console.CancelKeyPress += (s, e) => { e.Cancel = true; wait.Set(); };
            wait.WaitOne();
            Service.PipeServer.Stop();
            return 0;
        }

        private static int ConfigureSecurity()
        {
            Core.AdminGuard.RequireAdmin("configurar los permisos locales");
            Core.ProtectedPaths.EnsureDirectories();
            Console.WriteLine("ACLs aplicadas.");
            Console.WriteLine("  Datos   : " + GlobalVars.ProgramDataAppPath);
            Console.WriteLine("  Config  : " + GlobalVars.ConfigPath);
            Console.WriteLine("  Logs    : " + GlobalVars.LogsPath);
            Console.WriteLine("  Audit   : " + GlobalVars.AuditPath);
            Console.WriteLine("  State   : " + GlobalVars.StatePath);
            Console.WriteLine("  Policy  : " + GlobalVars.PolicyPath + " (Users: lectura)");
            return 0;
        }

        private static int Status()
        {
            Core.AdminGuard.RequireAdmin("consultar el estado");
            Console.WriteLine("=== RunAsAdministrator status ===");
            Console.WriteLine("PolicyPath        : " + GlobalVars.PolicyPath);
            Console.WriteLine("ConfigPath        : " + GlobalVars.ConfigPath);
            Console.WriteLine("LogsPath          : " + GlobalVars.LogsPath);
            Console.WriteLine("AuditPath         : " + GlobalVars.AuditPath);
            Console.WriteLine("StatePath         : " + GlobalVars.StatePath);
            Console.WriteLine("TelemetryPath     : " + GlobalVars.TelemetryPath);
            Console.WriteLine("Credenciales svc  : " + (Core.ServiceCredentials.Exists ? "sí" : "NO"));
            Console.WriteLine("Llave privada     : " + (File.Exists(Core.PolicyKeyStore.PrivateKeyPath) ? "sí" : "NO"));
            if (Core.PolicyStore.TryLoadVerified(out Core.PolicyDocument doc, out string reason))
                Console.WriteLine($"Política          : VÁLIDA ✓ ({doc.Apps.Count} apps, issuedBy {doc.IssuedBy}, id {doc.PolicyId})");
            else
                Console.WriteLine("Política          : INVÁLIDA ✗ - " + reason);
            try
            {
                using (var sc = new ServiceController("RunAsAdministratorService"))
                    Console.WriteLine("Servicio          : " + sc.Status);
            }
            catch { Console.WriteLine("Servicio          : NO INSTALADO"); }
            Console.WriteLine("IFEO enrutadas    : " + string.Join(", ", Core.IfeoHelper.GetTracked()));
            return 0;
        }
    }
}
