using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Agent
{
    /// <summary>
    /// Modos no visuales del agente. Este tipo no referencia WPF, WinForms ni
    /// componentes de la consola administrativa.
    /// </summary>
    public static class AgentCli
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

        public static int Run(string[] args, string executablePath)
        {
            if (args == null || args.Length == 0)
            {
                PrintUsage();
                return 1;
            }

            AttachParentConsole();

            try
            {
                string mode = args[0].ToLowerInvariant();
                switch (mode)
                {
                    case "--service":
                        return RunService();
                    case "--run":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --run <appId> [args]"); return 1; }
                        return RunAsAdministrator.Client.RunClient.RunById(args[1], RebuildArgs(args, 2));
                    case "--shim":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --shim <path.exe> [args]"); return 1; }
                        return RunAsAdministrator.Client.RunClient.RunByPath(args[1], RebuildArgs(args, 2));
                    case "--install-service":
                        return InstallService(true, executablePath);
                    case "--uninstall-service":
                        return InstallService(false, executablePath);
                    case "--gen-keypair":
                        return GenKeyPair(args.Length > 1 ? args[1] : null);
                    case "--sign-policy":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --sign-policy <path>"); return 1; }
                        return SignPolicy(args[1]);
                    case "--verify-policy":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --verify-policy <path>"); return 1; }
                        return VerifyPolicy(args[1]);
                    case "--apply-ifeo":
                        return ApplyIfeo(executablePath);
                    case "--remove-ifeo":
                        return RemoveIfeo();
                    case "--configure-security":
                        return ConfigureSecurity();
                    case "--status":
                        return Status();
                    case "--audit-list":
                        return AuditList(args.Length > 1 ? args[1] : null, args.Length > 2 ? args[2] : null);
                    case "--audit-export":
                        if (args.Length < 2) { Console.Error.WriteLine("Uso: --audit-export <destino.csv>"); return 1; }
                        return AuditExport(args[1]);
                    case "--audit-alerts":
                        return AuditAlerts();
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
                try { AppLog.Logger.Fatal(ex, "Error fatal: {Message}", ex.Message); } catch { }
                Console.Error.WriteLine("Error fatal: " + ex.Message);
                return 1;
            }
        }

        private static void PrintUsage()
        {
            Console.Error.WriteLine("Uso: RunAsAdministrator.Agent.exe <modo> [opciones]");
            Console.Error.WriteLine("Modos: --service, --run, --shim, --install-service, --uninstall-service,");
            Console.Error.WriteLine("       --gen-keypair, --sign-policy, --verify-policy, --apply-ifeo,");
            Console.Error.WriteLine("       --remove-ifeo, --configure-security, --status, --pipe-foreground, --check,");
            Console.Error.WriteLine("       --audit-list [offset] [limit], --audit-export <destino.csv>, --audit-alerts");
        }

        private static void AttachParentConsole()
        {
            try
            {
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

        private static int RunService()
        {
            ServiceBase.Run(new RunAsAdministrator.Service.ElevateService());
            return 0;
        }

        private static int InstallService(bool install, string executablePath)
        {
            Core.AdminGuard.RequireAdmin(install ? "instalar el servicio" : "desinstalar el servicio");
            string exe = executablePath;
            if (string.IsNullOrWhiteSpace(exe)) exe = AppPaths.ExecutablePath;
            string binPath = $"\"{exe}\" --service";

            try
            {
                if (install)
                {
                    Core.ProtectedPaths.EnsureDirectories();
                    int rc = RunScArgs(new[]
                    {
                        "create", "RunAsAdministratorService",
                        "binPath=", binPath,
                        "start=", "auto",
                        "DisplayName=", "RunAs Administrator Elevate Service"
                    });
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
            return RunScProcess(psi);
        }

        private static int RunScArgs(string[] arguments)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "sc.exe",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            foreach (string argument in arguments)
            {
                psi.ArgumentList.Add(argument);
            }
            return RunScProcess(psi);
        }

        private static int RunScProcess(ProcessStartInfo psi)
        {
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
                var doc = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(File.ReadAllText(path));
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
                    if (string.Equals(Path.GetFullPath(path), Path.GetFullPath(AppPaths.PolicyPath),
                        StringComparison.OrdinalIgnoreCase))
                        Core.ProtectedPaths.HardenPolicyFile();
                }
                catch { /* la ruta puede no ser la política canónica */ }

                string actorSid = string.Empty;
                try
                {
                    using (var identity = System.Security.Principal.WindowsIdentity.GetCurrent())
                        actorSid = identity.User?.Value ?? string.Empty;
                }
                catch { }
                Core.Telemetry.Record("policy_saved", string.Empty, string.Empty, actorSid, string.Empty,
                    $"policyId={doc.PolicyId} version={doc.PolicyVersion} apps={doc.Apps?.Count ?? 0}");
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
                var doc = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(File.ReadAllText(path));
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

        private static int ApplyIfeo(string executablePath)
        {
            Core.AdminGuard.RequireAdmin("aplicar enrutamiento IFEO");
            Core.ProtectedPaths.EnsureDirectories();
            string exe = executablePath;
            if (string.IsNullOrWhiteSpace(exe)) exe = AppPaths.ExecutablePath;
            if (!Core.PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
            {
                Console.Error.WriteLine("Política inválida: " + reason);
                return 1;
            }

            var wanted = new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var app in doc.Apps)
            {
                if (Core.IfeoHelper.Register(app.Path, exe))
                    wanted.Add(Core.IfeoHelper.ImageNameOf(app.Path));
            }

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
            if (!Core.PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
            {
                Console.Error.WriteLine("Política inválida: " + reason);
                return 1;
            }

            PolicyApp app = doc.Apps.Find(a => string.Equals(a.Id, idOrPath, StringComparison.OrdinalIgnoreCase));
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

            string callerSid;
            string callerName;
            try
            {
                using (var w = System.Security.Principal.WindowsIdentity.GetCurrent())
                {
                    callerSid = w.User?.Value ?? string.Empty;
                    callerName = w.Name ?? string.Empty;
                }
            }
            catch
            {
                callerSid = string.Empty;
                callerName = Environment.UserDomainName + "\\" + Environment.UserName;
            }

            var vr = Core.PolicyValidator.Validate(app, args, callerSid);
            Console.WriteLine("App      : " + app.Name + " (" + app.Id + ")");
            Console.WriteLine("Ruta     : " + app.Path);
            Console.WriteLine("Caller   : " + callerName + " [" + callerSid + "]");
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
            Console.WriteLine("Escuchando named pipe en primer plano (díagnóstico). Pipe: " + PipeProtocol.PipeName);
            Console.WriteLine("Pulse Ctrl+C para salir.");
            RunAsAdministrator.Service.PipeServer.Start();
            var wait = new System.Threading.ManualResetEvent(false);
            Console.CancelKeyPress += (s, e) => { e.Cancel = true; wait.Set(); };
            wait.WaitOne();
            RunAsAdministrator.Service.PipeServer.Stop();
            return 0;
        }

        private static int ConfigureSecurity()
        {
            Core.AdminGuard.RequireAdmin("configurar los permisos locales");
            Core.ProtectedPaths.EnsureDirectories();
            Console.WriteLine("ACLs aplicadas.");
            Console.WriteLine("  Datos   : " + AppPaths.ProgramDataAppPath);
            Console.WriteLine("  Config  : " + AppPaths.ConfigPath);
            Console.WriteLine("  Logs    : " + AppPaths.LogsPath);
            Console.WriteLine("  Audit   : " + AppPaths.AuditPath);
            Console.WriteLine("  State   : " + AppPaths.StatePath);
            Console.WriteLine("  Policy  : " + AppPaths.PolicyPath + " (Users: lectura)");
            return 0;
        }

        private static int AuditList(string offsetText, string limitText)
        {
            Core.AdminGuard.RequireAdmin("consultar la auditoría local");
            int offset = 0;
            int limit = 100;
            if (!string.IsNullOrWhiteSpace(offsetText)) int.TryParse(offsetText, out offset);
            if (!string.IsNullOrWhiteSpace(limitText)) int.TryParse(limitText, out limit);

            var page = Core.AuditStore.ReadPage(offset, limit);
            Console.WriteLine($"Auditoría: {page.Items.Count} de {page.Total} evento(s) (offset {page.Offset}, limit {page.Limit})");
            foreach (var item in page.Items)
            {
                Console.WriteLine($"{item.Timestamp} | {item.Action} | {item.AppId} | {item.AppName} | {item.CallerSid}{item.CallerAccount} | {item.Details}");
            }
            return 0;
        }

        private static int AuditExport(string destination)
        {
            Core.AdminGuard.RequireAdmin("exportar la auditoría local");
            string full;
            try { full = Path.GetFullPath(destination); }
            catch (Exception ex) { Console.Error.WriteLine("Ruta inválida: " + ex.Message); return 1; }

            string csv = Core.AuditStore.ExportCsv();
            File.WriteAllText(full, csv, new System.Text.UTF8Encoding(false));
            Console.WriteLine("Auditoría exportada: " + full);
            return 0;
        }

        private static int AuditAlerts()
        {
            Core.AdminGuard.RequireAdmin("consultar alertas de auditoría");
            var alerts = Core.AuditStore.GetAlerts();
            if (alerts.Count == 0)
            {
                Console.WriteLine("Sin alertas locales.");
                return 0;
            }
            foreach (var alert in alerts)
            {
                Console.WriteLine($"[{alert.Code}] {alert.Message}: {alert.Count}");
            }
            return 0;
        }

        private static int Status()
        {
            Core.AdminGuard.RequireAdmin("consultar el estado");
            Console.WriteLine("=== RunAsAdministrator status ===");
            Console.WriteLine("PolicyPath        : " + AppPaths.PolicyPath);
            Console.WriteLine("ConfigPath        : " + AppPaths.ConfigPath);
            Console.WriteLine("LogsPath          : " + AppPaths.LogsPath);
            Console.WriteLine("AuditPath         : " + AppPaths.AuditPath);
            Console.WriteLine("StatePath         : " + AppPaths.StatePath);
            Console.WriteLine("TelemetryPath     : " + AppPaths.TelemetryPath);
            Console.WriteLine("Credenciales svc  : " + (Core.ServiceCredentials.Exists ? "sí" : "NO"));
            Console.WriteLine("Llave privada     : " + (File.Exists(Core.PolicyKeyStore.PrivateKeyPath) ? "sí" : "NO"));
            if (Core.PolicyReader.TryLoadVerified(out PolicyDocument doc, out string reason))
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
