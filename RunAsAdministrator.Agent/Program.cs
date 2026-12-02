using System;
using RunAsAdministrator.Core;

namespace RunAsAdministrator.Agent
{
    /// <summary>
    /// Entrada del agente. Solo modos no visuales: servicio, ejecución, firma,
    /// IFEO y diagnóstico.
    /// </summary>
    public static class Program
    {
        public static int Main(string[] args)
        {
            string exe = AppPaths.ExecutablePath;
            if (string.IsNullOrWhiteSpace(exe)) exe = Environment.ProcessPath;
            return AgentCli.Run(args, exe);
        }
    }
}
