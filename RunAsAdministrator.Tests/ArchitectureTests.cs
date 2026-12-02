using System;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using Xunit;

namespace RunAsAdministrator.Tests
{
    public class ArchitectureTests
    {
        private static string[] References(string assemblyFileName)
        {
            string path = Path.Combine(AppContext.BaseDirectory, assemblyFileName);
            using (var stream = File.OpenRead(path))
            using (var pe = new PEReader(stream))
            {
                MetadataReader reader = pe.GetMetadataReader();
                return reader.AssemblyReferences
                    .Select(h => reader.GetString(reader.GetAssemblyReference(h).Name))
                    .ToArray();
            }
        }

        private static string[] ProductReferences(string assemblyFileName) =>
            References(assemblyFileName)
                .Where(n => n.StartsWith("RunAsAdministrator", StringComparison.Ordinal))
                .OrderBy(n => n, StringComparer.Ordinal)
                .ToArray();

        [Fact]
        public void Contracts_No_Depende_De_Otros_Proyectos()
        {
            Assert.Empty(ProductReferences("RunAsAdministrator.Contracts.dll"));
        }

        [Fact]
        public void Core_Solo_Depende_De_Contracts()
        {
            string[] refs = ProductReferences("RunAsAdministrator.Core.dll");

            Assert.Contains("RunAsAdministrator.Contracts", refs);
            Assert.DoesNotContain("RunAsAdministrator.Agent", refs);
            Assert.DoesNotContain("RunAsAdministrator.Console", refs);
            Assert.DoesNotContain("RunAsAdministrator", refs);
        }

        [Fact]
        public void Agent_Depende_De_Core_Y_Contracts_Sin_UI()
        {
            string[] refs = ProductReferences("RunAsAdministrator.Agent.dll");
            string[] all = References("RunAsAdministrator.Agent.dll");

            Assert.Contains("RunAsAdministrator.Contracts", refs);
            Assert.Contains("RunAsAdministrator.Core", refs);
            Assert.DoesNotContain("RunAsAdministrator.Console", refs);
            Assert.DoesNotContain("RunAsAdministrator", refs);

            Assert.DoesNotContain("PresentationFramework", all);
            Assert.DoesNotContain("PresentationCore", all);
            Assert.DoesNotContain("WindowsBase", all);
            Assert.DoesNotContain("System.Windows.Forms", all);
            Assert.DoesNotContain("MahApps.Metro", all);
            Assert.DoesNotContain("ControlzEx", all);
        }

        [Fact]
        public void Console_Solo_Depende_De_Contracts()
        {
            string[] refs = ProductReferences("RunAsAdministrator.Console.dll");

            Assert.Contains("RunAsAdministrator.Contracts", refs);
            Assert.DoesNotContain("RunAsAdministrator.Core", refs);
            Assert.DoesNotContain("RunAsAdministrator.Agent", refs);
            Assert.DoesNotContain("RunAsAdministrator", refs);
        }

        [Fact]
        public void Core_No_Referencia_UI()
        {
            string[] all = References("RunAsAdministrator.Core.dll");

            Assert.DoesNotContain("PresentationFramework", all);
            Assert.DoesNotContain("PresentationCore", all);
            Assert.DoesNotContain("WindowsBase", all);
            Assert.DoesNotContain("System.Windows.Forms", all);
            Assert.DoesNotContain("MahApps.Metro", all);
            Assert.DoesNotContain("ControlzEx", all);
        }
    }
}
