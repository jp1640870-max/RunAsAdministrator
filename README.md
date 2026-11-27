![GitHub release (latest by date)](https://img.shields.io/github/v/release/jp1640870-max/RunAsAdministrator)
![GitHub Releases](https://img.shields.io/github/downloads/jp1640870-max/RunAsAdministrator/latest/total)
![.NET](https://img.shields.io/badge/.NET-8.0-512BD4)
![Platform](https://img.shields.io/badge/platform-Windows-blue)

# RunAsAdministrator

A powerful Windows utility that enables administrators to start applications with elevated privileges while logged in as a standard user. Perfect for IT professionals managing workstations in enterprise environments.

This is a **fork** of [HendrikKoelbel/RunAsAdmin](https://github.com/HendrikKoelbel/RunAsAdmin), hardened and renamed to **RunAsAdministrator**.

## Features

- **🔐 Secure Credential Storage**: Passwords are encrypted using Windows DPAPI (Data Protection API)
- **👥 User Management**:
  - Supports both local and Active Directory users
  - Automatic discovery of cached AD users from local profiles
  - Works seamlessly in non-AD environments
- **🌐 Multi-Domain Support**: Automatically detects and lists available domains
- **🚀 UAC Integration**: Leverages Windows UAC for secure privilege elevation
- **📝 Comprehensive Logging**: Detailed logging with Serilog and LiteDB for troubleshooting
- **🎨 Modern UI**: Built with MahApps.Metro for a sleek, modern interface
- **🖥️ Single-File Deployment**: Optimized for single-file publishing

## Getting Started

You can easily download and run the program [here](https://github.com/jp1640870-max/RunAsAdministrator/releases/latest)

### Prerequisites

**Required:**
- .NET 8.0 Desktop Runtime (LTS)
- Windows Operating System

**Download .NET 8.0 Runtime:**

| Architecture | Download Link |
|--------------|---------------|
| **x64** (most common) | [Download](https://dotnet.microsoft.com/en-us/download/dotnet/thank-you/runtime-desktop-8.0.22-windows-x64-installer) |
| **x86** (32-bit) | [Download](https://dotnet.microsoft.com/en-us/download/dotnet/thank-you/runtime-desktop-8.0.22-windows-x86-installer) |
| **ARM64** | [Download](https://dotnet.microsoft.com/en-us/download/dotnet/thank-you/runtime-desktop-8.0.22-windows-arm64-installer) |

### Installation

1. Download the latest release from [Releases](https://github.com/jp1640870-max/RunAsAdministrator/releases/latest)
2. Extract the ZIP file to your desired location
3. Run `RunAsAdministrator.exe`

**Note:** The application must be run from a local drive (not from a network share).

## How It Works

1. **Launch the Application**: Start RunAsAdministrator.exe with administrator privileges
2. **Select Credentials**: Choose or enter domain/username and password
3. **Select Program**: Click "Start Program with Admin Rights" and select the executable
4. **Automatic Elevation**: The selected program runs with elevated privileges using the specified credentials

## Security Hardening

This fork removes several unsafe behaviors present in the original codebase. See [docs/MODIFICACIONES.md](docs/MODIFICACIONES.md) for the full breakdown.

- No automatic updates from third-party repositories (updates are distributed by IT installers)
- No hardcoded encryption keys for legacy data
- No removal of the Mark-of-the-Web / SmartScreen protection
- No arbitrary elevation to launch the tool itself
- No forest-wide Active Directory user inventory on startup

## Built With

### Core Dependencies

* **[UACHelper](https://github.com/falahati/UACHelper)** - UAC (User Account Control) management and detection
* **[Config.Net.Json](https://github.com/aloneguid/config)** - Configuration management library
* **[LiteDB](https://github.com/mbdavid/litedb)** - NoSQL document database for logging storage
* **[Serilog.Sinks.LiteDB](https://github.com/serilog/serilog)** - Structured logging with LiteDB sink

### UI & Presentation

* **[MahApps.Metro](https://github.com/MahApps/MahApps.Metro)** - Modern WPF UI framework
* **[ControlzEx](https://github.com/ControlzEx/ControlzEx)** - Shared controls for MahApps.Metro

### Utilities

* **[Newtonsoft.Json](https://github.com/JamesNK/Newtonsoft.Json)** - High-performance JSON framework
* **[TaskScheduler](https://github.com/dahall/TaskScheduler)** - Windows Task Scheduler wrapper
* **[Castle.Core](https://github.com/castleproject/Core)** - Core library for dynamic proxy generation

### Windows Integration

* **System.DirectoryServices** - Active Directory integration
* **System.DirectoryServices.AccountManagement** - User and group management
* **System.Configuration.ConfigurationManager** - Configuration file management
* **System.IO.FileSystem.AccessControl** - File system security management

## Versioning

For the versions available, see the [tags on this repository](https://github.com/jp1640870-max/RunAsAdministrator/tags).

## Authors

* **Hendrik Koelbel** - *Initial work* - [HendrikKoelbel](https://github.com/HendrikKoelbel)

See also the list of [contributors](https://github.com/HendrikKoelbel/RunAsAdmin/contributors) who participated in this project.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details