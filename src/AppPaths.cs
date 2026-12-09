using System;
using System.Collections.Generic;
using System.IO;

namespace ClamGuard
{
    /// <summary>
    /// Rutas y constantes compartidas por la interfaz y el servicio residente.
    /// </summary>
    public static class AppPaths
    {
        public const string ProductName = "ClamGuard";
        public const string ProductVersion = "1.3.0";
        public const string ServiceName = "ClamGuardResident";
        public const string ServiceDisplayName = "ClamGuard Resident (ClamAV)";
        public const int ClamdPort = 3310;

        private static readonly string DataRoot = ResolveDataRoot();

        /// <summary>
        /// Indica si se ignoró CLAMGUARD_DATA (se registra al iniciar).
        /// </summary>
        public static bool CustomDataIgnored { get; private set; }

        private static string ResolveDataRoot()
        {
            string custom = Environment.GetEnvironmentVariable("CLAMGUARD_DATA");
            // CLAMGUARD_DATA solo se acepta en la compilación de prueba o sin
            // privilegios: cualquier programa del usuario puede definir variables
            // de entorno y así desviar la versión normal a una carpeta suya.
            if (!string.IsNullOrEmpty(custom) && Elevation.IsElevated && !IsTestExecutable())
            {
                CustomDataIgnored = true;
                custom = null;
            }
            if (!string.IsNullOrEmpty(custom))
            {
                try
                {
                    string full = Path.GetFullPath(custom.Trim().Trim('"'));
                    if (!string.IsNullOrEmpty(full)) return full.TrimEnd('\\');
                }
                catch
                {
                }
            }
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ProductName);
        }

        private static bool IsTestExecutable()
        {
            try
            {
                string exe = ExePath;
                return !string.IsNullOrEmpty(exe) &&
                    Path.GetFileName(exe).IndexOf(".Test", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch
            {
                return false;
            }
        }

        public static string DataDir { get { return DataRoot; } }
        public static string SettingsFile { get { return Path.Combine(DataRoot, "settings.json"); } }
        public static string StateFile { get { return Path.Combine(DataRoot, "state.json"); } }
        public static string DefenderStateFile { get { return Path.Combine(DataRoot, "defender-state.json"); } }
        /// <summary>Último resultado de cada herramienta de la página Herramientas.</summary>
        public static string ToolResultsFile { get { return Path.Combine(DataRoot, "tools.json"); } }
        public static string LogsDir { get { return Path.Combine(DataRoot, "logs"); } }
        public static string DatabaseDir { get { return Path.Combine(DataRoot, "db"); } }
        public static string QuarantineDir { get { return Path.Combine(DataRoot, "quarantine"); } }
        public static string DownloadsDir { get { return Path.Combine(DataRoot, "downloads"); } }
        public static string TempDir { get { return Path.Combine(DataRoot, "temp"); } }
        public static string HistoryDir { get { return Path.Combine(DataRoot, "history"); } }
        public static string LocksDir { get { return Path.Combine(DataRoot, "locks"); } }
        public static string AllowListFile { get { return Path.Combine(DataRoot, "allowlist.txt"); } }
        public static string ThreatHistoryFile { get { return Path.Combine(HistoryDir, "threats.csv"); } }
        public static string UpdatesDir { get { return Path.Combine(DownloadsDir, "updates"); } }
        public static string ClamdConf { get { return Path.Combine(DataRoot, "clamd.conf"); } }
        public static string FreshclamConf { get { return Path.Combine(DataRoot, "freshclam.conf"); } }
        /// <summary>Carpeta de trabajo del motor clamd (registro y temporales).</summary>
        public static string EngineDir { get { return Path.Combine(DataRoot, "engine"); } }
        public static string EngineTempDir { get { return Path.Combine(EngineDir, "tmp"); } }
        public static string ClamdLog { get { return Path.Combine(EngineDir, "clamd.log"); } }
        public static string FreshclamLog { get { return Path.Combine(LogsDir, "freshclam.log"); } }
        public static string GuiLog { get { return Path.Combine(LogsDir, "clamguard.log"); } }
        public static string ServiceLog { get { return Path.Combine(LogsDir, "resident.log"); } }
        public static string MsiLog { get { return Path.Combine(LogsDir, "msi-install.log"); } }
        public static string ExePath
        {
            get
            {
                // GetEntryAssembly es null si el ensamblado lo carga otro proceso
                // (por ejemplo, las pruebas automáticas): se usa el propio ClamGuard.
                System.Reflection.Assembly assembly = System.Reflection.Assembly.GetEntryAssembly() ??
                    typeof(AppPaths).Assembly;
                return assembly.Location;
            }
        }
        public static string AppDir
        {
            get
            {
                try { return Path.GetDirectoryName(ExePath); }
                catch { return null; }
            }
        }

        public static void EnsureLayout()
        {
            // Primero se valida y protege la raíz (solo SYSTEM y Administradores);
            // después se crean las subcarpetas, que heredan esos permisos.
            SecureFs.HardenDataDirectory();
            Directory.CreateDirectory(DataRoot);
            Directory.CreateDirectory(LogsDir);
            Directory.CreateDirectory(DatabaseDir);
            Directory.CreateDirectory(QuarantineDir);
            Directory.CreateDirectory(DownloadsDir);
            Directory.CreateDirectory(TempDir);
            Directory.CreateDirectory(HistoryDir);
            Directory.CreateDirectory(LocksDir);
            Directory.CreateDirectory(EngineDir);
            EngineAccess.Grant();
        }

        public static bool IsValidClamAvDir(string dir, bool requireClamd)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            try
            {
                dir = NormalizeDirectory(dir);
                if (!File.Exists(Path.Combine(dir, "clamscan.exe"))) return false;
                if (!File.Exists(Path.Combine(dir, "freshclam.exe"))) return false;
                if (requireClamd && !File.Exists(Path.Combine(dir, "clamd.exe"))) return false;
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static string NormalizeDirectory(string value)
        {
            if (value == null) return null;
            value = value.Trim().Trim('"');
            if (value.Length == 0) return null;
            try
            {
                if (File.Exists(value)) value = Path.GetDirectoryName(value);
                return Path.GetFullPath(value).TrimEnd('\\', '/');
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Busca una instalación de ClamAV de confianza. Devuelve null si no
        /// encuentra una válida. Solo se aceptan carpetas que únicamente pueden
        /// modificar SYSTEM, Administradores o TrustedInstaller: el servicio
        /// ejecuta clamd.exe y freshclam.exe con privilegios de sistema.
        /// </summary>
        public static string FindClamAvDirectory(string preferred)
        {
            string dir = NormalizeDirectory(preferred);
            if (IsValidClamAvDir(dir, false) && IsTrustedClamAvDir(dir)) return dir;

            List<string> candidates = ClamAvCandidates();
            for (int i = 0; i < candidates.Count; i++)
            {
                string candidate = NormalizeDirectory(candidates[i]);
                if (IsValidClamAvDir(candidate, false) && IsTrustedClamAvDir(candidate)) return candidate;
            }
            // No se busca en PATH ni en C:\ClamAV: son ubicaciones que un usuario
            // sin privilegios puede controlar.
            return null;
        }

        public static bool IsTrustedClamAvDir(string dir)
        {
            return SecureFs.IsTrustedExecutableDirectory(dir,
                "clamd.exe", "clamscan.exe", "freshclam.exe", "clamdscan.exe");
        }

        public static List<string> ClamAvCandidates()
        {
            List<string> list = new List<string>();
            AddCandidate(list, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClamAV"));
            AddCandidate(list, Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "ClamAV"));
            AddCandidate(list, Path.Combine(DataRoot, "clamav"));
            return list;
        }

        private static void AddCandidate(List<string> list, string path)
        {
            if (!string.IsNullOrEmpty(path) && !list.Contains(path)) list.Add(path);
        }

        /// <summary>
        /// Carpetas que vigila el residente: las configuradas y, si se eligió,
        /// el Escritorio, Descargas, Documentos y la carpeta temporal de cada
        /// usuario del equipo (el servicio se ejecuta como SYSTEM y no tiene
        /// las carpetas de ningún usuario como propias).
        /// </summary>
        public static List<string> EffectiveMonitorPaths(AppSettings settings)
        {
            List<string> list = new List<string>();
            if (settings == null) return list;
            if (settings.MonitorPaths != null)
            {
                foreach (string p in settings.MonitorPaths) AddIfDirectory(list, p);
            }
            if (settings.MonitorAllProfiles)
            {
                foreach (string profile in UserProfileDirectories())
                {
                    AddIfDirectory(list, Path.Combine(profile, "Desktop"));
                    AddIfDirectory(list, Path.Combine(profile, "Downloads"));
                    AddIfDirectory(list, Path.Combine(profile, "Documents"));
                    AddIfDirectory(list, Path.Combine(profile, @"AppData\Local\Temp"));
                }
            }
            return list;
        }

        /// <summary>
        /// Carpetas de perfil de las cuentas de usuario del equipo (no las de
        /// servicios del sistema).
        /// </summary>
        public static List<string> UserProfileDirectories()
        {
            List<string> result = new List<string>();
            try
            {
                using (Microsoft.Win32.RegistryKey list = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (list == null) return result;
                    foreach (string sid in list.GetSubKeyNames())
                    {
                        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) continue;
                        using (Microsoft.Win32.RegistryKey key = list.OpenSubKey(sid))
                        {
                            string path = key == null ? null : key.GetValue("ProfileImagePath") as string;
                            if (string.IsNullOrEmpty(path)) continue;
                            path = Environment.ExpandEnvironmentVariables(path);
                            if (Directory.Exists(path) && !ContainsPath(result, path)) result.Add(path);
                        }
                    }
                }
            }
            catch
            {
            }
            return result;
        }

        public static List<string> DefaultMonitoredPaths()
        {
            List<string> list = new List<string>();
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            AddIfDirectory(list, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            AddIfDirectory(list, Path.Combine(profile, "Downloads"));
            AddIfDirectory(list, Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            AddIfDirectory(list, Path.GetTempPath());
            return list;
        }

        public static List<string> DefaultQuickScanPaths()
        {
            List<string> list = DefaultMonitoredPaths();
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            AddIfDirectory(list, Path.Combine(appData, @"Microsoft\Windows\Start Menu\Programs\Startup"));
            return list;
        }

        private static void AddIfDirectory(List<string> list, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                string full = Path.GetFullPath(path).TrimEnd('\\');
                if (Directory.Exists(full) && !ContainsPath(list, full)) list.Add(full);
            }
            catch
            {
            }
        }

        public static bool ContainsPath(List<string> list, string path)
        {
            if (list == null) return false;
            for (int i = 0; i < list.Count; i++)
            {
                if (string.Equals(list[i], path, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public static bool IsUnder(string path, string directory)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(directory)) return false;
            try
            {
                string fullPath = Path.GetFullPath(path);
                string fullDir = Path.GetFullPath(directory).TrimEnd('\\');
                return fullPath.StartsWith(fullDir + "\\", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(fullPath, fullDir, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        public static long GetFreeSpace(string path)
        {
            try
            {
                string root = Path.GetPathRoot(Path.GetFullPath(path));
                if (string.IsNullOrEmpty(root)) return 0;
                DriveInfo drive = new DriveInfo(root);
                return drive.AvailableFreeSpace;
            }
            catch
            {
                return 0;
            }
        }
    }
}
