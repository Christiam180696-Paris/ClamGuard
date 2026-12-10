using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using Microsoft.Win32;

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
        /// Carpetas que vigila el residente: las de <see cref="BaseMonitorPaths"/>
        /// y, si está activada la vigilancia ampliada, las de
        /// <see cref="ExtendedMonitorPaths"/>. Solo las que existen y sin duplicados.
        /// Es la única fuente de la lista de rutas del residente.
        /// </summary>
        public static List<string> EffectiveMonitorPaths(AppSettings settings)
        {
            return EffectiveMonitorPaths(settings, RegistryUserFolders.Instance);
        }

        public static List<string> EffectiveMonitorPaths(AppSettings settings, IUserFolders folders)
        {
            List<string> list = BaseMonitorPaths(settings);
            if (settings != null && settings.MonitorExtendedPaths && folders != null)
            {
                foreach (string p in ExtendedMonitorPaths(folders)) AddIfDirectory(list, p);
            }
            return list;
        }

        /// <summary>
        /// Carpetas configuradas y, si se eligió, el Escritorio, Descargas,
        /// Documentos y la carpeta temporal de cada usuario del equipo (el
        /// servicio se ejecuta como SYSTEM y no tiene las carpetas de ningún
        /// usuario como propias).
        /// </summary>
        public static List<string> BaseMonitorPaths(AppSettings settings)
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

        private const string StartupRelative = @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
        private const string OutlookRelative = @"AppData\Local\Microsoft\Windows\INetCache\Content.Outlook";

        /// <summary>
        /// Vigilancia ampliada: Inicio de cada usuario y común, AppData (Roaming y
        /// Local), la caché de adjuntos de Outlook, el Escritorio y los Documentos
        /// (redirigidos si lo están) de cada perfil, la raíz de ProgramData (solo
        /// ese nivel, ver <see cref="IsRootOnlyMonitorPath"/>) y C:\Users\Public.
        /// No comprueba si existen.
        /// </summary>
        public static List<string> ExtendedMonitorPaths(IUserFolders folders)
        {
            List<string> list = new List<string>();
            IList<string> profiles = folders == null ? null : folders.ProfileDirectories();
            if (profiles != null)
            {
                foreach (string profile in profiles)
                {
                    if (string.IsNullOrEmpty(profile)) continue;
                    AddUnique(list, Path.Combine(profile, StartupRelative));
                    AddUnique(list, Path.Combine(profile, @"AppData\Roaming"));
                    AddUnique(list, Path.Combine(profile, @"AppData\Local"));
                    AddUnique(list, Path.Combine(profile, OutlookRelative));
                    AddUnique(list, ShellFolderOrDefault(folders, profile, "Desktop", "Desktop"));
                    AddUnique(list, ShellFolderOrDefault(folders, profile, "Personal", "Documents"));
                }
            }
            AddUnique(list, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
            foreach (string root in RootOnlyMonitorPaths()) AddUnique(list, root);
            AddUnique(list, PublicProfileDirectory());
            return list;
        }

        private static string ShellFolderOrDefault(IUserFolders folders, string profile, string valueName, string defaultName)
        {
            string value = null;
            try { value = folders.ShellFolder(profile, valueName); }
            catch { }
            return string.IsNullOrEmpty(value) ? Path.Combine(profile, defaultName) : value;
        }

        /// <summary>
        /// Carpetas que el residente vigila solo en su primer nivel, sin
        /// subcarpetas: hoy, la raíz de ProgramData (allí se dejan caer
        /// ejecutables sueltos, pero sus subcarpetas cambian sin parar).
        /// </summary>
        public static List<string> RootOnlyMonitorPaths()
        {
            return new List<string>(RootOnlyMonitorPathsCached());
        }

        // GetFolderPath se consulta una vez: IsRootOnlyMonitorPath se usa en cada
        // evento de archivo del residente.
        private static List<string> _rootOnlyMonitorPaths;

        private static List<string> RootOnlyMonitorPathsCached()
        {
            List<string> cached = _rootOnlyMonitorPaths;
            if (cached != null) return cached;
            List<string> list = new List<string>();
            AddUnique(list, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
            _rootOnlyMonitorPaths = list;
            return list;
        }

        public static bool IsRootOnlyMonitorPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                return ContainsPath(RootOnlyMonitorPathsCached(), Path.GetFullPath(path).TrimEnd('\\'));
            }
            catch
            {
                return false;
            }
        }

        /// <summary>C:\Users\Public (o donde esté la carpeta pública de perfiles).</summary>
        private static string PublicProfileDirectory()
        {
            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
            string dir = string.IsNullOrEmpty(desktop) ? null : Path.GetDirectoryName(desktop);
            if (string.IsNullOrEmpty(dir)) dir = Environment.GetEnvironmentVariable("PUBLIC");
            return dir;
        }

        /// <summary>Carpeta que contiene los perfiles de usuario (C:\Users).</summary>
        private static string UsersDirectory()
        {
            string pub = PublicProfileDirectory();
            string dir = string.IsNullOrEmpty(pub) ? null : Path.GetDirectoryName(pub);
            return string.IsNullOrEmpty(dir) ? @"C:\Users" : dir;
        }

        /// <summary>
        /// Patrones (formato <see cref="PathPatterns"/>) que el residente no
        /// analiza: cachés que cambian sin parar dentro de AppData, la carpeta de
        /// datos de ClamGuard y la de Windows Defender. Los que empiezan por «!»
        /// son excepciones (los adjuntos de Outlook dentro de INetCache).
        /// </summary>
        public static List<string> MonitorExclusions()
        {
            string local = Path.Combine(UsersDirectory(), @"*\AppData\Local") + "\\";
            List<string> list = new List<string>();
            foreach (string browser in new string[] { @"Google\Chrome\User Data\*\", @"Microsoft\Edge\User Data\*\" })
            {
                list.Add(local + browser + "Cache");
                list.Add(local + browser + "Code Cache");
                list.Add(local + browser + "GPUCache");
            }
            list.Add(local + @"Mozilla\Firefox\Profiles\*\cache2");
            list.Add(local + "Packages");
            list.Add(local + @"Microsoft\Windows\INetCache");
            list.Add(PathPatterns.ExceptionPrefix + local + @"Microsoft\Windows\INetCache\Content.Outlook");
            list.Add(local + @"Microsoft\Windows\Explorer");
            list.Add(local + "CrashDumps");
            list.Add(local + "D3DSCache");
            list.Add(local + @"NVIDIA\DXCache");
            list.Add(local + @"NVIDIA\GLCache");
            list.Add(local + @"AMD\DxCache");
            list.Add(local + @"AMD\DxcCache");
            list.Add(local + @"AMD\GLCache");
            list.Add(local + @"AMD\VkCache");
            list.Add(DataDir);
            list.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                @"Microsoft\Windows Defender"));
            return list;
        }

        private static void AddUnique(List<string> list, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                string full = Path.GetFullPath(path).TrimEnd('\\');
                if (!ContainsPath(list, full)) list.Add(full);
            }
            catch
            {
            }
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

    /// <summary>
    /// Perfiles de usuario del equipo y sus carpetas de shell (Escritorio,
    /// Documentos), que pueden estar redirigidas. Sustituible en las pruebas.
    /// </summary>
    public interface IUserFolders
    {
        IList<string> ProfileDirectories();

        /// <summary>
        /// Valor de «User Shell Folders» (por ejemplo, Desktop o Personal) del
        /// perfil, ya expandido; null si no se puede saber (colmena no cargada).
        /// </summary>
        string ShellFolder(string profileDir, string valueName);
    }

    /// <summary>
    /// Implementación real: ProfileList del registro y
    /// HKU\&lt;SID&gt;\...\Explorer\User Shell Folders de cada colmena cargada.
    /// </summary>
    public sealed class RegistryUserFolders : IUserFolders
    {
        public static readonly RegistryUserFolders Instance = new RegistryUserFolders();

        private const string ShellFoldersKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";
        private static readonly string[] SystemVariables = { "SystemDrive", "SystemRoot", "ProgramData", "ALLUSERSPROFILE", "PUBLIC" };

        public IList<string> ProfileDirectories()
        {
            string defaultProfile, publicProfile;
            Dictionary<string, string> profiles = CleanupRoots.ReadProfileList(out defaultProfile, out publicProfile);
            return CleanupRoots.ParseProfileList(profiles, defaultProfile, publicProfile);
        }

        public string ShellFolder(string profileDir, string valueName)
        {
            if (string.IsNullOrEmpty(profileDir) || string.IsNullOrEmpty(valueName)) return null;
            try
            {
                string sid = SidOf(profileDir);
                if (sid == null) return null;
                RegistryView view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
                using (RegistryKey users = RegistryKey.OpenBaseKey(RegistryHive.Users, view))
                using (RegistryKey key = users.OpenSubKey(sid + "\\" + ShellFoldersKey))
                {
                    if (key == null) return null;
                    string raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (string.IsNullOrEmpty(raw)) return null;

                    Dictionary<string, string> vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    foreach (string name in SystemVariables)
                    {
                        string value = Environment.GetEnvironmentVariable(name);
                        if (!string.IsNullOrEmpty(value)) vars[name] = value;
                    }
                    vars["USERPROFILE"] = profileDir;
                    // Variables propias del usuario (por ejemplo, %OneDrive%).
                    using (RegistryKey env = users.OpenSubKey(sid + "\\Environment"))
                    {
                        if (env != null)
                        {
                            foreach (string name in env.GetValueNames())
                            {
                                string value = env.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                                if (!string.IsNullOrEmpty(name) && !string.IsNullOrEmpty(value) &&
                                    !string.Equals(name, "USERPROFILE", StringComparison.OrdinalIgnoreCase))
                                    vars[name] = Expand(value, vars);
                            }
                        }
                    }
                    string path = Expand(raw, vars).Trim();
                    // Variables desconocidas, rutas relativas o de red: se usa la de por defecto.
                    if (path.IndexOf('%') >= 0 || path.StartsWith(@"\\", StringComparison.Ordinal) ||
                        !Path.IsPathRooted(path)) return null;
                    return path;
                }
            }
            catch
            {
                return null;
            }
        }

        private static string Expand(string value, Dictionary<string, string> vars)
        {
            return Regex.Replace(value, "%([^%]+)%", delegate(Match m)
            {
                string v;
                return vars.TryGetValue(m.Groups[1].Value, out v) ? v : m.Value;
            });
        }

        private static string SidOf(string profileDir)
        {
            string target = profileDir.Trim().TrimEnd('\\');
            string defaultProfile, publicProfile;
            foreach (KeyValuePair<string, string> kv in CleanupRoots.ReadProfileList(out defaultProfile, out publicProfile))
            {
                string path = Environment.ExpandEnvironmentVariables(kv.Value ?? string.Empty).Trim().TrimEnd('\\');
                if (string.Equals(path, target, StringComparison.OrdinalIgnoreCase)) return kv.Key;
            }
            return null;
        }
    }
}
