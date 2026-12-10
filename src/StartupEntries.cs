using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Microsoft.Win32;

namespace ClamGuard
{
    /// <summary>Dónde está registrada una entrada del arranque de Windows.</summary>
    public enum StartupLocation { RunKey, RunOnceKey, StartupFolder, ScheduledTask, Service }

    /// <summary>Una entrada del arranque automático tal como está en el sistema.</summary>
    public sealed class StartupEntry
    {
        public StartupLocation Location;
        /// <summary>"HKLM64", "HKLM32", un SID, "Common", el perfil o "System" (tareas y servicios).</summary>
        public string Scope;
        /// <summary>Nombre del valor, del acceso directo, de la tarea o del servicio.</summary>
        public string Name;
        /// <summary>Línea de comandos cruda.</summary>
        public string Command;
        /// <summary>Clave, ruta del .lnk, del XML de la tarea o clave del servicio, para poder retirarla.</summary>
        public string Source;
    }

    /// <summary>Origen de las entradas del arranque (el real o uno de prueba).</summary>
    public interface IStartupSource
    {
        IList<StartupEntry> Read();
    }

    /// <summary>Lo que ejecuta una entrada: el ejecutable y, si es un lanzador, su carga útil.</summary>
    public sealed class LaunchTarget
    {
        public string Executable;
        /// <summary>Archivo que ejecuta el lanzador (script, DLL, .hta...), o null.</summary>
        public string Payload;
        /// <summary>El ejecutable es un lanzador genérico (cmd, powershell, wscript...).</summary>
        public bool IsLauncher;
        /// <summary>Lanzador sin archivo que analizar: comando en línea, -EncodedCommand, URL...</summary>
        public bool InlineOnly;
    }

    /// <summary>
    /// Analizador de líneas de comandos del arranque: separa el ejecutable de los
    /// argumentos y, para los lanzadores genéricos, encuentra la carga útil.
    /// </summary>
    public static class StartupCommand
    {
        private static readonly string[] ExecutableExtensions =
        {
            ".exe", ".com", ".bat", ".cmd", ".scr", ".pif", ".sys", ".dll", ".cpl", ".msi"
        };

        public static LaunchTarget Resolve(string command, Func<string, bool> fileExists)
        {
            return Resolve(command, fileExists, 0);
        }

        private static LaunchTarget Resolve(string command, Func<string, bool> fileExists, int depth)
        {
            LaunchTarget target = new LaunchTarget();
            if (string.IsNullOrEmpty(command)) return target;
            if (fileExists == null) fileExists = File.Exists;

            string text = NormalizeSystemPath(Environment.ExpandEnvironmentVariables(command).Trim());
            if (text.Length == 0) return target;

            string exe, args;
            SplitExecutable(text, fileExists, out exe, out args);
            if (string.IsNullOrEmpty(exe)) return target;
            exe = ResolveBareName(NormalizeSystemPath(exe), fileExists);
            target.Executable = exe;

            string launcher = LauncherName(exe);
            if (launcher == null) return target;
            target.IsLauncher = true;

            switch (launcher)
            {
                case "cmd": ResolveCmd(target, args, fileExists, depth); break;
                case "powershell":
                case "pwsh": ResolvePowerShell(target, args, launcher == "pwsh"); break;
                case "wscript":
                case "cscript": ResolveScriptHost(target, args); break;
                case "mshta": ResolveMshta(target, args); break;
                case "rundll32": ResolveRundll32(target, args, fileExists); break;
                case "regsvr32": ResolveRegsvr32(target, args, fileExists); break;
            }
            if (target.Payload == null) target.InlineOnly = true;
            return target;
        }

        /// <summary>Nombre del lanzador genérico (sin extensión, en minúsculas) o null.</summary>
        public static string LauncherName(string executable)
        {
            if (string.IsNullOrEmpty(executable)) return null;
            string name;
            try { name = Path.GetFileName(executable).ToLowerInvariant(); }
            catch { return null; }
            if (name.EndsWith(".exe")) name = name.Substring(0, name.Length - 4);
            switch (name)
            {
                case "cmd":
                case "powershell":
                case "pwsh":
                case "wscript":
                case "cscript":
                case "mshta":
                case "rundll32":
                case "regsvr32":
                    return name;
            }
            return null;
        }

        // --- Ejecutable -------------------------------------------------------------------

        /// <summary>Quita el \??\ y el \SystemRoot\ de las rutas de servicios.</summary>
        private static string NormalizeSystemPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith("\\??\\")) path = path.Substring(4);
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (path.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase))
                path = Path.Combine(windir, path.Substring(12));
            else if (path.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase)
                || path.StartsWith("SysWOW64\\", StringComparison.OrdinalIgnoreCase))
                path = Path.Combine(windir, path);
            return path;
        }

        private static bool SafeExists(Func<string, bool> fileExists, string path)
        {
            try { return fileExists(path); }
            catch { return false; }
        }

        private static bool HasExecutableExtension(string path)
        {
            string lower = path.ToLowerInvariant();
            for (int i = 0; i < ExecutableExtensions.Length; i++)
                if (lower.EndsWith(ExecutableExtensions[i])) return true;
            return false;
        }

        private static bool HasExtension(string path)
        {
            int slash = path.LastIndexOf('\\');
            int dot = path.LastIndexOf('.');
            return dot > slash && dot < path.Length - 1;
        }

        /// <summary>
        /// Separa el ejecutable de los argumentos. Con comillas, lo que hay entre ellas.
        /// Sin comillas, como Windows: el prefijo más corto, cortado en un espacio, que
        /// existe (también con .exe añadido); si ninguno existe, hasta el primer trozo con
        /// extensión ejecutable o, si tampoco, el primer trozo.
        /// </summary>
        private static void SplitExecutable(string text, Func<string, bool> fileExists, out string exe, out string args)
        {
            text = text.Trim();
            if (text.StartsWith("\""))
            {
                int end = text.IndexOf('"', 1);
                if (end < 0)
                {
                    exe = text.Substring(1).Trim();
                    args = "";
                }
                else
                {
                    exe = text.Substring(1, end - 1).Trim();
                    args = text.Substring(end + 1).Trim();
                }
                return;
            }

            List<int> cuts = new List<int>();
            for (int i = 0; i < text.Length; i++)
                if (text[i] == ' ' || text[i] == '\t') cuts.Add(i);
            cuts.Add(text.Length);

            // Un nombre sin carpeta (powershell, rundll32.exe) es el primer trozo.
            string firstToken = text.Substring(0, cuts[0]);
            if (firstToken.IndexOf('\\') < 0 && firstToken.IndexOf('/') < 0 && firstToken.IndexOf(':') < 0)
            {
                exe = firstToken;
                args = text.Substring(cuts[0]).Trim();
                return;
            }

            for (int c = 0; c < cuts.Count; c++)
            {
                string candidate = text.Substring(0, cuts[c]).TrimEnd();
                if (candidate.Length == 0) continue;
                if (SafeExists(fileExists, candidate))
                {
                    exe = candidate;
                    args = text.Substring(cuts[c]).Trim();
                    return;
                }
                if (!HasExtension(candidate) && SafeExists(fileExists, candidate + ".exe"))
                {
                    exe = candidate + ".exe";
                    args = text.Substring(cuts[c]).Trim();
                    return;
                }
            }
            for (int c = 0; c < cuts.Count; c++)
            {
                string candidate = text.Substring(0, cuts[c]).TrimEnd();
                if (candidate.Length > 0 && HasExecutableExtension(candidate))
                {
                    exe = candidate;
                    args = text.Substring(cuts[c]).Trim();
                    return;
                }
            }
            exe = text.Substring(0, cuts[0]);
            args = text.Substring(cuts[0]).Trim();
        }

        /// <summary>Un nombre sin carpeta (rundll32.exe, shell32.dll) se busca en System32 y Windows.</summary>
        private static string ResolveBareName(string name, Func<string, bool> fileExists)
        {
            if (string.IsNullOrEmpty(name) || name.IndexOf('\\') >= 0 || name.IndexOf('/') >= 0 || name.IndexOf(':') >= 0)
                return name;
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string[] dirs = { Path.Combine(windir, "System32"), windir };
            for (int d = 0; d < dirs.Length; d++)
            {
                string full;
                try { full = Path.Combine(dirs[d], name); }
                catch { return name; }
                if (SafeExists(fileExists, full)) return full;
                if (!HasExtension(name) && SafeExists(fileExists, full + ".exe")) return full + ".exe";
            }
            return name;
        }

        /// <summary>Trozos de argumentos separados por espacios, respetando y quitando las comillas.</summary>
        public static List<string> SplitArguments(string args)
        {
            List<string> tokens = new List<string>();
            if (string.IsNullOrEmpty(args)) return tokens;
            StringBuilder current = new StringBuilder();
            bool quoted = false, any = false;
            for (int i = 0; i < args.Length; i++)
            {
                char ch = args[i];
                if (ch == '"')
                {
                    quoted = !quoted;
                    any = true;
                }
                else if ((ch == ' ' || ch == '\t') && !quoted)
                {
                    if (any) tokens.Add(current.ToString());
                    current.Length = 0;
                    any = false;
                }
                else
                {
                    current.Append(ch);
                    any = true;
                }
            }
            if (any) tokens.Add(current.ToString());
            return tokens;
        }

        // --- Reglas por lanzador --------------------------------------------------------

        private static readonly Regex CmdSwitch = new Regex(@"(?:^|\s)/[cCkKrR](?=\s|""|$)\s*(.*)$", RegexOptions.Singleline);

        private static void ResolveCmd(LaunchTarget target, string args, Func<string, bool> fileExists, int depth)
        {
            Match m = CmdSwitch.Match(args ?? "");
            if (!m.Success || depth >= 3) return;
            string rest = m.Groups[1].Value.Trim();
            // cmd /c ""C:\a b\x.exe" arg": comillas exteriores que envuelven todo el comando.
            if (rest.Length > 1 && rest.StartsWith("\"") && rest.EndsWith("\"") && CountQuotes(rest) > 2)
                rest = rest.Substring(1, rest.Length - 2).Trim();
            // Primer comando de una cadena (a & b, a && b, a | b).
            int cut = FirstUnquoted(rest, "&|");
            if (cut >= 0) rest = rest.Substring(0, cut).Trim();
            rest = StripStart(rest);
            if (rest.Length == 0) return;

            LaunchTarget inner = Resolve(rest, fileExists, depth + 1);
            if (inner.IsLauncher)
            {
                target.Payload = inner.Payload;
                target.InlineOnly = inner.InlineOnly;
            }
            else if (!string.IsNullOrEmpty(inner.Executable) && SafeExists(fileExists, inner.Executable))
            {
                target.Payload = inner.Executable;
            }
        }

        private static int CountQuotes(string s)
        {
            int n = 0;
            for (int i = 0; i < s.Length; i++) if (s[i] == '"') n++;
            return n;
        }

        private static int FirstUnquoted(string s, string chars)
        {
            bool quoted = false;
            for (int i = 0; i < s.Length; i++)
            {
                if (s[i] == '"') quoted = !quoted;
                else if (!quoted && chars.IndexOf(s[i]) >= 0) return i;
            }
            return -1;
        }

        /// <summary>Quita «start [/opciones] ["título"]» del principio de un comando de cmd.</summary>
        private static string StripStart(string rest)
        {
            if (!Regex.IsMatch(rest, @"^start(\s|$)", RegexOptions.IgnoreCase)) return rest;
            rest = rest.Substring(5).Trim();
            while (rest.StartsWith("/"))
            {
                int sp = rest.IndexOf(' ');
                rest = sp < 0 ? "" : rest.Substring(sp + 1).Trim();
            }
            if (rest.StartsWith("\""))
            {
                int end = rest.IndexOf('"', 1);
                // El primer argumento entre comillas es el título si le sigue algo más.
                if (end > 0 && rest.Substring(end + 1).Trim().Length > 0)
                    rest = rest.Substring(end + 1).Trim();
            }
            return rest;
        }

        private static bool IsPrefixOf(string token, string full, int minLength)
        {
            return token.Length >= minLength && token.Length <= full.Length && full.StartsWith(token);
        }

        private static readonly string[] PowerShellValueParameters =
        {
            "-windowstyle", "-executionpolicy", "-ep", "-version", "-psconsolefile", "-inputformat",
            "-outputformat", "-configurationname", "-workingdirectory", "-wd", "-settingsfile", "-custompipename"
        };

        private static void ResolvePowerShell(LaunchTarget target, string args, bool isPwsh)
        {
            List<string> tokens = SplitArguments(args);
            for (int i = 0; i < tokens.Count; i++)
            {
                string t = tokens[i];
                string lower = t.ToLowerInvariant();
                if (lower.StartsWith("/")) lower = "-" + lower.Substring(1);
                if (lower.StartsWith("-"))
                {
                    if (lower == "-f" || IsPrefixOf(lower, "-file", 3))
                    {
                        if (i + 1 < tokens.Count) target.Payload = tokens[i + 1];
                        return;
                    }
                    if (lower == "-e" || lower == "-ec" || IsPrefixOf(lower, "-encodedcommand", 2)
                        || lower == "-c" || IsPrefixOf(lower, "-command", 3)
                        || lower == "-")
                    {
                        target.InlineOnly = true;
                        return;
                    }
                    bool takesValue = false;
                    for (int p = 0; p < PowerShellValueParameters.Length; p++)
                    {
                        if (lower == PowerShellValueParameters[p]
                            || (lower.Length >= 3 && IsPrefixOf(lower, PowerShellValueParameters[p], 3) && lower != "-e"))
                        {
                            takesValue = true;
                            break;
                        }
                    }
                    if (takesValue) i++;
                    continue;
                }
                // Primer argumento suelto: en pwsh es -File; en powershell.exe, -Command.
                if (isPwsh || lower.EndsWith(".ps1")) target.Payload = t;
                else target.InlineOnly = true;
                return;
            }
        }

        private static void ResolveScriptHost(LaunchTarget target, string args)
        {
            List<string> tokens = SplitArguments(args);
            for (int i = 0; i < tokens.Count; i++)
            {
                if (tokens[i].StartsWith("/")) continue;
                target.Payload = tokens[i];
                return;
            }
        }

        private static bool IsRemoteOrScriptUri(string s)
        {
            string lower = s.ToLowerInvariant();
            if (lower.StartsWith("file:")) return false;
            if (lower.StartsWith("javascript:") || lower.StartsWith("vbscript:") || lower.StartsWith("about:"))
                return true;
            return lower.Contains("://");
        }

        private static void ResolveMshta(LaunchTarget target, string args)
        {
            List<string> tokens = SplitArguments(args);
            if (tokens.Count == 0) return;
            string first = tokens[0];
            if (IsRemoteOrScriptUri(first))
            {
                target.InlineOnly = true;
                return;
            }
            if (first.StartsWith("file:///", StringComparison.OrdinalIgnoreCase))
                first = first.Substring(8).Replace('/', '\\');
            target.Payload = first;
        }

        private static void ResolveRundll32(LaunchTarget target, string args, Func<string, bool> fileExists)
        {
            string a = (args ?? "").Trim();
            if (a.Length == 0) return;
            if (a.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)
                || a.StartsWith("vbscript:", StringComparison.OrdinalIgnoreCase))
            {
                target.InlineOnly = true;
                return;
            }
            string dll;
            if (a.StartsWith("\""))
            {
                int end = a.IndexOf('"', 1);
                dll = end < 0 ? a.Substring(1) : a.Substring(1, end - 1);
            }
            else
            {
                int stop = a.IndexOfAny(new char[] { ',', ' ', '\t' });
                dll = stop < 0 ? a : a.Substring(0, stop);
            }
            dll = dll.Trim();
            if (dll.Length == 0) return;
            if (IsRemoteOrScriptUri(dll))
            {
                target.InlineOnly = true;
                return;
            }
            target.Payload = ResolveBareName(dll, fileExists);
        }

        private static void ResolveRegsvr32(LaunchTarget target, string args, Func<string, bool> fileExists)
        {
            List<string> tokens = SplitArguments(args);
            for (int i = 0; i < tokens.Count; i++)
            {
                string t = tokens[i];
                if (t.StartsWith("/") || t.StartsWith("-"))
                {
                    // /i:http://... (scrobj.dll con un .sct remoto): no hay archivo local.
                    if (t.Length > 3 && t.Substring(1, 2).ToLowerInvariant() == "i:" && IsRemoteOrScriptUri(t.Substring(3)))
                    {
                        target.InlineOnly = true;
                        return;
                    }
                    continue;
                }
                target.Payload = ResolveBareName(t, fileExists);
                return;
            }
        }
    }

    /// <summary>
    /// Lee las entradas reales del arranque: Run y RunOnce de HKLM (64 y 32 bits) y de
    /// cada HKU\&lt;SID&gt; cargado de usuarios reales, carpetas de Inicio, tareas
    /// programadas y servicios. Cada ubicación se lee por separado: un fallo en una no
    /// impide leer las demás.
    /// </summary>
    public sealed class SystemStartupSource : IStartupSource
    {
        private const string RunPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        private const string RunOncePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
        private const string UserStartupRelative = @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
        public const string SystemScope = "System";
        private const int MaxTaskFiles = 20000;

        private List<string> _lastScopes = new List<string>();

        /// <summary>Scopes leídos en la última lectura, también los que no tienen entradas.</summary>
        public IList<string> LastScopes { get { return _lastScopes; } }

        public IList<StartupEntry> Read()
        {
            List<StartupEntry> list = new List<StartupEntry>();
            List<string> scopes = new List<string>();

            ReadMachineRun(list, scopes, RegistryView.Registry64, "HKLM64");
            if (Environment.Is64BitOperatingSystem) ReadMachineRun(list, scopes, RegistryView.Registry32, "HKLM32");
            ReadUserRun(list, scopes);
            ReadStartupFolders(list, scopes);
            Guard("tareas programadas", delegate { ReadTasks(list); });
            Guard("servicios", delegate { ReadServices(list); });
            scopes.Add(SystemScope);

            _lastScopes = scopes;
            return list;
        }

        private static void Guard(string what, Action action)
        {
            try { action(); }
            catch (Exception ex) { AppLog.Warn("Arranque: no se pudieron leer " + what + ": " + ex.Message); }
        }

        private static void ReadMachineRun(List<StartupEntry> list, List<string> scopes, RegistryView view, string scope)
        {
            Guard("las claves Run de " + scope, delegate
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                {
                    ReadRunKey(list, hklm, RunPath, StartupLocation.RunKey, scope, @"HKEY_LOCAL_MACHINE\" + RunPath);
                    ReadRunKey(list, hklm, RunOncePath, StartupLocation.RunOnceKey, scope, @"HKEY_LOCAL_MACHINE\" + RunOncePath);
                }
                scopes.Add(scope);
            });
        }

        private static void ReadUserRun(List<StartupEntry> list, List<string> scopes)
        {
            Guard("las claves Run de los usuarios", delegate
            {
                foreach (string sid in Registry.Users.GetSubKeyNames())
                {
                    if (!IsRealUserSid(sid)) continue;
                    string s = sid;
                    Guard("las claves Run de " + s, delegate
                    {
                        using (RegistryKey hive = Registry.Users.OpenSubKey(s))
                        {
                            if (hive == null) return;
                            string prefix = @"HKEY_USERS\" + s + @"\";
                            ReadRunKey(list, hive, RunPath, StartupLocation.RunKey, s, prefix + RunPath);
                            ReadRunKey(list, hive, RunOncePath, StartupLocation.RunOnceKey, s, prefix + RunOncePath);
                        }
                        scopes.Add(s);
                    });
                }
            });
        }

        /// <summary>SID de un usuario real (S-1-5-21-*), sin la colmena _Classes.</summary>
        public static bool IsRealUserSid(string sid)
        {
            return !string.IsNullOrEmpty(sid)
                && sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)
                && !sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase);
        }

        private static void ReadRunKey(List<StartupEntry> list, RegistryKey root, string path, StartupLocation location, string scope, string source)
        {
            using (RegistryKey key = root.OpenSubKey(path))
            {
                if (key == null) return;
                foreach (string name in key.GetValueNames())
                {
                    if (string.IsNullOrEmpty(name)) continue;
                    string value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (string.IsNullOrEmpty(value)) continue;
                    list.Add(NewEntry(location, scope, name, value, source));
                }
            }
        }

        private static StartupEntry NewEntry(StartupLocation location, string scope, string name, string command, string source)
        {
            StartupEntry e = new StartupEntry();
            e.Location = location;
            e.Scope = scope;
            e.Name = name;
            e.Command = command;
            e.Source = source;
            return e;
        }

        private static void ReadStartupFolders(List<StartupEntry> list, List<string> scopes)
        {
            Guard("la carpeta de Inicio común", delegate
            {
                string common = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
                ReadStartupFolder(list, common, "Common");
                scopes.Add("Common");
            });
            Guard("las carpetas de Inicio de los usuarios", delegate
            {
                using (RegistryKey profiles = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (profiles == null) return;
                    foreach (string sid in profiles.GetSubKeyNames())
                    {
                        if (!IsRealUserSid(sid)) continue;
                        string profile = null;
                        using (RegistryKey p = profiles.OpenSubKey(sid))
                        {
                            if (p != null) profile = p.GetValue("ProfileImagePath") as string;
                        }
                        if (string.IsNullOrEmpty(profile)) continue;
                        profile = Environment.ExpandEnvironmentVariables(profile);
                        string folder = Path.Combine(profile, UserStartupRelative);
                        string scope = profile;
                        Guard("la carpeta de Inicio de " + profile, delegate
                        {
                            if (!Directory.Exists(profile)) return;
                            ReadStartupFolder(list, folder, scope);
                            scopes.Add(scope);
                        });
                    }
                }
            });
        }

        private static void ReadStartupFolder(List<StartupEntry> list, string folder, string scope)
        {
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) return;
            foreach (string file in Directory.GetFiles(folder))
            {
                string name = Path.GetFileName(file);
                if (string.Equals(name, "desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                string command;
                if (string.Equals(Path.GetExtension(file), ".lnk", StringComparison.OrdinalIgnoreCase))
                    command = ResolveShortcut(file);
                else
                    command = "\"" + file + "\"";
                list.Add(NewEntry(StartupLocation.StartupFolder, scope, name, command, file));
            }
        }

        /// <summary>
        /// Destino y argumentos de un .lnk con WScript.Shell (COM por enlace tardío). Si
        /// falla, o el acceso directo no tiene destino de archivo, devuelve la ruta del .lnk.
        /// </summary>
        public static string ResolveShortcut(string lnkPath)
        {
            object shell = null, shortcut = null;
            try
            {
                Type t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return lnkPath;
                shell = Activator.CreateInstance(t);
                shortcut = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
                Type st = shortcut.GetType();
                string target = st.InvokeMember("TargetPath", BindingFlags.GetProperty, null, shortcut, null) as string;
                string arguments = st.InvokeMember("Arguments", BindingFlags.GetProperty, null, shortcut, null) as string;
                if (string.IsNullOrEmpty(target)) return lnkPath;
                string command = "\"" + target + "\"";
                if (!string.IsNullOrEmpty(arguments)) command += " " + arguments;
                return command;
            }
            catch
            {
                return lnkPath;
            }
            finally
            {
                if (shortcut != null && Marshal.IsComObject(shortcut)) Marshal.ReleaseComObject(shortcut);
                if (shell != null && Marshal.IsComObject(shell)) Marshal.ReleaseComObject(shell);
            }
        }

        private static void ReadTasks(List<StartupEntry> list)
        {
            string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\Tasks");
            if (!Directory.Exists(root)) return;
            Stack<string> pending = new Stack<string>();
            pending.Push(root);
            int files = 0;
            while (pending.Count > 0 && files < MaxTaskFiles)
            {
                string dir = pending.Pop();
                try
                {
                    foreach (string sub in Directory.GetDirectories(dir))
                    {
                        // Sin seguir uniones ni enlaces.
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) pending.Push(sub);
                    }
                    foreach (string file in Directory.GetFiles(dir))
                    {
                        if (++files > MaxTaskFiles) break;
                        IList<string> commands;
                        try { commands = ParseTaskXml(File.ReadAllText(file)); }
                        catch { continue; }
                        string name = file.Substring(root.Length).TrimStart('\\');
                        for (int i = 0; i < commands.Count; i++)
                        {
                            string entryName = i == 0 ? name : name + "#" + (i + 1).ToString();
                            list.Add(NewEntry(StartupLocation.ScheduledTask, SystemScope, entryName, commands[i], file));
                        }
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Arranque: no se pudo leer " + dir + ": " + ex.Message);
                }
            }
        }

        /// <summary>
        /// Líneas de comandos de las acciones Exec de un XML de tarea programada:
        /// Command (entre comillas si tiene espacios) más Arguments. Un XML dañado o con
        /// DTD devuelve una lista vacía.
        /// </summary>
        public static IList<string> ParseTaskXml(string xml)
        {
            List<string> result = new List<string>();
            if (string.IsNullOrEmpty(xml)) return result;
            try
            {
                XmlReaderSettings settings = new XmlReaderSettings();
                settings.DtdProcessing = DtdProcessing.Prohibit;
                settings.XmlResolver = null;
                XmlDocument doc = new XmlDocument();
                doc.XmlResolver = null;
                // La declaración dice UTF-16 aunque el texto ya está decodificado: se lee de un TextReader.
                using (StringReader sr = new StringReader(xml))
                using (XmlReader reader = XmlReader.Create(sr, settings))
                {
                    doc.Load(reader);
                }
                XmlNodeList execs = doc.SelectNodes("//*[local-name()='Actions']/*[local-name()='Exec']");
                if (execs == null) return result;
                foreach (XmlNode exec in execs)
                {
                    string command = ChildText(exec, "Command");
                    if (string.IsNullOrEmpty(command)) continue;
                    string arguments = ChildText(exec, "Arguments");
                    if (command.IndexOf(' ') >= 0 && !command.StartsWith("\"")) command = "\"" + command + "\"";
                    if (!string.IsNullOrEmpty(arguments)) command += " " + arguments;
                    result.Add(command);
                }
            }
            catch
            {
                result.Clear();
            }
            return result;
        }

        private static string ChildText(XmlNode parent, string localName)
        {
            foreach (XmlNode child in parent.ChildNodes)
            {
                if (child.NodeType == XmlNodeType.Element && child.LocalName == localName)
                    return child.InnerText.Trim();
            }
            return null;
        }

        private static void ReadServices(List<StartupEntry> list)
        {
            const string servicesPath = @"SYSTEM\CurrentControlSet\Services";
            using (RegistryKey services = Registry.LocalMachine.OpenSubKey(servicesPath))
            {
                if (services == null) return;
                foreach (string name in services.GetSubKeyNames())
                {
                    try
                    {
                        using (RegistryKey svc = services.OpenSubKey(name))
                        {
                            if (svc == null) continue;
                            string image = svc.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            if (string.IsNullOrEmpty(image)) continue;
                            list.Add(NewEntry(StartupLocation.Service, SystemScope, name, image,
                                @"HKEY_LOCAL_MACHINE\" + servicesPath + @"\" + name));
                        }
                    }
                    catch
                    {
                        // Clave sin permiso de lectura: se salta.
                    }
                }
            }
        }
    }

    /// <summary>
    /// Registro de entradas del arranque ya vistas. La clave es (ubicación, scope, nombre)
    /// más el destino resuelto (ejecutable y carga útil; el comando entero si es en línea).
    /// En la primera ejecución, con el archivo perdido o dañado, o con un scope nuevo
    /// (un SID o perfil que aparece por primera vez), las entradas se incorporan sin avisar.
    /// </summary>
    [DataContract]
    public sealed class StartupBaseline
    {
        [DataContract]
        public sealed class Record
        {
            [DataMember(Order = 1)] public string Key;
            [DataMember(Order = 2)] public string Scope;
            [DataMember(Order = 3)] public string Target;
        }

        [DataMember(Order = 1)] public int Version;
        [DataMember(Order = 2)] public List<string> Scopes;
        [DataMember(Order = 3)] public List<Record> Entries;

        // Sin archivo válido: la próxima comparación toma la foto en silencio.
        private bool _fresh;
        private Func<string, bool> _fileExists;

        /// <summary>Comprobación de existencia de archivos al resolver comandos (sustituible en las pruebas).</summary>
        public Func<string, bool> FileExists
        {
            get { return _fileExists ?? File.Exists; }
            set { _fileExists = value; }
        }

        public StartupBaseline()
        {
            Version = 1;
            Scopes = new List<string>();
            Entries = new List<Record>();
            _fresh = true;
        }

        /// <summary>Scopes del equipo: se leen siempre, así que nunca cuentan como nuevos.</summary>
        public static bool IsMachineScope(string scope)
        {
            return string.Equals(scope, "HKLM64", StringComparison.OrdinalIgnoreCase)
                || string.Equals(scope, "HKLM32", StringComparison.OrdinalIgnoreCase)
                || string.Equals(scope, "Common", StringComparison.OrdinalIgnoreCase)
                || string.Equals(scope, SystemStartupSource.SystemScope, StringComparison.OrdinalIgnoreCase);
        }

        public static StartupBaseline Load(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    using (FileStream fs = File.OpenRead(path))
                    {
                        DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(StartupBaseline));
                        StartupBaseline b = (StartupBaseline)ser.ReadObject(fs);
                        if (b != null && b.Entries != null)
                        {
                            if (b.Scopes == null) b.Scopes = new List<string>();
                            b.Entries.RemoveAll(delegate (Record r) { return r == null || r.Key == null; });
                            b._fresh = false;
                            return b;
                        }
                    }
                    AppLog.Warn("Arranque: el registro de entradas vistas está vacío; se toma la foto de nuevo sin avisar.");
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque: el registro de entradas vistas está dañado; se toma la foto de nuevo sin avisar: " + ex.Message);
            }
            return new StartupBaseline();
        }

        public void Save(string path)
        {
            JsonStore.Save(path, this);
        }

        /// <summary>
        /// Entradas nuevas o con otro destino. Incorpora el estado actual a la línea base
        /// (guardarla es cosa de quien llama). Los scopes presentes son los de las entradas.
        /// </summary>
        public IList<StartupEntry> Diff(IList<StartupEntry> current, out bool firstRunForScope)
        {
            return Diff(current, null, out firstRunForScope);
        }

        /// <summary>
        /// Como <see cref="Diff(IList{StartupEntry}, out bool)"/>, pero con los scopes que se
        /// han leído aunque no tengan entradas (SystemStartupSource.LastScopes), para que la
        /// primera entrada de un usuario sin entradas también avise.
        /// </summary>
        public IList<StartupEntry> Diff(IList<StartupEntry> current, IList<string> presentScopes, out bool firstRunForScope)
        {
            List<StartupEntry> changed = new List<StartupEntry>();
            if (Scopes == null) Scopes = new List<string>();
            if (Entries == null) Entries = new List<Record>();
            if (current == null) current = new List<StartupEntry>();
            bool fresh = _fresh;
            firstRunForScope = fresh;

            HashSet<string> known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string s in Scopes) if (s != null) known.Add(s);

            // Scopes leídos ahora: los de las entradas, los indicados y los del equipo.
            HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (presentScopes != null) foreach (string s in presentScopes) if (!string.IsNullOrEmpty(s)) present.Add(s);
            foreach (StartupEntry e in current) if (e != null) present.Add(e.Scope ?? "");

            Dictionary<string, Record> old = new Dictionary<string, Record>(StringComparer.Ordinal);
            foreach (Record r in Entries) old[r.Key] = r;

            Dictionary<string, Record> now = new Dictionary<string, Record>(StringComparer.Ordinal);
            foreach (StartupEntry e in current)
            {
                if (e == null) continue;
                string scope = e.Scope ?? "";
                Record rec = new Record();
                rec.Key = KeyOf(e);
                rec.Scope = scope;
                rec.Target = TargetOf(e.Command);
                bool scopeIsNew = !known.Contains(scope) && !IsMachineScope(scope);
                if (scopeIsNew) firstRunForScope = true;
                Record prev;
                bool seen = old.TryGetValue(rec.Key, out prev) && prev.Target == rec.Target;
                if (!seen && !fresh && !scopeIsNew && !now.ContainsKey(rec.Key)) changed.Add(e);
                now[rec.Key] = rec;
            }
            foreach (string s in present)
            {
                if (!known.Contains(s) && !IsMachineScope(s)) firstRunForScope = true;
            }

            // Lo de los scopes leídos se sustituye; lo de los que no están (un SID descargado) se conserva.
            List<Record> merged = new List<Record>();
            foreach (Record r in Entries)
            {
                if (!present.Contains(r.Scope ?? "") && !IsMachineScope(r.Scope) && !now.ContainsKey(r.Key)) merged.Add(r);
            }
            merged.AddRange(now.Values);
            Entries = merged;
            foreach (string s in present) if (!known.Contains(s)) { Scopes.Add(s); known.Add(s); }
            _fresh = false;
            return changed;
        }

        private static string KeyOf(StartupEntry e)
        {
            return ((int)e.Location).ToString() + "|" + (e.Scope ?? "").ToLowerInvariant() + "|" + (e.Name ?? "").ToLowerInvariant();
        }

        private string TargetOf(string command)
        {
            LaunchTarget t = StartupCommand.Resolve(command, FileExists);
            if (t.InlineOnly) return ("inline|" + (command ?? "").Trim()).ToLowerInvariant();
            return ((t.Executable ?? "") + "|" + (t.Payload ?? "")).ToLowerInvariant();
        }
    }
}
