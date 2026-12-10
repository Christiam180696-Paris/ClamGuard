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
        /// <summary>Servicio alojado en svchost.exe: la DLL que carga (Parameters\ServiceDll), o null.</summary>
        public string ServiceDll;
        /// <summary>
        /// Variables del usuario dueño de la entrada (APPDATA, LOCALAPPDATA, TEMP...), o null
        /// para las del equipo. El servicio corre como SYSTEM: sin esto, %APPDATA% apuntaría
        /// al perfil de SYSTEM y el archivo del usuario nunca se encontraría.
        /// </summary>
        public Dictionary<string, string> Variables;
    }

    /// <summary>Entorno de un usuario a partir de su perfil y de sus valores del registro.</summary>
    public static class UserEnvironment
    {
        /// <summary>
        /// Variables del usuario: las de por defecto bajo su perfil, luego las de
        /// «Volatile Environment» (las de la sesión) y por último las de «Environment»
        /// (las que define el usuario, por ejemplo TEMP). Los valores se expanden con
        /// las anteriores y, si no, con las del equipo.
        /// </summary>
        public static Dictionary<string, string> Build(string profileDir, IDictionary<string, string> environment,
            IDictionary<string, string> volatileEnvironment)
        {
            Dictionary<string, string> vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(profileDir)) return vars;
            string profile = profileDir.Trim().TrimEnd('\\');
            vars["USERPROFILE"] = profile;
            vars["APPDATA"] = profile + @"\AppData\Roaming";
            vars["LOCALAPPDATA"] = profile + @"\AppData\Local";
            vars["TEMP"] = profile + @"\AppData\Local\Temp";
            vars["TMP"] = profile + @"\AppData\Local\Temp";
            if (profile.Length >= 2 && profile[1] == ':')
            {
                vars["HOMEDRIVE"] = profile.Substring(0, 2);
                vars["HOMEPATH"] = profile.Length > 2 ? profile.Substring(2) : "\\";
            }
            string leaf = null;
            try { leaf = Path.GetFileName(profile); }
            catch { }
            if (!string.IsNullOrEmpty(leaf)) vars["USERNAME"] = leaf;
            Overlay(vars, volatileEnvironment);
            Overlay(vars, environment);
            return vars;
        }

        private static void Overlay(Dictionary<string, string> vars, IDictionary<string, string> values)
        {
            if (values == null) return;
            foreach (KeyValuePair<string, string> kv in values)
            {
                if (string.IsNullOrEmpty(kv.Key) || string.IsNullOrEmpty(kv.Value)) continue;
                // El perfil es el de ProfileList: no se deja cambiar.
                if (string.Equals(kv.Key, "USERPROFILE", StringComparison.OrdinalIgnoreCase)) continue;
                vars[kv.Key] = Expand(kv.Value, vars);
            }
        }

        /// <summary>Sustituye las %VARIABLES% conocidas; las demás se expanden con las del equipo.</summary>
        public static string Expand(string text, IDictionary<string, string> vars)
        {
            if (string.IsNullOrEmpty(text)) return text;
            string result = text;
            if (vars != null && vars.Count > 0)
            {
                result = Regex.Replace(text, "%([^%]+)%", delegate (Match m)
                {
                    string v;
                    return vars.TryGetValue(m.Groups[1].Value, out v) && v != null ? v : m.Value;
                });
            }
            return Environment.ExpandEnvironmentVariables(result);
        }

        /// <summary>
        /// Variables del usuario con ese SID: perfil de ProfileList y valores de
        /// HKU\&lt;SID&gt;\Environment y Volatile Environment si su colmena está cargada.
        /// Null si el SID no tiene perfil.
        /// </summary>
        public static Dictionary<string, string> ForSid(string sid)
        {
            if (string.IsNullOrEmpty(sid)) return null;
            try
            {
                string profile = null;
                using (RegistryKey p = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid))
                {
                    if (p != null) profile = p.GetValue("ProfileImagePath") as string;
                }
                if (string.IsNullOrEmpty(profile)) return null;
                profile = Environment.ExpandEnvironmentVariables(profile);
                return Build(profile, ReadValues(sid + @"\Environment", true), ReadValues(sid + @"\Volatile Environment", false));
            }
            catch
            {
                return null;
            }
        }

        private static Dictionary<string, string> ReadValues(string path, bool raw)
        {
            Dictionary<string, string> values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (RegistryKey key = Registry.Users.OpenSubKey(path))
                {
                    if (key == null) return values;
                    foreach (string name in key.GetValueNames())
                    {
                        if (string.IsNullOrEmpty(name)) continue;
                        string value = raw
                            ? key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
                            : key.GetValue(name) as string;
                        if (!string.IsNullOrEmpty(value)) values[name] = value;
                    }
                }
            }
            catch
            {
            }
            return values;
        }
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
        /// <summary>Servicio de svchost.exe: la carga útil es su ServiceDll (no es un lanzador).</summary>
        public bool HostedDll;

        /// <summary>Archivo que hay que juzgar: la carga útil de un lanzador o de svchost, o el ejecutable.</summary>
        public string JudgedPath
        {
            get { return IsLauncher || HostedDll ? Payload : Executable; }
        }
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

        /// <summary>
        /// Como <see cref="Resolve(string, Func{string, bool})"/>, pero un servicio alojado en
        /// svchost.exe con ServiceDll se juzga por su DLL.
        /// </summary>
        public static LaunchTarget ResolveEntry(StartupEntry entry, Func<string, bool> fileExists)
        {
            if (entry == null) return new LaunchTarget();
            // Las variables del usuario primero (su %APPDATA%, no el de SYSTEM).
            string command = entry.Variables == null ? entry.Command : UserEnvironment.Expand(entry.Command, entry.Variables);
            LaunchTarget target = Resolve(command, fileExists);
            if (entry.Location == StartupLocation.Service && !string.IsNullOrEmpty(entry.ServiceDll) && !target.IsLauncher
                && IsSvchost(target.Executable))
            {
                string dll = NormalizeSystemPath(Environment.ExpandEnvironmentVariables(entry.ServiceDll.Trim().Trim('"')));
                target.Payload = ResolveBareName(dll, fileExists ?? File.Exists);
                target.HostedDll = true;
            }
            return target;
        }

        public static bool IsSvchost(string executable)
        {
            if (string.IsNullOrEmpty(executable)) return false;
            try { return string.Equals(Path.GetFileName(executable), "svchost.exe", StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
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
                case "msiexec":
                case "regasm":
                case "regsvcs":
                case "installutil":
                case "msbuild":
                case "cmstp":
                case "odbcconf": ResolveProxy(target, args, fileExists); break;
                // schtasks, wmic, bitsadmin, certutil, forfiles: solo comandos (sospechosos).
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
                // Binarios de Microsoft que suelen usarse para ejecutar otra cosa.
                case "msiexec":
                case "regasm":
                case "regsvcs":
                case "installutil":
                case "msbuild":
                case "cmstp":
                case "odbcconf":
                case "forfiles":
                case "schtasks":
                case "wmic":
                case "bitsadmin":
                case "certutil":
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

        // Clase de parámetro de powershell.exe / pwsh.exe.
        private const int PsSwitch = 0, PsValue = 1, PsFile = 2, PsInline = 3;

        // Parámetros por su nombre completo. PowerShell acepta cualquier prefijo sin ambigüedad.
        private static readonly string[] PsNames =
        {
            "file", "command", "encodedcommand", "commandwithargs", "encodedarguments",
            "windowstyle", "executionpolicy", "version", "configurationname", "outputformat",
            "inputformat", "psconsolefile", "workingdirectory", "settingsfile", "custompipename",
            "noprofile", "nologo", "noexit", "noninteractive", "sta", "mta", "help", "interactive", "login",
            "noprofileloadtime"
        };
        private static readonly int[] PsKinds =
        {
            PsFile, PsInline, PsInline, PsInline, PsValue,
            PsValue, PsValue, PsValue, PsValue, PsValue,
            PsValue, PsValue, PsValue, PsValue, PsValue,
            PsSwitch, PsSwitch, PsSwitch, PsSwitch, PsSwitch, PsSwitch, PsSwitch, PsSwitch, PsSwitch,
            PsSwitch
        };

        // Alias documentados y abreviaturas que PowerShell resuelve aunque sean prefijos ambiguos.
        private static int PsAliasKind(string name, bool isPwsh)
        {
            switch (name)
            {
                case "f": return PsFile;
                // -i: -InputFormat en powershell.exe, -Interactive en pwsh.
                case "i": return isPwsh ? PsSwitch : PsValue;
                case "c":
                case "e":
                case "ec":
                case "enc":
                case "cwa": return PsInline;
                case "ea":
                case "w":
                case "ep":
                case "ex":
                case "v":
                case "o":
                case "of":
                case "if":
                case "wd":
                case "config": return PsValue;
                case "nop":
                case "nol":
                case "noe":
                case "noni":
                case "l": return PsSwitch;
            }
            return -1;
        }

        /// <summary>
        /// Clase de un parámetro de PowerShell (sin el guion): alias conocido, nombre exacto o
        /// prefijo. Un prefijo ambiguo cuenta como en línea si alguno de los candidatos lo es
        /// (prudente: se avisa), si no, como con valor si alguno lo lleva. Desconocido: interruptor.
        /// </summary>
        private static int PowerShellParameterKind(string name, bool isPwsh)
        {
            int alias = PsAliasKind(name, isPwsh);
            if (alias >= 0) return alias;
            bool inline = false, value = false, file = false;
            int matches = 0;
            for (int p = 0; p < PsNames.Length; p++)
            {
                if (PsNames[p] == name) return PsKinds[p];
                if (name.Length > 0 && PsNames[p].StartsWith(name))
                {
                    matches++;
                    if (PsKinds[p] == PsInline) inline = true;
                    else if (PsKinds[p] == PsValue) value = true;
                    else if (PsKinds[p] == PsFile) file = true;
                }
            }
            if (matches == 0) return PsSwitch;
            if (inline) return PsInline;
            if (matches == 1 && file) return PsFile;
            if (value) return PsValue;
            return PsSwitch;
        }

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
                    if (lower == "-")
                    {
                        target.InlineOnly = true;
                        return;
                    }
                    // -Name:valor
                    string name = lower.Substring(1);
                    int colon = name.IndexOf(':');
                    string inlineValue = null;
                    if (colon >= 0)
                    {
                        inlineValue = t.Substring(colon + 2);
                        name = name.Substring(0, colon);
                    }
                    int kind = PowerShellParameterKind(name, isPwsh);
                    if (kind == PsFile)
                    {
                        if (!string.IsNullOrEmpty(inlineValue)) target.Payload = inlineValue;
                        else if (i + 1 < tokens.Count) target.Payload = tokens[i + 1];
                        return;
                    }
                    if (kind == PsInline)
                    {
                        target.InlineOnly = true;
                        return;
                    }
                    if (kind == PsValue && inlineValue == null) i++;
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

        /// <summary>
        /// msiexec, regasm, regsvcs, InstallUtil, MSBuild, cmstp, odbcconf: el primer argumento
        /// que parece un archivo (con carpeta o extensión) es la carga útil. Una URL es en línea.
        /// </summary>
        private static void ResolveProxy(LaunchTarget target, string args, Func<string, bool> fileExists)
        {
            List<string> tokens = SplitArguments(args);
            for (int i = 0; i < tokens.Count; i++)
            {
                string t = tokens[i].Trim().Trim('{', '}').Trim();
                if (t.Length == 0 || t.StartsWith("/") || t.StartsWith("-")) continue;
                if (IsRemoteOrScriptUri(t))
                {
                    target.InlineOnly = true;
                    return;
                }
                if (t.IndexOf('\\') < 0 && !HasExtension(t)) continue;
                target.Payload = ResolveBareName(t, fileExists);
                return;
            }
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
    /// Una parte del arranque que no se pudo leer (entera) en la última lectura. Solo sirve
    /// para conservar las entradas guardadas que no aparecen en la lectura: lo que sí se
    /// leyó se juzga siempre con normalidad.
    /// </summary>
    public sealed class StartupReadFailure
    {
        /// <summary>Separador de las acciones de una tarea («nombre|2»): no puede aparecer en un nombre de archivo.</summary>
        public const char ActionSeparator = '|';

        public StartupLocation Location;
        public string Scope;
        /// <summary>
        /// null o vacío: toda la ubicación de ese scope. Si no, el nombre exacto de la entrada
        /// (también sus acciones «nombre|2»...) o, si acaba en «\», una carpeta de tareas entera.
        /// </summary>
        public string Name;
        /// <summary>
        /// Lectura cortada por el límite de tareas: conserva lo no alcanzado, pero no cuenta
        /// como pendiente de la foto inicial (lo que aparezca después se avisa).
        /// </summary>
        public bool Truncated;

        public StartupReadFailure() { }

        public StartupReadFailure(StartupLocation location, string scope, string name)
        {
            Location = location;
            Scope = scope;
            Name = name;
        }

        public StartupReadFailure(StartupLocation location, string scope, string name, bool truncated)
            : this(location, scope, name)
        {
            Truncated = truncated;
        }

        /// <summary>Indica si la entrada (ubicación, scope, nombre) queda cubierta por este fallo.</summary>
        public bool Covers(StartupLocation location, string scope, string name)
        {
            if (location != Location) return false;
            if (!string.Equals(scope ?? "", Scope ?? "", StringComparison.OrdinalIgnoreCase)) return false;
            if (string.IsNullOrEmpty(Name)) return true;
            string n = name ?? "";
            if (string.Equals(n, Name, StringComparison.OrdinalIgnoreCase)) return true;
            if (n.StartsWith(Name + ActionSeparator, StringComparison.OrdinalIgnoreCase)) return true;
            return Name.EndsWith("\\") && n.StartsWith(Name, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>
    /// Lee las entradas reales del arranque: Run y RunOnce de HKLM (64 y 32 bits) y de
    /// cada HKU\&lt;SID&gt; cargado de usuarios reales, carpetas de Inicio, tareas
    /// programadas y servicios. Cada ubicación se lee por separado: un fallo en una no
    /// impide leer las demás, y queda en <see cref="LastFailures"/>.
    /// </summary>
    public sealed class SystemStartupSource : IStartupSource
    {
        private const string RunPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        private const string RunOncePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
        private const string UserStartupRelative = @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup";
        public const string SystemScope = "System";
        private const int MaxTaskFiles = 20000;

        private List<string> _lastScopes = new List<string>();
        private List<StartupReadFailure> _lastFailures = new List<StartupReadFailure>();

        /// <summary>Scopes leídos en la última lectura, también los que no tienen entradas.</summary>
        public IList<string> LastScopes { get { return _lastScopes; } }

        /// <summary>Lo que no se pudo leer en la última lectura (para StartupBaseline.Diff).</summary>
        public IList<StartupReadFailure> LastFailures { get { return _lastFailures; } }

        public IList<StartupEntry> Read()
        {
            List<StartupEntry> list = new List<StartupEntry>();
            List<string> scopes = new List<string>();
            List<StartupReadFailure> failures = new List<StartupReadFailure>();

            ReadMachineRun(list, scopes, failures, RegistryView.Registry64, "HKLM64");
            if (Environment.Is64BitOperatingSystem) ReadMachineRun(list, scopes, failures, RegistryView.Registry32, "HKLM32");
            ReadUserRun(list, scopes, failures);
            ReadStartupFolders(list, scopes, failures);
            if (!Guard("tareas programadas", delegate { ReadTasks(list, failures); }))
                failures.Add(new StartupReadFailure(StartupLocation.ScheduledTask, SystemScope, null));
            if (!Guard("servicios", delegate { ReadServices(list, failures); }))
                failures.Add(new StartupReadFailure(StartupLocation.Service, SystemScope, null));
            scopes.Add(SystemScope);

            _lastScopes = scopes;
            _lastFailures = failures;
            return list;
        }

        private static bool Guard(string what, Action action)
        {
            try
            {
                action();
                return true;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque: no se pudieron leer " + what + ": " + ex.Message);
                return false;
            }
        }

        private static void ReadMachineRun(List<StartupEntry> list, List<string> scopes, List<StartupReadFailure> failures, RegistryView view, string scope)
        {
            bool ok = Guard("las claves Run de " + scope, delegate
            {
                using (RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                {
                    ReadRunKeyGuarded(list, failures, hklm, RunPath, StartupLocation.RunKey, scope, @"HKEY_LOCAL_MACHINE\" + RunPath);
                    ReadRunKeyGuarded(list, failures, hklm, RunOncePath, StartupLocation.RunOnceKey, scope, @"HKEY_LOCAL_MACHINE\" + RunOncePath);
                }
            });
            if (!ok)
            {
                failures.Add(new StartupReadFailure(StartupLocation.RunKey, scope, null));
                failures.Add(new StartupReadFailure(StartupLocation.RunOnceKey, scope, null));
            }
            scopes.Add(scope);
        }

        private static void ReadUserRun(List<StartupEntry> list, List<string> scopes, List<StartupReadFailure> failures)
        {
            // Un SID que falla no se da como leído: sus entradas guardadas se conservan.
            Guard("las claves Run de los usuarios", delegate
            {
                foreach (string sid in Registry.Users.GetSubKeyNames())
                {
                    if (!IsRealUserSid(sid)) continue;
                    string s = sid;
                    bool ok = Guard("las claves Run de " + s, delegate
                    {
                        List<StartupEntry> part = new List<StartupEntry>();
                        using (RegistryKey hive = Registry.Users.OpenSubKey(s))
                        {
                            if (hive == null) return;
                            string prefix = @"HKEY_USERS\" + s + @"\";
                            ReadRunKeyGuarded(part, failures, hive, RunPath, StartupLocation.RunKey, s, prefix + RunPath);
                            ReadRunKeyGuarded(part, failures, hive, RunOncePath, StartupLocation.RunOnceKey, s, prefix + RunOncePath);
                        }
                        if (part.Count > 0)
                        {
                            Dictionary<string, string> vars = UserEnvironment.ForSid(s);
                            foreach (StartupEntry entry in part) entry.Variables = vars;
                        }
                        list.AddRange(part);
                        scopes.Add(s);
                    });
                    if (!ok)
                    {
                        failures.Add(new StartupReadFailure(StartupLocation.RunKey, s, null));
                        failures.Add(new StartupReadFailure(StartupLocation.RunOnceKey, s, null));
                    }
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

        private static void ReadRunKeyGuarded(List<StartupEntry> list, List<StartupReadFailure> failures, RegistryKey root, string path, StartupLocation location, string scope, string source)
        {
            // Se lee a una lista aparte: si falla a medias no queda nada parcial.
            List<StartupEntry> part = new List<StartupEntry>();
            if (Guard(source + " (" + scope + ")", delegate { ReadRunKey(part, root, path, location, scope, source); }))
                list.AddRange(part);
            else
                failures.Add(new StartupReadFailure(location, scope, null));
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

        private static void ReadStartupFolders(List<StartupEntry> list, List<string> scopes, List<StartupReadFailure> failures)
        {
            List<StartupEntry> common = new List<StartupEntry>();
            bool commonOk = Guard("la carpeta de Inicio común", delegate
            {
                ReadStartupFolder(common, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Common");
            });
            if (commonOk) list.AddRange(common);
            else failures.Add(new StartupReadFailure(StartupLocation.StartupFolder, "Common", null));
            scopes.Add("Common");

            // Un perfil que falla no se da como leído: sus entradas guardadas se conservan.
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
                        List<StartupEntry> part = new List<StartupEntry>();
                        string userSid = sid;
                        bool ok = Guard("la carpeta de Inicio de " + profile, delegate
                        {
                            if (!Directory.Exists(profile)) return;
                            ReadStartupFolder(part, folder, scope);
                            if (part.Count > 0)
                            {
                                Dictionary<string, string> vars = UserEnvironment.ForSid(userSid);
                                foreach (StartupEntry entry in part) entry.Variables = vars;
                            }
                            scopes.Add(scope);
                        });
                        if (ok) list.AddRange(part);
                        else failures.Add(new StartupReadFailure(StartupLocation.StartupFolder, scope, null));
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

        private static void ReadTasks(List<StartupEntry> list, List<StartupReadFailure> failures)
        {
            // Variables de cada usuario dueño de tareas, leídas una sola vez por lectura.
            Dictionary<string, Dictionary<string, string>> userVars =
                new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\Tasks");
            if (!Directory.Exists(root)) return;
            Stack<string> pending = new Stack<string>();
            pending.Push(root);
            int files = 0;
            while (pending.Count > 0)
            {
                string dir = pending.Pop();
                string relDir = dir.Length > root.Length ? dir.Substring(root.Length).TrimStart('\\') + "\\" : null;
                string[] subs, dirFiles;
                try
                {
                    subs = Directory.GetDirectories(dir);
                    dirFiles = Directory.GetFiles(dir);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Arranque: no se pudo leer " + dir + ": " + ex.Message);
                    failures.Add(new StartupReadFailure(StartupLocation.ScheduledTask, SystemScope, relDir));
                    continue;
                }
                foreach (string sub in subs)
                {
                    // Sin seguir uniones ni enlaces.
                    try
                    {
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) == 0) pending.Push(sub);
                    }
                    catch
                    {
                        failures.Add(new StartupReadFailure(StartupLocation.ScheduledTask, SystemScope,
                            sub.Substring(root.Length).TrimStart('\\') + "\\"));
                    }
                }
                foreach (string file in dirFiles)
                {
                    string name = file.Substring(root.Length).TrimStart('\\');
                    if (++files > MaxTaskFiles)
                    {
                        // Demasiadas tareas: lo no alcanzado no se da por quitado; lo leído se juzga.
                        failures.Add(new StartupReadFailure(StartupLocation.ScheduledTask, SystemScope, null, true));
                        return;
                    }
                    IList<string> commands;
                    bool valid;
                    string userId = null;
                    try { commands = ParseTaskXml(File.ReadAllText(file), out valid, out userId); }
                    catch { valid = false; commands = null; }
                    if (!valid)
                    {
                        // Archivo bloqueado o a medio escribir por el Programador de tareas.
                        failures.Add(new StartupReadFailure(StartupLocation.ScheduledTask, SystemScope, name));
                        continue;
                    }
                    Dictionary<string, string> vars = commands.Count > 0 ? TaskVariables(userId, userVars) : null;
                    for (int i = 0; i < commands.Count; i++)
                    {
                        string entryName = i == 0 ? name : name + StartupReadFailure.ActionSeparator + (i + 1).ToString();
                        StartupEntry entry = NewEntry(StartupLocation.ScheduledTask, SystemScope, entryName, commands[i], file);
                        entry.Variables = vars;
                        list.Add(entry);
                    }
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
            bool valid;
            string userId;
            return ParseTaskXml(xml, out valid, out userId);
        }

        /// <summary>Usuario con el que se ejecuta la tarea (Principal\UserId: SID o nombre), o null.</summary>
        public static string TaskUserId(string xml)
        {
            bool valid;
            string userId;
            ParseTaskXml(xml, out valid, out userId);
            return userId;
        }

        /// <summary>
        /// Variables del usuario de una tarea: solo para usuarios reales (S-1-5-21-*); las
        /// tareas de SYSTEM, LOCAL SERVICE o de grupos usan las del equipo.
        /// </summary>
        private static Dictionary<string, string> TaskVariables(string userId, Dictionary<string, Dictionary<string, string>> cache)
        {
            if (string.IsNullOrEmpty(userId)) return null;
            string sid = userId.Trim();
            if (!sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            {
                try { sid = new System.Security.Principal.NTAccount(sid).Translate(typeof(System.Security.Principal.SecurityIdentifier)).Value; }
                catch { return null; }
            }
            if (!IsRealUserSid(sid)) return null;
            Dictionary<string, string> vars;
            if (!cache.TryGetValue(sid, out vars))
            {
                vars = UserEnvironment.ForSid(sid);
                cache[sid] = vars;
            }
            return vars;
        }

        private static IList<string> ParseTaskXml(string xml, out bool valid, out string userId)
        {
            List<string> result = new List<string>();
            valid = false;
            userId = null;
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
                if (execs != null)
                {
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
                XmlNode user = doc.SelectSingleNode("//*[local-name()='Principals']/*[local-name()='Principal']/*[local-name()='UserId']");
                if (user != null && !string.IsNullOrEmpty(user.InnerText)) userId = user.InnerText.Trim();
                valid = true;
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

        /// <summary>ServiceDll de un servicio de svchost: en Parameters o, en los antiguos, en la propia clave.</summary>
        private static string ReadServiceDll(RegistryKey svc)
        {
            try
            {
                using (RegistryKey parameters = svc.OpenSubKey("Parameters"))
                {
                    string dll = parameters == null ? null
                        : parameters.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    if (!string.IsNullOrEmpty(dll)) return dll;
                }
                return svc.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            }
            catch
            {
                return null;
            }
        }

        private static void ReadServices(List<StartupEntry> list, List<StartupReadFailure> failures)
        {
            const string servicesPath = @"SYSTEM\CurrentControlSet\Services";
            using (RegistryKey services = Registry.LocalMachine.OpenSubKey(servicesPath))
            {
                if (services == null) throw new IOException("no se puede abrir " + servicesPath);
                foreach (string name in services.GetSubKeyNames())
                {
                    try
                    {
                        using (RegistryKey svc = services.OpenSubKey(name))
                        {
                            if (svc == null) continue;
                            string image = svc.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            if (string.IsNullOrEmpty(image)) continue;
                            StartupEntry entry = NewEntry(StartupLocation.Service, SystemScope, name, image,
                                @"HKEY_LOCAL_MACHINE\" + servicesPath + @"\" + name);
                            if (image.IndexOf("svchost", StringComparison.OrdinalIgnoreCase) >= 0) entry.ServiceDll = ReadServiceDll(svc);
                            list.Add(entry);
                        }
                    }
                    catch
                    {
                        // Clave sin permiso de lectura: su entrada guardada se conserva.
                        failures.Add(new StartupReadFailure(StartupLocation.Service, SystemScope, name));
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
            /// <summary>Firmante válido del archivo del destino; "" si no tiene firma válida; null sin calcular.</summary>
            [DataMember(Order = 4, EmitDefaultValue = false)] public string Signer;

            /// <summary>Archivo que se juzga de este destino (carga útil o ejecutable), o null si es en línea.</summary>
            public string JudgedPath
            {
                get
                {
                    if (string.IsNullOrEmpty(Target) || Target.StartsWith("inline|")) return null;
                    string[] parts = Target.Split('|');
                    if (parts.Length > 1 && parts[1].Length > 0) return parts[1];
                    return parts[0].Length > 0 ? parts[0] : null;
                }
            }
        }

        [DataMember(Order = 1)] public int Version;
        [DataMember(Order = 2)] public List<string> Scopes;
        [DataMember(Order = 3)] public List<Record> Entries;
        /// <summary>
        /// Partes que no se pudieron leer al tomar la foto inicial: cuando por fin se leen,
        /// sus entradas se incorporan en silencio en lugar de avisar.
        /// </summary>
        [DataMember(Order = 4)] public List<StartupReadFailure> Unread;

        private List<string> _lastNewScopes = new List<string>();
        private Dictionary<StartupEntry, Record> _lastPrevious = new Dictionary<StartupEntry, Record>();

        /// <summary>Scopes incorporados en silencio en la última comparación (para saber cuáles son nuevos).</summary>
        public IList<string> LastNewScopes { get { return _lastNewScopes ?? new List<string>(); } }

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
            Unread = new List<StartupReadFailure>();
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
                            if (b.Unread == null) b.Unread = new List<StartupReadFailure>();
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
            return Diff(current, null, null, out firstRunForScope);
        }

        /// <summary>
        /// Como <see cref="Diff(IList{StartupEntry}, out bool)"/>, pero con los scopes que se
        /// han leído aunque no tengan entradas (SystemStartupSource.LastScopes), para que la
        /// primera entrada de un usuario sin entradas también avise.
        /// </summary>
        public IList<StartupEntry> Diff(IList<StartupEntry> current, IList<string> presentScopes, out bool firstRunForScope)
        {
            return Diff(current, presentScopes, null, out firstRunForScope);
        }

        /// <summary>
        /// Comparación completa. <paramref name="failures"/> (SystemStartupSource.LastFailures)
        /// son las partes que no se pudieron leer: sus entradas guardadas se conservan sin
        /// cambios y no se avisa nada de ellas. <paramref name="firstRunForScope"/> indica que
        /// algo se incorporó en silencio; <see cref="LastNewScopes"/> dice qué scopes.
        /// </summary>
        public IList<StartupEntry> Diff(IList<StartupEntry> current, IList<string> presentScopes,
            IList<StartupReadFailure> failures, out bool firstRunForScope)
        {
            List<StartupEntry> changed = new List<StartupEntry>();
            List<string> newScopes = new List<string>();
            if (Scopes == null) Scopes = new List<string>();
            if (Entries == null) Entries = new List<Record>();
            if (Unread == null) Unread = new List<StartupReadFailure>();
            if (current == null) current = new List<StartupEntry>();
            List<StartupReadFailure> failed = new List<StartupReadFailure>();
            if (failures != null) foreach (StartupReadFailure f in failures) if (f != null) failed.Add(f);
            bool fresh = _fresh;
            firstRunForScope = fresh;

            // Partes sin leer en la foto inicial que ahora sí se leen: se incorporan en silencio.
            List<StartupReadFailure> nowReadable = new List<StartupReadFailure>();
            List<StartupReadFailure> stillUnread = new List<StartupReadFailure>();
            foreach (StartupReadFailure u in Unread)
            {
                if (u == null) continue;
                if (failed.Exists(delegate (StartupReadFailure f) { return SameArea(f, u); })) stillUnread.Add(u);
                else nowReadable.Add(u);
            }

            HashSet<string> known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string s in Scopes) if (s != null) known.Add(s);

            // Scopes leídos ahora: los de las entradas, los indicados y los del equipo.
            HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (presentScopes != null) foreach (string s in presentScopes) if (!string.IsNullOrEmpty(s)) present.Add(s);
            foreach (StartupEntry e in current) if (e != null) present.Add(e.Scope ?? "");

            Dictionary<string, Record> old = new Dictionary<string, Record>(StringComparer.Ordinal);
            foreach (Record r in Entries) old[r.Key] = r;

            Dictionary<string, Record> now = new Dictionary<string, Record>(StringComparer.Ordinal);
            Dictionary<StartupEntry, Record> previous = new Dictionary<StartupEntry, Record>();
            foreach (StartupEntry e in current)
            {
                if (e == null) continue;
                // Lo leído se juzga siempre, aunque su ubicación tenga un fallo de lectura.
                string scope = e.Scope ?? "";
                Record rec = new Record();
                rec.Key = KeyOf(e);
                rec.Scope = scope;
                rec.Target = TargetOf(e);
                bool scopeIsNew = !known.Contains(scope) && !IsMachineScope(scope);
                bool pendingFirstRun = Covered(nowReadable, e.Location, e.Scope, e.Name);
                if (scopeIsNew || pendingFirstRun) firstRunForScope = true;
                if (scopeIsNew && !newScopes.Contains(scope)) newScopes.Add(scope);
                Record prev;
                bool existed = old.TryGetValue(rec.Key, out prev);
                bool seen = existed && prev.Target == rec.Target;
                if (seen) rec.Signer = prev.Signer;
                if (!seen && !fresh && !scopeIsNew && !pendingFirstRun && !now.ContainsKey(rec.Key))
                {
                    changed.Add(e);
                    if (existed) previous[e] = prev;
                }
                now[rec.Key] = rec;
            }
            foreach (string s in present)
            {
                if (!known.Contains(s) && !IsMachineScope(s))
                {
                    firstRunForScope = true;
                    if (!newScopes.Contains(s)) newScopes.Add(s);
                }
            }

            // Lo de los scopes leídos se sustituye; se conserva lo de los que no están (un SID
            // descargado) y lo guardado de las partes que no se pudieron leer y no ha aparecido.
            List<Record> merged = new List<Record>();
            foreach (Record r in Entries)
            {
                if (now.ContainsKey(r.Key)) continue;
                bool keep = !present.Contains(r.Scope ?? "") && !IsMachineScope(r.Scope);
                if (!keep && !fresh) keep = RecordCovered(failed, r);
                if (keep) merged.Add(r);
            }
            merged.AddRange(now.Values);
            Entries = merged;
            foreach (string s in present) if (!known.Contains(s)) { Scopes.Add(s); known.Add(s); }

            // En la foto inicial, lo que falló queda pendiente de incorporar en silencio
            // (salvo un corte por el límite de tareas: lo que aparezca después se avisa).
            if (fresh)
            {
                foreach (StartupReadFailure f in failed)
                    if (!f.Truncated && !stillUnread.Exists(delegate (StartupReadFailure u) { return SameArea(f, u); })) stillUnread.Add(f);
            }
            Unread = stillUnread;
            _lastNewScopes = newScopes;
            _lastPrevious = previous;
            _fresh = false;
            return changed;
        }

        /// <summary>
        /// Registro anterior de una entrada que la última comparación dio como cambiada (misma
        /// ubicación, scope y nombre con otro destino), o null si es nueva.
        /// </summary>
        public Record PreviousOf(StartupEntry e)
        {
            Record r;
            return e != null && _lastPrevious != null && _lastPrevious.TryGetValue(e, out r) ? r : null;
        }

        /// <summary>Registro actual de una entrada, o null.</summary>
        public Record RecordOf(StartupEntry e)
        {
            if (e == null || Entries == null) return null;
            string key = KeyOf(e);
            foreach (Record r in Entries) if (r != null && r.Key == key) return r;
            return null;
        }

        private static bool SameArea(StartupReadFailure a, StartupReadFailure b)
        {
            return a.Location == b.Location
                && string.Equals(a.Scope ?? "", b.Scope ?? "", StringComparison.OrdinalIgnoreCase)
                && string.Equals(a.Name ?? "", b.Name ?? "", StringComparison.OrdinalIgnoreCase);
        }

        private static bool Covered(List<StartupReadFailure> areas, StartupLocation location, string scope, string name)
        {
            for (int i = 0; i < areas.Count; i++)
                if (areas[i].Covers(location, scope, name)) return true;
            return false;
        }

        /// <summary>La clave de un registro es «ubicación|scope|nombre».</summary>
        private static bool RecordCovered(List<StartupReadFailure> areas, Record r)
        {
            if (areas.Count == 0 || r.Key == null) return false;
            string[] parts = r.Key.Split(new char[] { '|' }, 3);
            int loc;
            if (parts.Length < 3 || !int.TryParse(parts[0], out loc)) return false;
            return Covered(areas, (StartupLocation)loc, parts[1], parts[2]);
        }

        private static string KeyOf(StartupEntry e)
        {
            return ((int)e.Location).ToString() + "|" + (e.Scope ?? "").ToLowerInvariant() + "|" + (e.Name ?? "").ToLowerInvariant();
        }

        private string TargetOf(StartupEntry e)
        {
            string command = e.Command;
            LaunchTarget t = StartupCommand.ResolveEntry(e, FileExists);
            if (t.InlineOnly) return ("inline|" + (command ?? "").Trim()).ToLowerInvariant();
            return ((t.Executable ?? "") + "|" + (t.Payload ?? "")).ToLowerInvariant();
        }
    }
}
