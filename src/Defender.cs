using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Estado de Windows Defender tal como lo ve ClamGuard.
    /// </summary>
    public sealed class DefenderStatus
    {
        public bool Available;
        public bool Present;
        public bool RealTimeEnabled;
        public bool AntivirusEnabled;
        public bool TamperProtected;
        public string Error = string.Empty;
    }

    /// <summary>
    /// Marca de versiones anteriores, que podían pausar Windows Defender: si existe, se reactiva.
    /// </summary>
    [DataContract]
    public sealed class DefenderMarker
    {
        [DataMember(Order = 1)] public bool PausedByUs;
        [DataMember(Order = 2)] public bool RealTimeWasEnabled;
        [DataMember(Order = 3)] public string SinceUtc;
        [DataMember(Order = 4)] public string Detail;
    }

    /// <summary>
    /// Convivencia con Windows Defender: los dos protegen a la vez. ClamGuard
    /// nunca pausa ni desactiva Defender; solo le añade exclusiones para sus
    /// propias carpetas y, si una versión anterior lo dejó en pausa, lo reactiva.
    /// Windows nunca apaga Defender por ClamGuard porque este no se registra
    /// como antivirus en el Centro de seguridad.
    /// </summary>
    public static class Defender
    {
        private static readonly object Sync = new object();

        public static string PowerShellPath()
        {
            try
            {
                string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                if (!string.IsNullOrEmpty(windir))
                {
                    string path = Path.Combine(windir, @"System32\WindowsPowerShell\v1.0\powershell.exe");
                    if (File.Exists(path)) return path;
                }
            }
            catch
            {
            }
            return SystemTools.Resolve("powershell.exe");
        }

        /// <summary>
        /// Consulta el estado de Defender. Primero por WMI, dentro del propio
        /// proceso (unos segundos), y solo si falla con PowerShell: este puede
        /// tardar más de 20 s al iniciar sesión y, si se agotaba el tiempo,
        /// ClamGuard decía que Defender no estaba en el equipo.
        /// </summary>
        public static DefenderStatus Query()
        {
            // WMI no tiene un tiempo límite fiable para la propia consulta: si el
            // proveedor de Defender se cuelga (típico al iniciar sesión) se deja de
            // esperar a los 20 s y se usa PowerShell, que sí lo tiene.
            System.Threading.Tasks.Task<DefenderStatus> wmi =
                System.Threading.Tasks.Task.Run(delegate { return QueryWmi(); });
            try
            {
                if (wmi.Wait(TimeSpan.FromSeconds(20)) && wmi.Result != null) return wmi.Result;
            }
            catch
            {
            }
            return QueryPowerShell();
        }

        private const string DefenderWmiNamespace = @"root\Microsoft\Windows\Defender";

        private static DefenderStatus QueryWmi()
        {
            try
            {
                System.Management.ManagementScope scope = new System.Management.ManagementScope(DefenderWmiNamespace);
                scope.Options.Timeout = TimeSpan.FromSeconds(30);
                System.Management.ObjectQuery query = new System.Management.ObjectQuery(
                    "SELECT * FROM MSFT_MpComputerStatus");
                System.Management.EnumerationOptions options = new System.Management.EnumerationOptions();
                options.Timeout = TimeSpan.FromSeconds(30);
                options.ReturnImmediately = true;
                options.Rewindable = false;
                using (System.Management.ManagementObjectSearcher searcher =
                    new System.Management.ManagementObjectSearcher(scope, query, options))
                using (System.Management.ManagementObjectCollection results = searcher.Get())
                {
                    foreach (System.Management.ManagementBaseObject o in results)
                    {
                        using (o)
                        {
                            DefenderStatus status = new DefenderStatus();
                            status.Available = true;
                            status.Present = true;
                            status.RealTimeEnabled = WmiBool(o, "RealTimeProtectionEnabled");
                            status.AntivirusEnabled = WmiBool(o, "AntivirusEnabled");
                            status.TamperProtected = WmiBool(o, "IsTamperProtected");
                            return status;
                        }
                    }
                }
                return null;
            }
            catch (System.Management.ManagementException ex)
            {
                // Sin el espacio de nombres de Defender, de verdad no está instalado.
                if (ex.ErrorCode == System.Management.ManagementStatus.InvalidNamespace ||
                    ex.ErrorCode == System.Management.ManagementStatus.InvalidClass)
                {
                    DefenderStatus missing = new DefenderStatus();
                    missing.Available = false;
                    missing.Present = false;
                    return missing;
                }
                AppLog.Warn("Consulta de Windows Defender por WMI: " + ex.Message);
                return null;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Consulta de Windows Defender por WMI: " + ex.Message);
                return null;
            }
        }

        private static bool WmiBool(System.Management.ManagementBaseObject o, string name)
        {
            try
            {
                object value = o[name];
                return value is bool && (bool)value;
            }
            catch
            {
                return false;
            }
        }

        private static DefenderStatus QueryPowerShell()
        {
            DefenderStatus status = new DefenderStatus();
            string script =
                "$ErrorActionPreference = 'Stop'\r\n" +
                "try {\r\n" +
                "  if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {\r\n" +
                "    'AVAILABLE=False'\r\n" +
                "    'PRESENT=False'\r\n" +
                "    exit 0\r\n" +
                "  }\r\n" +
                "  $s = Get-MpComputerStatus -ErrorAction Stop\r\n" +
                "  'AVAILABLE=True'\r\n" +
                "  'PRESENT=True'\r\n" +
                "  'REALTIME=' + [bool]$s.RealTimeProtectionEnabled\r\n" +
                "  'ANTIVIRUS=' + [bool]$s.AntivirusEnabled\r\n" +
                "  'TAMPER=' + [bool]$s.IsTamperProtected\r\n" +
                "} catch {\r\n" +
                "  'AVAILABLE=True'\r\n" +
                "  'PRESENT=False'\r\n" +
                "  'ERROR=' + ($_.Exception.Message -replace \"`r|`n\", ' ')\r\n" +
                "}\r\n";

            string output;
            string error;
            int code;
            RunScript(script, out output, out error, out code);
            status.Available = ParseBool(output, "AVAILABLE");
            status.Present = ParseBool(output, "PRESENT");
            status.RealTimeEnabled = ParseBool(output, "REALTIME");
            status.AntivirusEnabled = ParseBool(output, "ANTIVIRUS");
            status.TamperProtected = ParseBool(output, "TAMPER");
            status.Error = ParseText(output, "ERROR");
            if (string.IsNullOrEmpty(status.Error) && code != 0) status.Error = (error ?? string.Empty).Trim();
            if (output.IndexOf("AVAILABLE=", StringComparison.OrdinalIgnoreCase) < 0)
            {
                // PowerShell no respondió (tiempo agotado o fallo al arrancar): eso
                // no significa que Defender falte, solo que no se pudo consultar.
                status.Available = true;
                status.Present = false;
                if (string.IsNullOrEmpty(status.Error)) status.Error = "PowerShell no respondió a tiempo";
            }
            return status;
        }

        public static string Describe(DefenderStatus status)
        {
            if (status == null) return "sin datos";
            if (!status.Available)
            {
                if (!string.IsNullOrEmpty(status.Error))
                {
                    string detail = status.Error.Trim();
                    if (detail.Length > 140) detail = detail.Substring(0, 140) + "…";
                    return "no disponible (" + detail + ")";
                }
                return "no disponible en este equipo";
            }
            if (!status.Present)
            {
                if (!string.IsNullOrEmpty(status.Error))
                {
                    string detail = status.Error.Trim();
                    if (detail.Length > 140) detail = detail.Substring(0, 140) + "…";
                    return "no se pudo consultar (" + detail + ")";
                }
                return "no se pudo consultar (¿otro antivirus lo sustituye?)";
            }
            string text = status.RealTimeEnabled
                ? "protección en tiempo real activa"
                : "protección en tiempo real desactivada";
            if (status.TamperProtected) text += " · protección contra alteraciones activa";
            return text;
        }

        /// <summary>
        /// Prepara la convivencia antes de arrancar el residente: ClamGuard y
        /// Windows Defender protegen a la vez. Se añaden exclusiones y, si una
        /// versión anterior dejó Defender en pausa, se reactiva. ClamGuard nunca
        /// pausa Defender. Nunca lanza excepciones.
        /// </summary>
        public static bool Prepare(AppSettings settings, Action<LogLevel, string> log)
        {
            lock (Sync)
            {
                DefenderMarker existing = LoadMarker();
                if (existing != null)
                {
                    if (existing.PausedByUs) Restore(log);
                    else DeleteMarker();
                }
                DefenderStatus status = Query();
                Emit(log, LogLevel.Info, "Windows Defender: " + Describe(status) + ".");
                // Sin Defender (no instalado o sustituido por otro antivirus) no hay
                // exclusiones que poner, y no se lanza PowerShell para intentarlo.
                if (status == null || !status.Present) return true;
                return AddExclusions(settings, log);
            }
        }

        /// <summary>
        /// Reactiva Windows Defender si ClamGuard lo había pausado. Se llama al
        /// detener o desinstalar el residente y al arrancar la interfaz para
        /// recuperar un estado huérfano. Nunca lanza excepciones.
        /// </summary>
        public static bool Restore(Action<LogLevel, string> log)
        {
            lock (Sync)
            {
                DefenderMarker marker = LoadMarker();
                if (marker == null) return true;

                if (!marker.PausedByUs || !marker.RealTimeWasEnabled)
                {
                    DeleteMarker();
                    return true;
                }

                bool set = EnableRealTime();
                // La marca de una versión anterior se intenta una sola vez: si no
                // surte efecto (protección contra alteraciones, otro antivirus o el
                // usuario lo quiere así) no se insiste en cada arranque.
                DeleteMarker();
                if (set && WaitForRealTime(true, 4))
                {
                    Emit(log, LogLevel.Ok, "Windows Defender reactivado.");
                    return true;
                }

                Emit(log, LogLevel.Warn,
                    "No se pudo reactivar Windows Defender automáticamente. " +
                    "Abre Seguridad de Windows y activa la protección en tiempo real.");
                return false;
            }
        }

        /// <summary>
        /// Si existe una marca de pausa pero el servicio residente no está en
        /// marcha (por ejemplo, tras un cierre inesperado), reactiva Defender.
        /// </summary>
        public static void RecoverIfNeeded(Action<LogLevel, string> log)
        {
            try
            {
                if (!File.Exists(AppPaths.DefenderStateFile)) return;
                if (ResidentService.IsRunning()) return;
                Restore(log);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Recuperación de Windows Defender: " + ex.Message);
            }
        }

        public static bool HasPendingRestore()
        {
            try { return File.Exists(AppPaths.DefenderStateFile); }
            catch { return false; }
        }

        // ------------------------------------------------------------------
        // Exclusiones y preferencias
        // ------------------------------------------------------------------

        /// <summary>
        /// Qué excluye ClamGuard de Windows Defender. Solo carpetas internas que
        /// Defender no necesita vigilar (firmas, cuarentena cifrada, temporales,
        /// IOC) y los procesos de ClamAV y ClamGuard de Archivos de programa, para
        /// que un análisis no se haga dos veces. Nunca la carpeta de descargas ni
        /// la del programa: ahí llegan ejecutables que Defender debe revisar.
        /// </summary>
        public sealed class ExclusionPlan
        {
            public List<string> Paths = new List<string>();
            public List<string> Processes = new List<string>();
            /// <summary>Exclusiones de versiones anteriores que se retiran.</summary>
            public List<string> LegacyPaths = new List<string>();
        }

        public static ExclusionPlan BuildExclusionPlan(AppSettings settings, bool forRemoval)
        {
            ExclusionPlan plan = new ExclusionPlan();
            string[] dirs = new string[]
            {
                AppPaths.DatabaseDir, AppPaths.EngineDir, AppPaths.TempDir, AppPaths.QuarantineDir,
                Path.Combine(AppPaths.DataDir, "iocs")
            };
            foreach (string dir in dirs) AddPath(plan.Paths, dir);

            string[] engineExes = new string[] { "clamd.exe", "clamscan.exe", "clamdscan.exe", "freshclam.exe" };
            string clam = AppPaths.FindClamAvDirectory(settings == null ? null : settings.ClamAvDirectory);
            if (!string.IsNullOrEmpty(clam))
            {
                foreach (string exe in engineExes)
                {
                    string full = Path.Combine(clam, exe);
                    if (forRemoval || File.Exists(full)) AddPath(plan.Processes, full);
                }
            }
            if (forRemoval)
            {
                // Al retirar no quedan exclusiones huérfanas: también las de otras
                // ubicaciones de ClamAV (una carpeta anterior o un motor ya borrado).
                List<string> dirs2 = new List<string>();
                try { dirs2.AddRange(AppPaths.ClamAvCandidates()); } catch { }
                if (settings != null && !string.IsNullOrEmpty(settings.ClamAvDirectory)) dirs2.Add(settings.ClamAvDirectory);
                foreach (string dir in dirs2)
                {
                    if (string.IsNullOrEmpty(dir)) continue;
                    foreach (string exe in engineExes)
                    {
                        try { AddPath(plan.Processes, Path.Combine(dir, exe)); } catch { }
                    }
                }
            }
            if (forRemoval || IsInstalledAppSafeToExclude())
                AddPath(plan.Processes, Deployment.InstalledExe);

            // Antes se excluían la carpeta de datos entera (con las descargas), la de
            // ClamAV y la del programa: demasiado amplio, se retira.
            AddPath(plan.LegacyPaths, AppPaths.DataDir);
            if (!string.IsNullOrEmpty(clam)) AddPath(plan.LegacyPaths, clam);
            AddPath(plan.LegacyPaths, Deployment.InstallDir);
            string legacyApp = LegacyAppDirExclusion();
            if (legacyApp != null) AddPath(plan.LegacyPaths, legacyApp);
            return plan;
        }

        private static bool AddExclusions(AppSettings settings, Action<LogLevel, string> log)
        {
            try
            {
                ExclusionPlan plan = BuildExclusionPlan(settings, false);
                // Las carpetas que aún no existen se crean: Defender acepta la ruta
                // igualmente, pero así se evita excluir rutas que nunca se usarán.
                foreach (string dir in plan.Paths)
                {
                    try { Directory.CreateDirectory(dir); } catch { }
                }
                string error;
                // Primero se añaden las nuevas: si Defender no las acepta, se dejan
                // las antiguas para no quedarse sin ninguna.
                if (!ApplyPreference("Add", plan.Paths, plan.Processes, out error))
                {
                    Emit(log, LogLevel.Warn, "Windows Defender no aceptó las exclusiones: " + error);
                    return false;
                }
                Emit(log, LogLevel.Info,
                    "Windows Defender: exclusiones al día (" + plan.Paths.Count + " carpetas internas y " +
                    plan.Processes.Count + " programas de ClamGuard y ClamAV).");

                // Las exclusiones amplias de versiones anteriores se retiran una sola
                // vez: si el usuario las vuelve a poner a mano, se respetan.
                if (!StateStore.Load().LegacyDefenderExclusionsRemoved)
                {
                    string legacyError;
                    if (ApplyPreference("Remove", plan.LegacyPaths, null, out legacyError))
                        StateStore.Mutate(delegate(AppState s) { s.LegacyDefenderExclusionsRemoved = true; });
                    else
                        Emit(log, LogLevel.Warn, "No se pudieron retirar las exclusiones antiguas de Windows Defender: " + legacyError);
                }
                return true;
            }
            catch (Exception ex)
            {
                Emit(log, LogLevel.Warn, "No se pudieron añadir exclusiones a Windows Defender: " + ex.Message);
                return false;
            }
        }

        /// <summary>
        /// Retira todas las exclusiones que ClamGuard añadió a Windows Defender
        /// (también las de versiones anteriores). Se usa al desinstalar. Nunca
        /// lanza excepciones.
        /// </summary>
        public static bool RemoveExclusions(AppSettings settings, Action<LogLevel, string> log)
        {
            try
            {
                ExclusionPlan plan = BuildExclusionPlan(settings, true);
                List<string> paths = new List<string>(plan.Paths);
                foreach (string p in plan.LegacyPaths) AddPath(paths, p);
                string error;
                if (ApplyPreference("Remove", paths, plan.Processes, out error))
                {
                    Emit(log, LogLevel.Info, "Windows Defender: exclusiones de ClamGuard retiradas.");
                    return true;
                }
                Emit(log, LogLevel.Warn, "Windows Defender no retiró las exclusiones: " + error);
                return false;
            }
            catch (Exception ex)
            {
                Emit(log, LogLevel.Warn, "No se pudieron retirar las exclusiones de Windows Defender: " + ex.Message);
                return false;
            }
        }

        /// <summary>
        /// Añade o retira exclusiones con los métodos WMI de MSFT_MpPreference, sin
        /// lanzar PowerShell oculto (un patrón que los antivirus vigilan). Si WMI
        /// falla se recurre a Add-MpPreference / Remove-MpPreference.
        /// </summary>
        private static bool ApplyPreference(string method, List<string> paths, List<string> processes, out string error)
        {
            error = string.Empty;
            bool hasPaths = paths != null && paths.Count > 0;
            bool hasProcesses = processes != null && processes.Count > 0;
            if (!hasPaths && !hasProcesses) return true;
            try
            {
                using (System.Management.ManagementClass pref = new System.Management.ManagementClass(
                    DefenderWmiNamespace, "MSFT_MpPreference", null))
                using (System.Management.ManagementBaseObject args = pref.GetMethodParameters(method))
                {
                    if (hasPaths) args["ExclusionPath"] = paths.ToArray();
                    if (hasProcesses) args["ExclusionProcess"] = processes.ToArray();
                    // El proveedor de Defender puede colgarse al iniciar sesión: sin
                    // límite, la llamada esperaría para siempre.
                    System.Management.InvokeMethodOptions options = new System.Management.InvokeMethodOptions();
                    options.Timeout = TimeSpan.FromSeconds(30);
                    using (System.Management.ManagementBaseObject result = pref.InvokeMethod(method, args, options))
                    {
                        object rv = result == null ? null : result["ReturnValue"];
                        if (rv == null || Convert.ToInt64(rv, CultureInfo.InvariantCulture) == 0) return true;
                        error = "WMI devolvió " + rv;
                    }
                }
            }
            catch (System.Management.ManagementException ex)
            {
                error = ex.Message;
                // Defender no está instalado: PowerShell tampoco podría hacerlo.
                if (ex.ErrorCode == System.Management.ManagementStatus.InvalidNamespace ||
                    ex.ErrorCode == System.Management.ManagementStatus.InvalidClass)
                    return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }

            // Respaldo con PowerShell.
            StringBuilder script = new StringBuilder();
            script.AppendLine("$ErrorActionPreference = 'Stop'");
            script.AppendLine("try {");
            script.Append("  " + method + "-MpPreference");
            if (hasPaths) script.Append(" -ExclusionPath @(" + JoinQuoted(paths) + ")");
            if (hasProcesses) script.Append(" -ExclusionProcess @(" + JoinQuoted(processes) + ")");
            script.AppendLine(" -ErrorAction Stop");
            script.AppendLine("  'EXCLUSIONS=OK'");
            script.AppendLine("} catch {");
            script.AppendLine("  'EXCLUSIONS=ERR ' + ($_.Exception.Message -replace \"`r|`n\", ' ')");
            script.AppendLine("}");
            string output;
            string psError;
            int code;
            RunScript(script.ToString(), out output, out psError, out code);
            string res = ParseText(output, "EXCLUSIONS");
            if (string.Equals(res, "OK", StringComparison.OrdinalIgnoreCase)) return true;
            error = string.IsNullOrEmpty(res) ? (error + " " + psError).Trim() : res;
            return false;
        }

        private static string JoinQuoted(List<string> values)
        {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < values.Count; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append(PsQuote(values[i]));
            }
            return sb.ToString();
        }

        private static bool IsInstalledAppSafeToExclude()
        {
            return File.Exists(Deployment.InstalledExe) &&
                SecureFs.IsTrustedExecutableDirectory(Deployment.InstallDir, "ClamGuard.exe");
        }

        private static bool IsAppDirSafeToExclude()
        {
            string dir = AppPaths.AppDir;
            if (string.IsNullOrEmpty(dir)) return false;
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            bool underProgramFiles = (!string.IsNullOrEmpty(pf) && AppPaths.IsUnder(dir, pf)) ||
                (!string.IsNullOrEmpty(pf86) && AppPaths.IsUnder(dir, pf86));
            return underProgramFiles && SecureFs.IsTrustedExecutableDirectory(dir, "ClamGuard.exe");
        }

        private static string LegacyAppDirExclusion()
        {
            if (IsAppDirSafeToExclude()) return null;
            string dir = AppPaths.AppDir;
            if (string.IsNullOrEmpty(dir)) return null;
            try { return Path.GetFullPath(dir).TrimEnd('\\'); }
            catch { return null; }
        }

        private static void AddPath(List<string> list, string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            try
            {
                string full = Path.GetFullPath(path).TrimEnd('\\');
                if (!AppPaths.ContainsPath(list, full)) list.Add(full);
            }
            catch
            {
            }
        }

        /// <summary>
        /// Solo reactiva la protección en tiempo real (para deshacer la pausa
        /// de versiones anteriores). ClamGuard ya no la desactiva nunca.
        /// </summary>
        private static bool EnableRealTime()
        {
            string script =
                "$ErrorActionPreference = 'Stop'\r\n" +
                "try {\r\n" +
                "  Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop\r\n" +
                "  'SET=OK'\r\n" +
                "} catch {\r\n" +
                "  'SET=ERR ' + ($_.Exception.Message -replace \"`r|`n\", ' ')\r\n" +
                "}\r\n";
            string output;
            string error;
            int code;
            RunScript(script, out output, out error, out code);
            if (code != 0) return false;
            return string.Equals(ParseText(output, "SET"), "OK", StringComparison.OrdinalIgnoreCase);
        }

        private static bool WaitForRealTime(bool expected, int attempts)
        {
            for (int i = 0; i < attempts; i++)
            {
                DefenderStatus status = Query();
                if (status.Present && status.RealTimeEnabled == expected) return true;
                Thread.Sleep(400);
            }
            return false;
        }

        private static string PsQuote(string value)
        {
            return PsScript.Quote(value);
        }

        // ------------------------------------------------------------------
        // Ejecución de PowerShell y lectura de resultados
        // ------------------------------------------------------------------

        private static bool RunScript(string script, out string output, out string error, out int exitCode)
        {
            output = string.Empty;
            error = string.Empty;
            exitCode = -1;
            try
            {
                // Sin archivo .ps1 intermedio: el script viaja en la línea de órdenes.
                List<string> lines = new List<string>();
                ProcessResult result = PsScript.Run(script, null, 45000, CancellationToken.None, lines);
                output = string.Join(Environment.NewLine, lines.ToArray());
                error = result.Error;
                exitCode = result.ExitCode;
                return exitCode == 0;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static bool ParseBool(string output, string key)
        {
            string value = ParseText(output, key);
            bool parsed;
            if (bool.TryParse(value, out parsed)) return parsed;
            return false;
        }

        private static string ParseText(string output, string key)
        {
            if (string.IsNullOrEmpty(output)) return string.Empty;
            string[] lines = output.Replace("\r", string.Empty).Split('\n');
            string prefix = key + "=";
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return line.Substring(prefix.Length).Trim();
            }
            return string.Empty;
        }

        // ------------------------------------------------------------------
        // Marca persistente
        // ------------------------------------------------------------------

        private static DefenderMarker LoadMarker()
        {
            try
            {
                if (!File.Exists(AppPaths.DefenderStateFile)) return null;
                using (FileStream fs = File.OpenRead(AppPaths.DefenderStateFile))
                {
                    DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(DefenderMarker));
                    return ser.ReadObject(fs) as DefenderMarker;
                }
            }
            catch
            {
                return null;
            }
        }

        private static void DeleteMarker()
        {
            try { if (File.Exists(AppPaths.DefenderStateFile)) File.Delete(AppPaths.DefenderStateFile); } catch { }
        }

        private static void Emit(Action<LogLevel, string> log, LogLevel level, string message)
        {
            try
            {
                if (log != null) log(level, message);
                else AppLog.Write(level, message);
            }
            catch
            {
            }
        }
    }
}

namespace ClamGuard
{
    /// <summary>
    /// Carpetas y programas de Windows Defender. ClamGuard no analiza ni toca
    /// sus archivos (definiciones, cuarentena, historial): un falso positivo
    /// sobre ellos llevaría a mover o borrar archivos de otro antivirus.
    /// </summary>
    public static class DefenderPaths
    {
        // Se consulta por cada archivo analizado: las raíces se calculan una vez.
        private static string[] _cachedRoots;

        private static string[] CachedRoots
        {
            get
            {
                string[] roots = _cachedRoots;
                if (roots == null) _cachedRoots = roots = Roots().ToArray();
                return roots;
            }
        }

        public static List<string> Roots()
        {
            List<string> roots = new List<string>();
            string data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pf64 = Environment.GetEnvironmentVariable("ProgramW6432");
            if (!string.IsNullOrEmpty(data))
            {
                roots.Add(Path.Combine(data, @"Microsoft\Windows Defender"));
                roots.Add(Path.Combine(data, @"Microsoft\Windows Defender Advanced Threat Protection"));
                roots.Add(Path.Combine(data, @"Microsoft\Windows Security Health"));
            }
            foreach (string p in new string[] { pf, pf64, pf86 })
            {
                if (string.IsNullOrEmpty(p)) continue;
                roots.Add(Path.Combine(p, "Windows Defender"));
                roots.Add(Path.Combine(p, "Windows Defender Advanced Threat Protection"));
            }
            return roots;
        }

        public static bool IsDefenderPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                foreach (string root in CachedRoots)
                    if (AppPaths.IsUnder(path, root)) return true;
            }
            catch
            {
            }
            return false;
        }

        /// <summary>
        /// Ejecutables de Defender. Además de Archivos de programa, Defender suele
        /// ejecutarse desde %ProgramData%\Microsoft\Windows Defender\Platform\&lt;versión&gt;,
        /// una carpeta que solo pueden modificar el sistema y Defender.
        /// </summary>
        public static bool IsDefenderImage(string image)
        {
            if (string.IsNullOrEmpty(image)) return false;
            try
            {
                string data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                if (!string.IsNullOrEmpty(data) &&
                    AppPaths.IsUnder(image, Path.Combine(data, @"Microsoft\Windows Defender\Platform")))
                    return true;
                foreach (string p in new string[]
                {
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    Environment.GetEnvironmentVariable("ProgramW6432")
                })
                {
                    if (string.IsNullOrEmpty(p)) continue;
                    if (AppPaths.IsUnder(image, Path.Combine(p, "Windows Defender"))) return true;
                    if (AppPaths.IsUnder(image, Path.Combine(p, "Windows Defender Advanced Threat Protection"))) return true;
                }
            }
            catch
            {
            }
            return false;
        }
    }
}
