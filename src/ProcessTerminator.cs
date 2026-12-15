using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

namespace ClamGuard
{
    /// <summary>Qué hacer con un proceso cuya imagen (o un módulo cargado) ha detectado el motor.</summary>
    public enum KillDecision
    {
        // Se corta.
        Kill,
        // Nunca se corta: Microsoft protegido, crítico del sistema, ClamGuard o ClamAV.
        Protected,
        // Detección heurística o PUA sobre un ejecutable con firma válida: no se corta.
        SignedHeuristic,
        // Permitido o excluido por el usuario.
        Allowed
    }

    /// <summary>
    /// Política del corte por detección del motor (lista de «nunca se corta»). A diferencia de
    /// <see cref="CulpritFinder.IsTrustedImage"/>, un programa firmado de Program Files sí se
    /// corta si la detección es firme.
    /// </summary>
    public static class ProcessKillPolicy
    {
        // Procesos críticos de Windows: protegidos sin ruta o bajo System32/SysWOW64.
        private static readonly HashSet<string> SystemNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "csrss", "wininit", "winlogon", "smss", "lsass", "services", "System", "Registry"
        };

        // ClamGuard y ClamAV: protegidos sin ruta o en su carpeta de instalación.
        private static readonly HashSet<string> OwnNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "ClamGuard", "clamd", "freshclam", "clamscan"
        };

        /// <summary>
        /// Decide si se corta un proceso con esa imagen. Sin imagen, o si alguna comprobación
        /// falla, no se corta (Protected). Orden: crítico, Microsoft protegido, permitido y,
        /// para heurísticas y PUA, firma válida.
        /// </summary>
        public static KillDecision Decide(string image, string signature, Func<string, bool> isMicrosoftProtected,
            Func<string, bool> hasValidSignature, Func<string, bool> isAllowed)
        {
            return Decide(image, signature, isMicrosoftProtected, hasValidSignature, isAllowed, false);
        }

        /// <summary>
        /// Igual que la anterior; con <paramref name="userConfirmed"/> (el usuario pulsó
        /// Cuarentena o Borrar en el análisis manual) una heurística o PUA firmada también se
        /// corta. Nunca cambia lo protegido ni lo permitido.
        /// </summary>
        public static KillDecision Decide(string image, string signature, Func<string, bool> isMicrosoftProtected,
            Func<string, bool> hasValidSignature, Func<string, bool> isAllowed, bool userConfirmed)
        {
            try
            {
                if (string.IsNullOrEmpty(image)) return KillDecision.Protected;
                if (IsCriticalName(image)) return KillDecision.Protected;
                if (isMicrosoftProtected != null && isMicrosoftProtected(image)) return KillDecision.Protected;
                if (isAllowed != null && isAllowed(image)) return KillDecision.Allowed;
                if (!userConfirmed && ThreatActions.IsHeuristic(signature) && hasValidSignature != null && hasValidSignature(image))
                    return KillDecision.SignedHeuristic;
                return KillDecision.Kill;
            }
            catch
            {
                // Sin datos fiables no se corta.
                return KillDecision.Protected;
            }
        }

        // Nunca se cortan como lanzador, aunque alguien los use para ejecutar algo.
        private static readonly HashSet<string> NeverLauncherNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "svchost", "explorer"
        };

        /// <summary>
        /// Decide si se corta un lanzador conocido (powershell, cmd, wscript, rundll32...) que
        /// ejecuta una carga útil detectada. Es la excepción a «Microsoft bajo %WINDIR% nunca»:
        /// solo para ese proceso, nunca para los nombres críticos, svchost ni explorer, ni para
        /// lo que no es un lanzador. Heurísticas y PUA: solo si la carga útil no tiene firma
        /// válida. Lo permitido por el usuario (lanzador o carga útil) no se corta.
        /// </summary>
        public static KillDecision DecideLauncher(string launcherImage, string payload, string signature,
            Func<string, bool> hasValidSignature, Func<string, bool> isAllowed)
        {
            try
            {
                if (string.IsNullOrEmpty(launcherImage) || string.IsNullOrEmpty(payload)) return KillDecision.Protected;
                if (IsCriticalName(launcherImage)) return KillDecision.Protected;
                string bare = Path.GetFileNameWithoutExtension(launcherImage);
                if (NeverLauncherNames.Contains(bare)) return KillDecision.Protected;
                if (StartupCommand.LauncherName(launcherImage) == null) return KillDecision.Protected;
                if (isAllowed != null && (isAllowed(launcherImage) || isAllowed(payload))) return KillDecision.Allowed;
                if (ThreatActions.IsHeuristic(signature) && hasValidSignature != null && hasValidSignature(payload))
                    return KillDecision.SignedHeuristic;
                return KillDecision.Kill;
            }
            catch
            {
                return KillDecision.Protected;
            }
        }

        private static readonly string[] ClamAvExes = { "clamd.exe", "freshclam.exe", "clamscan.exe" };

        /// <summary>
        /// Ruta exacta del ClamGuard en marcha (sustituible en las pruebas). Por defecto, el
        /// ensamblado de entrada; null si no lo hay.
        /// </summary>
        public static string OwnExePath = EntryExePath();

        /// <summary>
        /// True si el ejecutable es un proceso crítico del sistema, ClamGuard o ClamAV. Sin
        /// ruta basta el nombre (con o sin extensión). Con ruta, un nombre de Windows solo
        /// cuenta directamente en %WINDIR%\System32 o SysWOW64, y uno de ClamGuard o ClamAV
        /// solo si es uno de sus archivos exactos (<see cref="IsOwnBinary"/>): un malware
        /// llamado lsass.exe o clamd.exe en otra carpeta sí se corta. Sin nombre es crítico.
        /// </summary>
        public static bool IsCriticalName(string image)
        {
            if (string.IsNullOrEmpty(image)) return true;
            try
            {
                string trimmed = image.Trim();
                string name = Path.GetFileName(trimmed);
                if (string.IsNullOrEmpty(name)) return true;
                string bare = Path.GetFileNameWithoutExtension(name);
                bool system = SystemNames.Contains(name) || SystemNames.Contains(bare);
                bool own = OwnNames.Contains(name) || OwnNames.Contains(bare);
                if (!system && !own) return false;
                // Sin carpeta (System, Registry o un nombre suelto): crítico.
                if (string.IsNullOrEmpty(Path.GetDirectoryName(trimmed))) return true;
                if (system)
                {
                    string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    if (IsDirectlyIn(trimmed, Path.Combine(windows, "System32"))) return true;
                    if (IsDirectlyIn(trimmed, Path.Combine(windows, "SysWOW64"))) return true;
                    return false;
                }
                return IsOwnBinary(trimmed, null);
            }
            catch
            {
                return true;
            }
        }

        /// <summary>
        /// True si la ruta es exactamente un ejecutable de ClamGuard o ClamAV: el ClamGuard en
        /// marcha (<see cref="OwnExePath"/>), el instalado en %ProgramFiles%\ClamGuard, o
        /// clamd/freshclam/clamscan directamente en una carpeta de ClamAV (las habituales y
        /// <paramref name="configuredClamAvDir"/> si existe y está en Program Files). Nunca
        /// subcarpetas.
        /// </summary>
        public static bool IsOwnBinary(string image, string configuredClamAvDir)
        {
            if (string.IsNullOrEmpty(image)) return false;
            try
            {
                string full = Path.GetFullPath(image.Trim());
                if (SamePath(full, OwnExePath)) return true;
                if (SamePath(full, Deployment.InstalledExe)) return true;
                string name = Path.GetFileName(full);
                bool clamExe = false;
                foreach (string exe in ClamAvExes)
                {
                    if (string.Equals(name, exe, StringComparison.OrdinalIgnoreCase)) clamExe = true;
                }
                if (!clamExe) return false;
                List<string> dirs = new List<string>(AppPaths.ClamAvCandidates());
                if (IsTrustedConfiguredDir(configuredClamAvDir)) dirs.Add(configuredClamAvDir);
                foreach (string dir in dirs)
                {
                    if (!string.IsNullOrEmpty(dir) && IsDirectlyIn(full, dir)) return true;
                }
                return false;
            }
            catch
            {
                return false;
            }
        }

        // Una carpeta de ClamAV de los ajustes solo cuenta si existe y está en Program Files.
        private static bool IsTrustedConfiguredDir(string dir)
        {
            if (string.IsNullOrEmpty(dir)) return false;
            try
            {
                if (!Directory.Exists(dir)) return false;
                string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
                string pf64 = Environment.GetEnvironmentVariable("ProgramW6432");
                return AppPaths.IsUnder(dir, pf) || AppPaths.IsUnder(dir, pf86) || AppPaths.IsUnder(dir, pf64);
            }
            catch
            {
                return false;
            }
        }

        private static bool SamePath(string fullPath, string other)
        {
            if (string.IsNullOrEmpty(other)) return false;
            try { return string.Equals(fullPath, Path.GetFullPath(other), StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }

        private static bool IsDirectlyIn(string path, string directory)
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(path));
            return string.Equals(dir.TrimEnd('\\'), Path.GetFullPath(directory).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        private static string EntryExePath()
        {
            try
            {
                System.Reflection.Assembly entry = System.Reflection.Assembly.GetEntryAssembly();
                if (entry != null && !string.IsNullOrEmpty(entry.Location)) return entry.Location;
            }
            catch
            {
            }
            return null;
        }
    }

    /// <summary>Procesos que ejecutan un archivo o lo tienen cargado (sustituible en las pruebas).</summary>
    public interface IProcessSource
    {
        IList<ProcessIdentity> ProcessesWithImage(string path);
        IList<ProcessIdentity> ProcessesWithModule(string dllPath);
    }

    /// <summary>Fuente real: procesos en marcha y Administración de reinicio para las DLL.</summary>
    public sealed class SystemProcessSource : IProcessSource
    {
        public IList<ProcessIdentity> ProcessesWithImage(string path)
        {
            List<ProcessIdentity> result = new List<ProcessIdentity>();
            string full = FullPath(path);
            if (full == null) return result;
            string name = Path.GetFileName(full);
            string bare = Path.GetFileNameWithoutExtension(full);
            Process[] all;
            try { all = Process.GetProcesses(); }
            catch { return result; }
            foreach (Process p in all)
            {
                try
                {
                    int pid = p.Id;
                    if (pid <= 4) continue;
                    // Filtro barato por nombre antes de abrir el proceso.
                    string pn = p.ProcessName;
                    if (!string.Equals(pn, bare, StringComparison.OrdinalIgnoreCase)
                        && !string.Equals(pn, name, StringComparison.OrdinalIgnoreCase)) continue;
                    ProcessIdentity id = CulpritFinder.Identify(pid);
                    if (id != null && SamePath(id.Image, full)) result.Add(id);
                }
                catch
                {
                }
                finally
                {
                    try { p.Dispose(); } catch { }
                }
            }
            return result;
        }

        public IList<ProcessIdentity> ProcessesWithModule(string dllPath)
        {
            List<ProcessIdentity> result = new List<ProcessIdentity>();
            foreach (ProcessIdentity rm in CulpritFinder.ProcessesUsingDetailed(dllPath))
            {
                if (rm == null || rm.Pid <= 4) continue;
                // Restart Manager no da la imagen: se lee y se exige la misma hora de inicio.
                ProcessIdentity id = CulpritFinder.Identify(rm.Pid);
                if (id != null && (rm.StartTime == 0 || id.StartTime == rm.StartTime)) result.Add(id);
            }
            return result;
        }

        private static string FullPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            try { return Path.GetFullPath(path); }
            catch { return null; }
        }

        private static bool SamePath(string a, string b)
        {
            string fa = FullPath(a);
            return fa != null && string.Equals(fa, b, StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>Resultado del corte por una detección, con la nota para el historial.</summary>
    public sealed class KillReport
    {
        public int Stopped;
        public int Protected;
        public int Failed;
        public string Note;
    }

    /// <summary>
    /// Corta los procesos de un archivo detectado por el motor (y, si es una DLL, los que la
    /// tienen cargada), siguiendo <see cref="ProcessKillPolicy"/>. Nunca lanza.
    /// </summary>
    public static class ProcessTerminator
    {
        public const string NoteStopped = "Proceso detenido";
        public const string NoteProtected = "No se ha detenido: protegido";
        public const string NoteFailed = "No se pudo detener: ";
        public const string NoteSignedHeuristic = "No se ha detenido: detección heurística en un programa firmado";
        public const string NoteAllowed = "No se ha detenido: archivo permitido";
        private const string StillRunningReason = "el proceso sigue en marcha";

        private static readonly string[] ModuleExtensions = { ".dll", ".ocx", ".cpl" };

        /// <summary>Con la fuente, el corte y las comprobaciones reales.</summary>
        public static KillReport StopForDetection(string path, string signature)
        {
            return StopForDetection(path, signature, false);
        }

        /// <summary>
        /// Corte confirmado por el usuario (Cuarentena o Borrar en el análisis manual): también
        /// corta las heurísticas y PUA firmadas.
        /// </summary>
        public static KillReport StopConfirmed(string path, string signature)
        {
            return StopForDetection(path, signature, true);
        }

        /// <summary>
        /// Con la fuente, el corte y las comprobaciones reales; <paramref name="userConfirmed"/>
        /// como en <see cref="ProcessKillPolicy.Decide(string, string, Func{string, bool}, Func{string, bool}, Func{string, bool}, bool)"/>.
        /// </summary>
        public static KillReport StopForDetection(string path, string signature, bool userConfirmed)
        {
            AppSettings settings = null;
            try { settings = AppSettings.Load(); }
            catch { }
            string clamAvDir = settings == null ? null : settings.ClamAvDirectory;
            // ClamAV de los ajustes (solo si existe y está en Program Files): también protegido.
            Func<string, bool> isProtected = delegate (string image)
            {
                if (ProcessKillPolicy.IsOwnBinary(image, clamAvDir)) return true;
                return IsMicrosoftProtected(image);
            };
            Func<string, bool> isAllowed = delegate (string image)
            {
                string sha;
                if (AllowList.IsAllowed(image, out sha)) return true;
                return settings != null && settings.IsUserExcluded(image);
            };
            return StopForDetection(path, signature, new SystemProcessSource(), KillReal,
                isProtected, HasValidSignature, isAllowed, userConfirmed);
        }

        public static KillReport StopForDetection(string path, string signature, IProcessSource source,
            Func<ProcessIdentity, KillOutcome> kill, Func<string, bool> isMicrosoftProtected,
            Func<string, bool> hasValidSignature, Func<string, bool> isAllowed)
        {
            return StopForDetection(path, signature, source, kill, isMicrosoftProtected, hasValidSignature, isAllowed, false);
        }

        public static KillReport StopForDetection(string path, string signature, IProcessSource source,
            Func<ProcessIdentity, KillOutcome> kill, Func<string, bool> isMicrosoftProtected,
            Func<string, bool> hasValidSignature, Func<string, bool> isAllowed, bool userConfirmed)
        {
            KillReport report = new KillReport();
            report.Note = string.Empty;
            if (string.IsNullOrEmpty(path) || source == null || kill == null) return report;

            List<ProcessIdentity> targets = new List<ProcessIdentity>();
            HashSet<int> seen = new HashSet<int>();
            try
            {
                Collect(source.ProcessesWithImage(path), targets, seen);
                if (IsModule(path)) Collect(source.ProcessesWithModule(path), targets, seen);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Corte por deteccion: no se pudo listar los procesos: " + ex.Message);
            }

            List<int> stopped = new List<int>();
            List<string> failures = new List<string>();
            bool anyProtected = false;
            int ownPid = CurrentPid();
            bool anySignedHeuristic = false;
            bool anyAllowed = false;
            foreach (ProcessIdentity p in targets)
            {
                // PID de sistema o el propio proceso que corta: nunca.
                if (p.Pid <= 4 || p.Pid == ownPid)
                {
                    report.Protected++;
                    anyProtected = true;
                    continue;
                }
                KillDecision decision = ProcessKillPolicy.Decide(p.Image, signature, isMicrosoftProtected, hasValidSignature, isAllowed, userConfirmed);
                if (decision != KillDecision.Kill)
                {
                    // Protected cuenta todo lo que no se corta; la nota dice por qué.
                    report.Protected++;
                    if (decision == KillDecision.SignedHeuristic) anySignedHeuristic = true;
                    else if (decision == KillDecision.Allowed) anyAllowed = true;
                    else anyProtected = true;
                    continue;
                }
                KillOutcome outcome;
                try { outcome = kill(p); }
                catch (Exception ex)
                {
                    report.Failed++;
                    failures.Add(ex.Message);
                    continue;
                }
                if (outcome == KillOutcome.Exited)
                {
                    report.Stopped++;
                    stopped.Add(p.Pid);
                }
                else if (outcome == KillOutcome.StillRunning)
                {
                    report.Failed++;
                    failures.Add(StillRunningReason + " (PID " + p.Pid + ")");
                }
                // NotVerified: ya salió o su PID es de otro proceso; no se cuenta.
            }

            List<string> parts = new List<string>();
            if (stopped.Count > 0)
            {
                List<string> pids = new List<string>();
                foreach (int pid in stopped) pids.Add(pid.ToString());
                parts.Add(NoteStopped + " (PID " + string.Join(", ", pids.ToArray()) + ")");
            }
            if (anyProtected) parts.Add(NoteProtected);
            if (anySignedHeuristic) parts.Add(NoteSignedHeuristic);
            if (anyAllowed) parts.Add(NoteAllowed);
            if (failures.Count > 0) parts.Add(NoteFailed + string.Join("; ", failures.ToArray()));
            report.Note = string.Join(". ", parts.ToArray());
            return report;
        }

        /// <summary>
        /// Corta el lanzador que ejecuta una carga útil detectada: solo ese PID, con su imagen y
        /// hora de inicio verificadas (un PID reutilizado no se corta). Nunca lanza.
        /// </summary>
        public static KillReport StopLauncher(ProcessIdentity launcher, string payload, string signature)
        {
            AppSettings settings = null;
            try { settings = AppSettings.Load(); }
            catch { }
            Func<string, bool> isAllowed = delegate (string path)
            {
                string sha;
                if (AllowList.IsAllowed(path, out sha)) return true;
                return settings != null && settings.IsUserExcluded(path);
            };
            return StopLauncher(launcher, payload, signature, KillReal, HasValidSignature, isAllowed);
        }

        public static KillReport StopLauncher(ProcessIdentity launcher, string payload, string signature,
            Func<ProcessIdentity, KillOutcome> kill, Func<string, bool> hasValidSignature, Func<string, bool> isAllowed)
        {
            KillReport report = new KillReport();
            report.Note = string.Empty;
            if (launcher == null || kill == null) return report;
            try
            {
                KillDecision decision = launcher.Pid <= 4 || launcher.Pid == CurrentPid()
                    ? KillDecision.Protected
                    : ProcessKillPolicy.DecideLauncher(launcher.Image, payload, signature, hasValidSignature, isAllowed);
                if (decision != KillDecision.Kill)
                {
                    report.Protected = 1;
                    report.Note = decision == KillDecision.SignedHeuristic ? NoteSignedHeuristic
                        : decision == KillDecision.Allowed ? NoteAllowed : NoteProtected;
                    return report;
                }
                KillOutcome outcome = kill(launcher);
                if (outcome == KillOutcome.Exited)
                {
                    report.Stopped = 1;
                    report.Note = NoteStopped + " (PID " + launcher.Pid + ")";
                }
                else if (outcome == KillOutcome.StillRunning)
                {
                    report.Failed = 1;
                    report.Note = NoteFailed + StillRunningReason + " (PID " + launcher.Pid + ")";
                }
                // NotVerified: ya salió o su PID es de otro proceso; no se cuenta.
            }
            catch (Exception ex)
            {
                report.Failed = 1;
                report.Note = NoteFailed + ex.Message;
            }
            return report;
        }

        private static int CurrentPid()
        {
            try
            {
                using (Process me = Process.GetCurrentProcess()) return me.Id;
            }
            catch
            {
                return -1;
            }
        }

        private static void Collect(IList<ProcessIdentity> found, List<ProcessIdentity> targets, HashSet<int> seen)
        {
            if (found == null) return;
            foreach (ProcessIdentity p in found)
            {
                if (p != null && seen.Add(p.Pid)) targets.Add(p);
            }
        }

        private static bool IsModule(string path)
        {
            string ext;
            try { ext = Path.GetExtension(path); }
            catch { return false; }
            foreach (string m in ModuleExtensions)
            {
                if (string.Equals(ext, m, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool IsMicrosoftProtected(string image)
        {
            return StartupTrust.IsTrustedMicrosoft(image) || StartupTrust.IsDefenderMicrosoft(image);
        }

        internal static bool HasValidSignature(string image)
        {
            return Authenticode.Verify(image) == 0;
        }

        // Corte real: imagen y hora de inicio verificadas con el mismo handle; la confianza
        // se repite con la lista de nombres críticos (la política ya se aplicó antes).
        private static KillOutcome KillReal(ProcessIdentity p)
        {
            string detail;
            KillOutcome outcome = CulpritFinder.TerminateVerified(p,
                delegate (string image) { return ProcessKillPolicy.IsCriticalName(image); }, out detail);
            if (outcome != KillOutcome.Exited)
                AppLog.Warn("Corte por deteccion: PID " + p.Pid + " (" + p.Image + "): " + outcome + (detail == null ? "" : " - " + detail));
            else
                AppLog.Info("Corte por deteccion: proceso detenido, PID " + p.Pid + " (" + p.Image + ")");
            return outcome;
        }
    }

    /// <summary>
    /// Corte por detección del análisis manual mientras el análisis sigue: cada amenaza que
    /// avisa el analizador se corta en una cola propia (el lector de la salida del motor no
    /// espera) y una sola vez por ruta. Al terminar, <see cref="Finish"/> espera la cola y corta
    /// lo que no llegó por aviso. Nunca lanza.
    /// </summary>
    public sealed class DetectionStopper
    {
        private readonly Func<string, string, KillReport> _stop;
        private readonly Action<LogLevel, string> _log;
        private readonly object _sync = new object();
        private readonly HashSet<string> _handled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _notes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        private Task _tail = Task.FromResult(0);

        public DetectionStopper(Func<string, string, KillReport> stop, Action<LogLevel, string> log)
        {
            _stop = stop;
            _log = log;
        }

        /// <summary>El aviso para <see cref="Scanner.Scan(AppSettings, IList{string}, System.Threading.CancellationToken, IProgress{ScanProgress}, Action{LogLevel, string}, Action{ScanThreat})"/>.</summary>
        public Action<ScanThreat> AsCallback()
        {
            return OnThreat;
        }

        /// <summary>Pone en cola el corte de la amenaza (vuelve enseguida).</summary>
        public void OnThreat(ScanThreat threat)
        {
            if (threat == null || string.IsNullOrEmpty(threat.Path)) return;
            // «Límite superado» no es una amenaza (FilterThreats la quita al terminar).
            if (FileMonitor.IsLimitsExceeded(threat.Signature)) return;
            string path = threat.Path;
            string signature = threat.Signature;
            lock (_sync)
            {
                if (!_handled.Add(path)) return;
                _tail = _tail.ContinueWith(delegate (Task previous) { Cut(path, signature); }, TaskScheduler.Default);
            }
        }

        /// <summary>Espera a que la cola de cortes quede vacía. False si no da tiempo.</summary>
        public bool WaitIdle(TimeSpan timeout)
        {
            Task tail;
            lock (_sync) tail = _tail;
            try { return tail.Wait(timeout); }
            catch { return true; }
        }

        /// <summary>
        /// Espera los cortes en curso, corta las amenazas del resultado que no se avisaron y
        /// devuelve la nota de cada ruta.
        /// </summary>
        public Dictionary<string, string> Finish(ScanResult result)
        {
            Task tail;
            lock (_sync) tail = _tail;
            try { tail.Wait(); }
            catch { }
            if (result != null)
            {
                foreach (ScanThreat threat in result.Threats.ToArray())
                {
                    if (threat == null || string.IsNullOrEmpty(threat.Path)) continue;
                    if (FileMonitor.IsLimitsExceeded(threat.Signature)) continue;
                    bool pending;
                    lock (_sync) pending = _handled.Add(threat.Path);
                    if (pending) Cut(threat.Path, threat.Signature);
                }
            }
            lock (_sync) return new Dictionary<string, string>(_notes, StringComparer.OrdinalIgnoreCase);
        }

        private void Cut(string path, string signature)
        {
            Func<string, string, KillReport> stop = _stop;
            if (stop == null) return;
            try
            {
                KillReport report = stop(path, signature);
                string note = report == null || report.Note == null ? string.Empty : report.Note;
                lock (_sync) _notes[path] = note;
                if (note.Length > 0 && _log != null) _log(LogLevel.Info, "Corte de procesos (" + path + "): " + note);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Corte de procesos: " + ex.Message);
            }
        }
    }
}
