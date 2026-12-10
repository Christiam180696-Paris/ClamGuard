using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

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
            try
            {
                if (string.IsNullOrEmpty(image)) return KillDecision.Protected;
                if (IsCriticalName(image)) return KillDecision.Protected;
                if (isMicrosoftProtected != null && isMicrosoftProtected(image)) return KillDecision.Protected;
                if (isAllowed != null && isAllowed(image)) return KillDecision.Allowed;
                if (ThreatActions.IsHeuristic(signature) && hasValidSignature != null && hasValidSignature(image))
                    return KillDecision.SignedHeuristic;
                return KillDecision.Kill;
            }
            catch
            {
                // Sin datos fiables no se corta.
                return KillDecision.Protected;
            }
        }

        /// <summary>
        /// True si el ejecutable es un proceso crítico del sistema, ClamGuard o ClamAV. Sin
        /// ruta basta el nombre (con o sin extensión). Con ruta, un nombre de Windows solo
        /// cuenta bajo %WINDIR%\System32 o SysWOW64, y uno de ClamGuard o ClamAV solo en la
        /// carpeta de instalación de ClamGuard, en la del propio ejecutable o en las de ClamAV:
        /// un malware llamado lsass.exe en Temp sí se corta. Sin nombre cuenta como crítico.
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
                foreach (string dir in OwnDirectories())
                {
                    if (AppPaths.IsUnder(trimmed, dir)) return true;
                }
                return false;
            }
            catch
            {
                return true;
            }
        }

        private static bool IsDirectlyIn(string path, string directory)
        {
            string dir = Path.GetDirectoryName(Path.GetFullPath(path));
            return string.Equals(dir.TrimEnd('\\'), Path.GetFullPath(directory).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        private static List<string> OwnDirectories()
        {
            List<string> dirs = new List<string>();
            dirs.Add(Deployment.InstallDir);
            try
            {
                System.Reflection.Assembly entry = System.Reflection.Assembly.GetEntryAssembly();
                if (entry != null && !string.IsNullOrEmpty(entry.Location))
                    dirs.Add(Path.GetDirectoryName(entry.Location));
            }
            catch
            {
            }
            dirs.AddRange(AppPaths.ClamAvCandidates());
            return dirs;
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
            AppSettings settings = null;
            try { settings = AppSettings.Load(); }
            catch { }
            string clamAvDir = settings == null ? null : settings.ClamAvDirectory;
            // ClamAV en una carpeta configurada fuera de las habituales: también protegido.
            Func<string, bool> isProtected = delegate (string image)
            {
                if (!string.IsNullOrEmpty(clamAvDir) && AppPaths.IsUnder(image, clamAvDir)) return true;
                return IsMicrosoftProtected(image);
            };
            Func<string, bool> isAllowed = delegate (string image)
            {
                string sha;
                if (AllowList.IsAllowed(image, out sha)) return true;
                return settings != null && settings.IsUserExcluded(image);
            };
            return StopForDetection(path, signature, new SystemProcessSource(), KillReal,
                isProtected, HasValidSignature, isAllowed);
        }

        public static KillReport StopForDetection(string path, string signature, IProcessSource source,
            Func<ProcessIdentity, KillOutcome> kill, Func<string, bool> isMicrosoftProtected,
            Func<string, bool> hasValidSignature, Func<string, bool> isAllowed)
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
            bool anySignedHeuristic = false;
            bool anyAllowed = false;
            foreach (ProcessIdentity p in targets)
            {
                if (p.Pid <= 4)
                {
                    report.Protected++;
                    anyProtected = true;
                    continue;
                }
                KillDecision decision = ProcessKillPolicy.Decide(p.Image, signature, isMicrosoftProtected, hasValidSignature, isAllowed);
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

        private static bool HasValidSignature(string image)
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
}
