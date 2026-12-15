using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace ClamGuard
{
    /// <summary>Resultado de revisar una entrada nueva del arranque.</summary>
    public enum StartupVerdict { Clean, Threat, Suspicious, Trusted, NotScanned }

    /// <summary>Novedad del arranque que el servicio deja para la interfaz.</summary>
    [DataContract]
    public sealed class StartupEvent
    {
        [DataMember(Order = 1)] public long Id;
        [DataMember(Order = 2)] public DateTime Utc;
        [DataMember(Order = 3)] public StartupLocation Location;
        [DataMember(Order = 4)] public string Name;
        [DataMember(Order = 5)] public string Command;
        [DataMember(Order = 6)] public string Target;
        [DataMember(Order = 7)] public string Source;
        [DataMember(Order = 8)] public string Scope;
        [DataMember(Order = 9)] public StartupVerdict Verdict;
        [DataMember(Order = 10)] public string Signature;
        [DataMember(Order = 11)] public bool Removed;
        [DataMember(Order = 12)] public string Note;
        /// <summary>DLL de un servicio de svchost.exe (para retirarlo con el mismo juicio), o null.</summary>
        [DataMember(Order = 13, EmitDefaultValue = false)] public string ServiceDll;

        /// <summary>La entrada del arranque de este evento (para retirarla desde la interfaz).</summary>
        public StartupEntry ToEntry()
        {
            StartupEntry e = new StartupEntry();
            e.Location = Location;
            e.Scope = Scope;
            e.Name = Name;
            e.Command = Command;
            e.Source = Source;
            e.ServiceDll = ServiceDll;
            return e;
        }
    }

    /// <summary>
    /// Lista de eventos del arranque en startup-events.json: escritura atómica, los
    /// últimos 200 y un candado compartido entre el servicio y la interfaz.
    /// </summary>
    public static class StartupEventStore
    {
        public const int MaxEvents = 200;
        private const string LockName = "startup-events";
        private static readonly object Sync = new object();

        public static string FilePath
        {
            get { return Path.Combine(AppPaths.DataDir, "startup-events.json"); }
        }

        /// <summary>Añade el evento: le asigna un Id mayor que todos los anteriores y lo guarda.</summary>
        public static void Append(StartupEvent e)
        {
            if (e == null) return;
            Update(delegate (List<StartupEvent> list)
            {
                long last = 0;
                foreach (StartupEvent x in list) if (x.Id > last) last = x.Id;
                // Basado también en el reloj: si el archivo se pierde, los Id siguen creciendo.
                long clock = DateTime.UtcNow.Ticks / TimeSpan.TicksPerMillisecond;
                e.Id = Math.Max(last + 1, clock);
                if (e.Utc == default(DateTime)) e.Utc = DateTime.UtcNow;
                list.Add(e);
                if (list.Count > MaxEvents) list.RemoveRange(0, list.Count - MaxEvents);
                return true;
            });
        }

        /// <summary>Eventos guardados, del más antiguo al más reciente. Vacío si no hay archivo o está dañado.</summary>
        public static IList<StartupEvent> Load()
        {
            lock (Sync) { return Read(); }
        }

        /// <summary>Marca un evento como retirado del inicio, con su nota.</summary>
        public static void MarkRemoved(long id, string note)
        {
            Update(delegate (List<StartupEvent> list)
            {
                foreach (StartupEvent x in list)
                {
                    if (x.Id != id) continue;
                    x.Removed = true;
                    if (note != null) x.Note = note;
                    return true;
                }
                return false;
            });
        }

        private static void Update(Func<List<StartupEvent>, bool> change)
        {
            lock (Sync)
            {
                DataLock fileLock = null;
                try
                {
                    try { fileLock = DataLock.Acquire(LockName, TimeSpan.FromSeconds(5)); }
                    catch (Exception ex) { AppLog.Warn("Eventos del arranque: candado no disponible: " + ex.Message); }
                    List<StartupEvent> list = Read();
                    if (change(list)) JsonStore.Save(FilePath, list);
                }
                finally
                {
                    if (fileLock != null) fileLock.Dispose();
                }
            }
        }

        private static List<StartupEvent> Read()
        {
            try
            {
                string path = FilePath;
                if (!File.Exists(path)) return new List<StartupEvent>();
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    DataContractJsonSerializer ser = new DataContractJsonSerializer(typeof(List<StartupEvent>));
                    List<StartupEvent> list = ser.ReadObject(fs) as List<StartupEvent>;
                    if (list == null) return new List<StartupEvent>();
                    list.RemoveAll(delegate (StartupEvent x) { return x == null; });
                    return list;
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Eventos del arranque: no se pudo leer la lista: " + ex.Message);
                return new List<StartupEvent>();
            }
        }
    }

    /// <summary>Confianza de un destino del arranque: firmado por Microsoft y dentro de Windows.</summary>
    public static class StartupTrust
    {
        public static bool IsTrustedMicrosoft(string path)
        {
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return IsMicrosoftUnder(path, new string[] { windir });
        }

        /// <summary>Firmado por Microsoft en %ProgramFiles%\Windows Defender o en %ProgramData%\Microsoft\Windows Defender\Platform.</summary>
        public static bool IsDefenderMicrosoft(string path)
        {
            List<string> roots = new List<string>();
            foreach (string pf in new string[] {
                Environment.GetEnvironmentVariable("ProgramW6432"),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) })
            {
                if (!string.IsNullOrEmpty(pf)) roots.Add(Path.Combine(pf, "Windows Defender"));
            }
            string data = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (!string.IsNullOrEmpty(data)) roots.Add(Path.Combine(data, @"Microsoft\Windows Defender\Platform"));
            return IsMicrosoftUnder(path, roots.ToArray());
        }

        private static bool IsMicrosoftUnder(string path, string[] roots)
        {
            try
            {
                if (string.IsNullOrEmpty(path)) return false;
                bool under = false;
                foreach (string root in roots) if (!string.IsNullOrEmpty(root) && AppPaths.IsUnder(path, root)) under = true;
                if (!under || !File.Exists(path)) return false;
                string signer = ValidSigner(path);
                return signer != null && signer.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>Firmante de un archivo con firma Authenticode válida (incrustada o de catálogo), o null.</summary>
        public static string ValidSigner(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
                string signer;
                if (Authenticode.VerifyWithCatalog(path, out signer) != 0) return null;
                return string.IsNullOrEmpty(signer) ? null : signer;
            }
            catch
            {
                return null;
            }
        }
    }

    /// <summary>
    /// Retira una entrada del arranque: borra el valor Run/RunOnce, el acceso directo o la
    /// tarea programada, o deshabilita el servicio (Start=4, nunca lo borra). No actúa sobre
    /// un destino firmado por Microsoft dentro de Windows salvo que use un lanzador.
    /// </summary>
    public static class StartupRemover
    {
        public const string ErrorMicrosoft = "No se quita: es un programa de Windows firmado por Microsoft.";
        public const string ErrorMicrosoftTask = "No se quita: es una tarea programada de Windows (\\Microsoft\\).";
        public const string ErrorInvalid = "La entrada del arranque no es válida.";
        public const string ErrorTask = "No se pudo borrar la tarea programada.";
        public const string ErrorOwnService = "No se deshabilita el servicio de ClamGuard.";

        /// <summary>Comprobación de confianza (sustituible en las pruebas).</summary>
        public static Func<string, bool> IsTrustedMicrosoft = StartupTrust.IsTrustedMicrosoft;

        /// <summary>Archivo de Windows Defender firmado por Microsoft (sustituible en las pruebas).</summary>
        public static Func<string, bool> IsProtectedMicrosoft = StartupTrust.IsDefenderMicrosoft;

        /// <summary>
        /// Retira la entrada (vía del motor: solo se llama tras una detección). Nunca toca
        /// una entrada cuyo archivo juzgado (el ejecutable, la carga útil de un lanzador o la
        /// ServiceDll) está firmado por Microsoft en Windows o en Windows Defender.
        /// </summary>
        public static bool Remove(StartupEntry entry, out string error)
        {
            return RemoveCore(entry, false, false, out error);
        }

        /// <summary>
        /// Retira la entrada a petición del usuario (botón «Quitar del inicio»). Además de lo
        /// de <see cref="Remove"/>, rechaza las tareas de \Microsoft\, salvo que el motor haya
        /// detectado su archivo (<paramref name="engineDetected"/>): el malware también se
        /// esconde ahí.
        /// </summary>
        public static bool RemoveByUser(StartupEntry entry, bool engineDetected, out string error)
        {
            return RemoveCore(entry, true, engineDetected, out error);
        }

        private static bool RemoveCore(StartupEntry entry, bool byUser, bool engineDetected, out string error)
        {
            error = null;
            try
            {
                if (entry == null || string.IsNullOrEmpty(entry.Source) || string.IsNullOrEmpty(entry.Name))
                {
                    error = ErrorInvalid;
                    return false;
                }
                // Con svchost se juzga la ServiceDll, no svchost.exe; con un lanzador, su carga
                // útil (rundll32 con una DLL de Windows tampoco se toca). Un lanzador sin archivo
                // (comando en línea) no tiene nada de Microsoft que proteger.
                LaunchTarget target = StartupCommand.ResolveEntry(entry, File.Exists);
                if (!string.IsNullOrEmpty(target.JudgedPath) && IsMicrosoftFile(target.JudgedPath))
                {
                    error = ErrorMicrosoft;
                    return false;
                }
                if (byUser && !engineDetected && entry.Location == StartupLocation.ScheduledTask && IsMicrosoftTask(entry))
                {
                    error = ErrorMicrosoftTask;
                    return false;
                }
                switch (entry.Location)
                {
                    case StartupLocation.RunKey:
                    case StartupLocation.RunOnceKey:
                        return RemoveRunValue(entry, out error);
                    case StartupLocation.StartupFolder:
                        return RemoveStartupFile(entry, out error);
                    case StartupLocation.ScheduledTask:
                        return RemoveTask(entry, out error);
                    case StartupLocation.Service:
                        return DisableService(entry, out error);
                }
                error = ErrorInvalid;
                return false;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static bool IsMicrosoftFile(string path)
        {
            Func<string, bool> trusted = IsTrustedMicrosoft ?? StartupTrust.IsTrustedMicrosoft;
            Func<string, bool> defender = IsProtectedMicrosoft ?? StartupTrust.IsDefenderMicrosoft;
            try
            {
                if (trusted(path) || defender(path)) return true;
            }
            catch
            {
            }
            return false;
        }

        /// <summary>Tarea de la carpeta \Microsoft\ del Programador de tareas.</summary>
        public static bool IsMicrosoftTask(StartupEntry entry)
        {
            string task = TaskPathOf(entry);
            return task != null && task.StartsWith("\\Microsoft\\", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Ruta de la tarea para schtasks («\Carpeta\Tarea»), sin el número de acción.</summary>
        public static string TaskPathOf(StartupEntry entry)
        {
            if (entry == null || string.IsNullOrEmpty(entry.Name)) return null;
            string name = entry.Name;
            int cut = name.IndexOf(StartupReadFailure.ActionSeparator);
            if (cut >= 0) name = name.Substring(0, cut);
            name = name.Trim().TrimStart('\\');
            if (name.Length == 0) return null;
            return "\\" + name;
        }

        private static bool SplitRegistryPath(string source, string scope, out RegistryKey baseKey, out string subPath)
        {
            baseKey = null;
            subPath = null;
            int slash = source.IndexOf('\\');
            if (slash <= 0) return false;
            string hive = source.Substring(0, slash).ToUpperInvariant();
            subPath = source.Substring(slash + 1).Trim('\\');
            RegistryView view = RegistryView.Default;
            RegistryHive which;
            switch (hive)
            {
                case "HKEY_LOCAL_MACHINE":
                case "HKLM":
                    which = RegistryHive.LocalMachine;
                    if (Environment.Is64BitOperatingSystem)
                        view = string.Equals(scope, "HKLM32", StringComparison.OrdinalIgnoreCase) ? RegistryView.Registry32 : RegistryView.Registry64;
                    break;
                case "HKEY_USERS":
                case "HKU":
                    which = RegistryHive.Users;
                    break;
                case "HKEY_CURRENT_USER":
                case "HKCU":
                    which = RegistryHive.CurrentUser;
                    break;
                default:
                    return false;
            }
            baseKey = RegistryKey.OpenBaseKey(which, view);
            return subPath.Length > 0;
        }

        private static bool RemoveRunValue(StartupEntry entry, out string error)
        {
            error = null;
            RegistryKey baseKey;
            string subPath;
            if (!SplitRegistryPath(entry.Source, entry.Scope, out baseKey, out subPath)
                || !(subPath.EndsWith("\\Run", StringComparison.OrdinalIgnoreCase)
                    || subPath.EndsWith("\\RunOnce", StringComparison.OrdinalIgnoreCase)))
            {
                if (baseKey != null) baseKey.Dispose();
                error = ErrorInvalid;
                return false;
            }
            using (baseKey)
            using (RegistryKey key = baseKey.OpenSubKey(subPath, true))
            {
                // La clave o el valor ya no están: la entrada ya no arranca.
                if (key == null) return true;
                key.DeleteValue(entry.Name, false);
            }
            AppLog.Info("Arranque: valor quitado: " + entry.Source + "\\" + entry.Name);
            return true;
        }

        private static bool RemoveStartupFile(StartupEntry entry, out string error)
        {
            error = null;
            string path = entry.Source;
            if (Directory.Exists(path))
            {
                error = ErrorInvalid;
                return false;
            }
            if (!File.Exists(path)) return true;
            FileAttributes attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReadOnly) != 0) File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
            File.Delete(path);
            AppLog.Info("Arranque: acceso directo quitado: " + path);
            return true;
        }

        private static bool RemoveTask(StartupEntry entry, out string error)
        {
            error = null;
            string task = TaskPathOf(entry);
            if (string.IsNullOrEmpty(task) || task.IndexOf('"') >= 0)
            {
                error = ErrorInvalid;
                return false;
            }
            ProcessResult result = Proc.Run("schtasks.exe", "/Delete /TN " + Cmd.Quote(task) + " /F", null, 60000, CancellationToken.None);
            if (result.ExitCode == 0 && !result.TimedOut)
            {
                AppLog.Info("Arranque: tarea programada borrada: " + task);
                return true;
            }
            // Ya no existe: la entrada ya no arranca.
            if (!string.IsNullOrEmpty(entry.Source) && !File.Exists(entry.Source)) return true;
            AppLog.Warn("Arranque: schtasks no pudo borrar " + task + " (código " + result.ExitCode + "): " + (result.Error ?? "").Trim());
            error = ErrorTask;
            return false;
        }

        private static bool DisableService(StartupEntry entry, out string error)
        {
            error = null;
            const string servicesPath = @"SYSTEM\CurrentControlSet\Services\";
            if (string.Equals(entry.Name, AppPaths.ServiceName, StringComparison.OrdinalIgnoreCase))
            {
                error = ErrorOwnService;
                return false;
            }
            RegistryKey baseKey;
            string subPath;
            if (!SplitRegistryPath(entry.Source, null, out baseKey, out subPath)
                || !subPath.StartsWith(servicesPath, StringComparison.OrdinalIgnoreCase)
                || subPath.Substring(servicesPath.Length).IndexOf('\\') >= 0)
            {
                if (baseKey != null) baseKey.Dispose();
                error = ErrorInvalid;
                return false;
            }
            using (baseKey)
            using (RegistryKey key = baseKey.OpenSubKey(subPath, true))
            {
                if (key == null) return true;
                // Se deshabilita, nunca se borra.
                key.SetValue("Start", 4, RegistryValueKind.DWord);
            }
            AppLog.Info("Arranque: servicio deshabilitado: " + entry.Name);
            return true;
        }
    }

    /// <summary>
    /// Vigilancia del arranque en el servicio: compara las entradas con las ya vistas y
    /// revisa las nuevas. Una amenaza detectada por el motor va a cuarentena y su entrada
    /// se retira; lo limpio y lo sospechoso solo se avisan. Nunca lanza excepciones.
    /// </summary>
    public sealed class StartupMonitor
    {
        public const int PollSeconds = 30;
        /// <summary>Sondeos con el motor sin responder antes de dar la entrada por no analizada.</summary>
        public const int MaxScanAttempts = 20;

        public const string NoteInUse = "Quitado del inicio; el archivo está en uso";
        public const string NoteQuarantineFailed = "Quitado del inicio; no se pudo poner en cuarentena";
        public const string NoteNotRemoved = "No se pudo quitar del inicio";
        public const string NoteNotScanned = "No analizado: el motor no respondió";
        public const string NoteMissing = "No analizado: el archivo no existe";
        public const string NoteTooBig = "No analizado: demasiado grande para analizar";
        /// <summary>Error del análisis cuando el archivo supera el tamaño máximo (no se reintenta).</summary>
        public const string ErrorTooBig = "El archivo supera el tamaño máximo de análisis.";
        public const string NoteAllowed = "Permitido por el usuario; no se ha quitado del inicio";
        public const string NoteSignedHeuristic = "Programa firmado con una detección heurística: no se ha puesto en cuarentena ni quitado del inicio";
        public const string NoteProtected = "Archivo de Microsoft: no se ha puesto en cuarentena ni quitado del inicio";
        /// <summary>Firmantes que se calculan por sondeo para las entradas ya vistas (para las actualizaciones).</summary>
        public const int SignersPerPoll = 20;

        private static readonly System.Text.RegularExpressions.Regex VersionRun =
            new System.Text.RegularExpressions.Regex(@"\d+(?:[._]\d+)+");

        private readonly IStartupSource _source;
        private readonly Func<string, ClamdScanResult> _scan;
        private readonly Func<string, bool> _isTrustedMicrosoft;
        private readonly Action<string, string> _quarantine;
        private readonly string _baselinePath;
        private readonly object _pollSync = new object();
        private readonly Dictionary<string, Pending> _pending = new Dictionary<string, Pending>(StringComparer.OrdinalIgnoreCase);
        private StartupBaseline _baseline;
        private string _savedFingerprint;
        private List<StartupEvent> _lastEvents = new List<StartupEvent>();
        private Func<string, bool> _fileExists;

        // Bucle del servicio.
        private readonly AutoResetEvent _kick = new AutoResetEvent(false);
        private readonly Dictionary<string, FileSystemWatcher> _watchers = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        private readonly object _watchSync = new object();
        private Thread _thread;
        private CancellationToken _token;

        /// <summary>Retira la entrada; por defecto <see cref="StartupRemover.Remove"/> (sustituible en las pruebas).</summary>
        public Func<StartupEntry, bool> RemoveEntry;

        /// <summary>Archivo permitido o excluido por el usuario: no se pone en cuarentena ni se retira. Opcional.</summary>
        public Func<string, bool> IsAllowed;

        /// <summary>
        /// Archivo de Microsoft protegido fuera de %WINDIR% (Windows Defender): nunca se aísla ni
        /// se retira. Por defecto <see cref="StartupTrust.IsDefenderMicrosoft"/>.
        /// </summary>
        public Func<string, bool> IsProtectedMicrosoft = StartupTrust.IsDefenderMicrosoft;

        /// <summary>Firmante con firma válida de un archivo, o null. Por defecto <see cref="StartupTrust.ValidSigner"/>.</summary>
        public Func<string, string> SignerOf = StartupTrust.ValidSigner;

        /// <summary>
        /// Amenaza con la que está en la cuarentena de ClamGuard un archivo (por su ruta original),
        /// o null. Por defecto <see cref="QuarantineStore.FindByOriginalPath"/>.
        /// </summary>
        public Func<string, string> QuarantinedThreat = DefaultQuarantinedThreat;

        private static string DefaultQuarantinedThreat(string path)
        {
            QuarantineEntry entry = QuarantineStore.FindByOriginalPath(path);
            if (entry == null) return null;
            return string.IsNullOrEmpty(entry.ThreatName) ? "Desconocida" : entry.ThreatName;
        }

        public StartupMonitor(IStartupSource source, Func<string, ClamdScanResult> scan, Func<string, bool> isTrustedMicrosoft,
            Action<string, string> quarantine, string baselinePath)
        {
            if (source == null) throw new ArgumentNullException("source");
            if (scan == null) throw new ArgumentNullException("scan");
            _source = source;
            _scan = scan;
            _isTrustedMicrosoft = isTrustedMicrosoft;
            _quarantine = quarantine;
            _baselinePath = baselinePath;
            RemoveEntry = DefaultRemove;
        }

        /// <summary>Comprobación de existencia al resolver comandos (sustituible en las pruebas).</summary>
        public Func<string, bool> FileExists
        {
            get { return _fileExists ?? File.Exists; }
            set { _fileExists = value; }
        }

        /// <summary>Eventos generados en el último sondeo.</summary>
        public IList<StartupEvent> LastEvents
        {
            get { lock (_pollSync) { return new List<StartupEvent>(_lastEvents); } }
        }

        private static bool DefaultRemove(StartupEntry entry)
        {
            string error;
            bool ok = StartupRemover.Remove(entry, out error);
            if (!ok) AppLog.Warn("Arranque: no se pudo quitar " + (entry == null ? "" : entry.Name) + ": " + error);
            return ok;
        }

        /// <summary>Monitor real del servicio: entradas del sistema, clamd y la política de amenazas.</summary>
        public static StartupMonitor CreateDefault(Func<AppSettings> settings)
        {
            Func<AppSettings> current = delegate { return (settings == null ? null : settings()) ?? AppSettings.Load(); };
            StartupMonitor monitor = new StartupMonitor(
                new SystemStartupSource(),
                delegate (string path) { return ScanWithClamd(current(), path); },
                StartupTrust.IsTrustedMicrosoft,
                delegate (string path, string signature) { QuarantineWithPolicy(current(), path, signature); },
                Path.Combine(AppPaths.DataDir, "startup-baseline.json"));
            monitor.IsAllowed = delegate (string path)
            {
                string hash;
                return current().IsUserExcluded(path) || AllowList.IsAllowed(path, out hash);
            };
            return monitor;
        }

        private static ClamdScanResult ScanWithClamd(AppSettings settings, string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return ClamdScanResult.ErrorResult("El archivo no existe.");
            long maxBytes = (long)Math.Max(1, settings.MaxScanFileSizeMB) * 1024 * 1024;
            if (new FileInfo(path).Length > maxBytes) return ClamdScanResult.ErrorResult(ErrorTooBig);
            return ClamAv.ScanStream(path, settings.ClamdPort, 180000);
        }

        private const int SharingViolation = unchecked((int)0x80070020);
        private const int LockViolation = unchecked((int)0x80070021);

        /// <summary>
        /// Cuarentena (o borrado) según la política. Si falla y el archivo sigue ahí, lanza
        /// IOException con HResult de violación de uso compartido si está en uso, o
        /// InvalidOperationException si no.
        /// </summary>
        private static void QuarantineWithPolicy(AppSettings settings, string path, string signature)
        {
            string failure = null;
            ThreatActions.Apply(settings, path, signature, delegate (LogLevel level, string message)
            {
                AppLog.Write(level, message);
                if (level == LogLevel.Error) failure = message;
            });
            if (failure == null || !File.Exists(path)) return;
            if (IsFileInUse(path)) throw new IOException(failure, SharingViolation);
            throw new InvalidOperationException(failure);
        }

        /// <summary>El archivo no se puede abrir para escribir por una violación de uso compartido o de bloqueo.</summary>
        private static bool IsFileInUse(string path)
        {
            try
            {
                using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete)) { }
                return false;
            }
            catch (IOException ex)
            {
                return ex.HResult == SharingViolation || ex.HResult == LockViolation;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>Hay en la cadena una IOException de violación de uso compartido (0x80070020) o de bloqueo (0x80070021).</summary>
        public static bool IsSharingViolation(Exception ex)
        {
            for (Exception e = ex; e != null; e = e.InnerException)
            {
                IOException io = e as IOException;
                if (io != null && (io.HResult == SharingViolation || io.HResult == LockViolation)) return true;
            }
            return false;
        }

        // --- Sondeo --------------------------------------------------------------------------

        public void Poll()
        {
            try
            {
                lock (_pollSync)
                {
                    _lastEvents = new List<StartupEvent>();
                    PollCore();
                }
            }
            catch (Exception ex)
            {
                AppLog.Error("Arranque: error en la vigilancia: " + ex.Message);
            }
        }

        private void PollCore()
        {
            IList<StartupEntry> entries = _source.Read() ?? new List<StartupEntry>();
            IList<string> scopes = null;
            IList<StartupReadFailure> failures = null;
            SystemStartupSource system = _source as SystemStartupSource;
            if (system != null)
            {
                scopes = system.LastScopes;
                failures = system.LastFailures;
            }

            if (_baseline == null)
            {
                _baseline = string.IsNullOrEmpty(_baselinePath) ? new StartupBaseline() : StartupBaseline.Load(_baselinePath);
            }
            _baseline.FileExists = FileExists;
            bool first;
            IList<StartupEntry> changed = _baseline.Diff(entries, scopes, failures, out first);
            if (_baseline.LastNewScopes.Count > 0)
                AppLog.Info("Arranque: incorporado sin avisar (usuario o perfil nuevo): " + string.Join(", ", new List<string>(_baseline.LastNewScopes).ToArray()));
            else if (first)
                AppLog.Info("Arranque: entradas incorporadas sin avisar (foto inicial: " + entries.Count + ").");

            // Reintentos pendientes de las que siguen en el arranque; las nuevas las sustituyen.
            HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (StartupEntry e in entries) if (e != null) present.Add(PendingKey(e));
            List<string> gone = new List<string>();
            foreach (string k in _pending.Keys) if (!present.Contains(k)) gone.Add(k);
            foreach (string k in gone) _pending.Remove(k);

            List<Pending> work = new List<Pending>(_pending.Values);
            foreach (StartupEntry e in changed)
            {
                if (e == null) continue;
                string key = PendingKey(e);
                if (_pending.ContainsKey(key)) continue;
                Pending p = new Pending();
                p.Entry = e;
                p.Previous = _baseline.PreviousOf(e);
                work.Add(p);
            }

            foreach (Pending p in work)
            {
                try
                {
                    if (Review(p)) _pending.Remove(PendingKey(p.Entry));
                    else _pending[PendingKey(p.Entry)] = p;
                }
                catch (Exception ex)
                {
                    _pending.Remove(PendingKey(p.Entry));
                    AppLog.Error("Arranque: no se pudo revisar " + p.Entry.Name + ": " + ex.Message);
                }
            }

            FillSigners();
            SaveBaselineIfChanged();
        }

        /// <summary>
        /// Calcula poco a poco el firmante de las entradas ya vistas, para reconocer después una
        /// actualización aunque el archivo anterior ya no exista.
        /// </summary>
        private void FillSigners()
        {
            int done = 0;
            foreach (StartupBaseline.Record r in _baseline.Entries)
            {
                if (done >= SignersPerPoll) break;
                if (r == null || r.Signer != null) continue;
                string path = r.JudgedPath;
                done++;
                r.Signer = string.IsNullOrEmpty(path) || !SafeExists(path) ? "" : (SafeSigner(path) ?? "");
            }
        }

        private string SafeSigner(string path)
        {
            if (SignerOf == null || string.IsNullOrEmpty(path)) return null;
            try
            {
                string signer = SignerOf(path);
                return string.IsNullOrEmpty(signer) ? null : signer;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>Ruta sin los trozos de versión (1.2.3, app-4.5.6, 120.0.6099.71), en minúsculas.</summary>
        public static string WithoutVersions(string path)
        {
            if (path == null) return null;
            return VersionRun.Replace(path.ToLowerInvariant(), "#");
        }

        /// <summary>
        /// Actualización de confianza: la entrada ya existía, el destino solo cambia en los
        /// trozos de versión y el archivo nuevo y el anterior tienen firma válida del mismo editor.
        /// </summary>
        private bool IsTrustedUpdate(Pending p, string target)
        {
            StartupBaseline.Record prev = p.Previous;
            if (prev == null || string.IsNullOrEmpty(prev.Target) || string.IsNullOrEmpty(target)) return false;
            StartupBaseline.Record now = _baseline.RecordOf(p.Entry);
            string nowTarget = now == null ? null : now.Target;
            if (string.IsNullOrEmpty(nowTarget) || nowTarget == prev.Target) return false;
            if (WithoutVersions(nowTarget) != WithoutVersions(prev.Target)) return false;

            string newSigner = SafeSigner(target);
            if (newSigner == null) return false;
            if (now != null) now.Signer = newSigner;
            string oldPath = prev.JudgedPath;
            string oldSigner = !string.IsNullOrEmpty(oldPath) && SafeExists(oldPath) ? SafeSigner(oldPath) : prev.Signer;
            return !string.IsNullOrEmpty(oldSigner) && string.Equals(oldSigner, newSigner, StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Revisa una entrada. Devuelve false si hay que reintentarla (motor sin responder).</summary>
        private bool Review(Pending p)
        {
            StartupEntry entry = p.Entry;
            LaunchTarget launch = StartupCommand.ResolveEntry(entry, FileExists);

            if (launch.IsLauncher && launch.InlineOnly)
            {
                AppLog.Warn("Comando sospechoso en el inicio de Windows: " + entry.Name + " -> " + entry.Command);
                Emit(entry, launch.Executable, StartupVerdict.Suspicious, null, false, null);
                return true;
            }

            string target = launch.JudgedPath;
            if (string.IsNullOrEmpty(target))
            {
                Emit(entry, null, StartupVerdict.NotScanned, null, false, NoteMissing);
                return true;
            }

            // Ni lanzador ni svchost: el ejecutable firmado por Microsoft en Windows es de confianza.
            // Con svchost se juzga su ServiceDll.
            if (!launch.IsLauncher && IsTrusted(target))
            {
                AppLog.Info("Arranque: entrada nueva de Windows (firmada por Microsoft): " + entry.Name + " -> " + target);
                return true;
            }

            // Actualización de un programa (misma entrada, otra versión, mismo editor): no se avisa,
            // pero se analiza igualmente.
            if (!p.UpdateChecked)
            {
                p.UpdateChecked = true;
                p.TrustedUpdate = IsTrustedUpdate(p, target);
            }

            ClamdScanResult scan = null;
            try { scan = _scan(target); }
            catch (Exception ex) { scan = ClamdScanResult.ErrorResult(ex.Message); }

            if (scan != null && scan.Infected && !FileMonitor.IsLimitsExceeded(scan.Signature))
            {
                HandleThreat(entry, target, scan.Signature);
                return true;
            }
            // Supera los límites del motor o el tamaño máximo: no se ha analizado (no es «limpio»).
            if (scan != null && ((scan.Infected && FileMonitor.IsLimitsExceeded(scan.Signature)) ||
                (!scan.Clean && !scan.Infected && string.Equals(scan.Error, ErrorTooBig, StringComparison.Ordinal))))
            {
                AppLog.Info("Arranque: " + entry.Name + " se ha añadido al inicio de Windows; demasiado grande para analizar: " + target);
                if (p.TrustedUpdate) return true;
                Emit(entry, target, StartupVerdict.NotScanned, null, false, NoteTooBig);
                return true;
            }
            if (scan != null && (scan.Clean || scan.Infected))
            {
                RememberSigner(entry, target);
                if (p.TrustedUpdate)
                {
                    AppLog.Info("Arranque: actualización de " + entry.Name + " (mismo editor): " + target);
                    return true;
                }
                AppLog.Info("Arranque: " + entry.Name + " se ha añadido al inicio de Windows: " + target);
                Emit(entry, target, StartupVerdict.Clean, null, false, null);
                return true;
            }

            // El motor no respondió: se reintenta en los siguientes sondeos.
            p.Attempts++;
            bool missing = !SafeExists(target);
            if (missing)
            {
                // El residente ya lo detectó y lo puso en cuarentena (malware que se deja en
                // AppData y luego se añade al inicio): es una detección del motor, así que la
                // entrada, que ya no sirve más que para volver a intentarlo, se retira.
                string quarantined = SafeQuarantinedThreat(target);
                if (quarantined != null)
                {
                    HandleQuarantined(entry, target, quarantined);
                    return true;
                }
            }
            if (missing || p.Attempts >= MaxScanAttempts)
            {
                AppLog.Warn("Arranque: no se pudo analizar " + target + ": " + (scan == null ? "" : scan.Error));
                if (p.TrustedUpdate) return true;
                Emit(entry, target, StartupVerdict.NotScanned, null, false, missing ? NoteMissing : NoteNotScanned);
                return true;
            }
            return false;
        }

        private string SafeQuarantinedThreat(string target)
        {
            if (QuarantinedThreat == null || string.IsNullOrEmpty(target)) return null;
            try
            {
                string threat = QuarantinedThreat(target);
                return string.IsNullOrEmpty(threat) ? null : threat;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque: no se pudo consultar la cuarentena: " + ex.Message);
                return null;
            }
        }

        /// <summary>El archivo de la entrada ya está en cuarentena: amenaza, y la entrada se retira.</summary>
        private void HandleQuarantined(StartupEntry entry, string target, string signature)
        {
            AppLog.Threat("AMENAZA en el inicio de Windows (ya en cuarentena): " + entry.Name + " -> " + target + "  [" + signature + "]");
            bool removed = false;
            try
            {
                Func<StartupEntry, bool> remove = RemoveEntry ?? DefaultRemove;
                removed = remove(entry);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque: no se pudo quitar " + entry.Name + " del inicio: " + Innermost(ex).Message);
            }
            Emit(entry, target, StartupVerdict.Threat, signature, removed, removed ? null : NoteNotRemoved);
        }

        /// <summary>Guarda el firmante del destino revisado en la línea base (para futuras actualizaciones).</summary>
        private void RememberSigner(StartupEntry entry, string target)
        {
            StartupBaseline.Record r = _baseline.RecordOf(entry);
            if (r == null || r.Signer != null) return;
            r.Signer = SafeSigner(target) ?? "";
        }

        /// <summary>Archivo de Microsoft que nunca se toca: firmado por Microsoft en %WINDIR% o en Windows Defender.</summary>
        private bool IsProtected(string target)
        {
            if (IsTrusted(target)) return true;
            if (IsProtectedMicrosoft == null) return false;
            try { return IsProtectedMicrosoft(target); }
            catch { return false; }
        }

        private void HandleThreat(StartupEntry entry, string target, string signature)
        {
            AppLog.Threat("AMENAZA en el inicio de Windows: " + entry.Name + " -> " + target + "  [" + signature + "]");

            bool allowed = false;
            try { allowed = IsAllowed != null && IsAllowed(target); }
            catch (Exception ex) { AppLog.Warn("Arranque: lista de permitidos: " + ex.Message); }
            if (allowed)
            {
                AppLog.Info("Arranque: archivo permitido por el usuario; no se quita del inicio: " + target);
                Emit(entry, target, StartupVerdict.Threat, signature, false, NoteAllowed);
                return;
            }

            // Un archivo de Microsoft en Windows o en Windows Defender (también la carga útil de un
            // lanzador, rundll32 shell32.dll,...) es casi seguro un falso positivo: no se toca nada.
            if (IsProtected(target))
            {
                AppLog.Warn("Arranque: archivo firmado por Microsoft; no se pone en cuarentena ni se quita del inicio: " + target);
                Emit(entry, target, StartupVerdict.Threat, signature, false, NoteProtected);
                return;
            }

            if (ThreatActions.IsSignedHeuristic(target, signature))
            {
                AppLog.Warn("Arranque: detección heurística en un programa firmado; no se pone en cuarentena ni se quita del inicio: " + target);
                Emit(entry, target, StartupVerdict.Threat, signature, false, NoteSignedHeuristic);
                return;
            }

            bool inUse = false, quarantineFailed = false;
            if (_quarantine != null)
            {
                try { _quarantine(target, signature); }
                catch (Exception ex)
                {
                    if (IsSharingViolation(ex)) inUse = true;
                    else quarantineFailed = true;
                    AppLog.Warn("Arranque: no se pudo poner en cuarentena " + target + ": " + Innermost(ex).Message);
                }
            }

            bool removed = false;
            try
            {
                Func<StartupEntry, bool> remove = RemoveEntry ?? DefaultRemove;
                removed = remove(entry);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque: no se pudo quitar " + entry.Name + " del inicio: " + Innermost(ex).Message);
            }

            string note = null;
            if (!removed) note = NoteNotRemoved;
            else if (inUse) note = NoteInUse;
            else if (quarantineFailed) note = NoteQuarantineFailed;
            Emit(entry, target, StartupVerdict.Threat, signature, removed, note);
        }

        private bool IsTrusted(string target)
        {
            if (_isTrustedMicrosoft == null) return false;
            try { return _isTrustedMicrosoft(target); }
            catch { return false; }
        }

        private bool SafeExists(string path)
        {
            try { return FileExists(path); }
            catch { return false; }
        }

        private static Exception Innermost(Exception ex)
        {
            while (ex.InnerException != null) ex = ex.InnerException;
            return ex;
        }

        private void Emit(StartupEntry entry, string target, StartupVerdict verdict, string signature, bool removed, string note)
        {
            StartupEvent e = new StartupEvent();
            e.Utc = DateTime.UtcNow;
            e.Location = entry.Location;
            e.Name = entry.Name;
            e.Command = entry.Command;
            e.Target = target;
            e.Source = entry.Source;
            e.Scope = entry.Scope;
            e.Verdict = verdict;
            e.Signature = signature;
            e.Removed = removed;
            e.Note = note;
            e.ServiceDll = entry.ServiceDll;
            StartupEventStore.Append(e);
            _lastEvents.Add(e);
        }

        private static string PendingKey(StartupEntry e)
        {
            return ((int)e.Location).ToString() + "|" + (e.Scope ?? "") + "|" + (e.Name ?? "") + "|" + (e.Command ?? "");
        }

        /// <summary>Guarda la línea base solo si cambió (cada 30 s no hace falta reescribirla).</summary>
        private void SaveBaselineIfChanged()
        {
            if (string.IsNullOrEmpty(_baselinePath)) return;
            StringBuilder sb = new StringBuilder();
            foreach (string s in _baseline.Scopes) sb.Append(s).Append('\n');
            sb.Append('\u0001');
            foreach (StartupBaseline.Record r in _baseline.Entries) sb.Append(r.Key).Append('\t').Append(r.Target).Append('\t').Append(r.Signer ?? "\u0002").Append('\n');
            sb.Append('\u0001');
            foreach (StartupReadFailure u in _baseline.Unread)
                sb.Append((int)u.Location).Append('\t').Append(u.Scope).Append('\t').Append(u.Name).Append('\n');
            string fingerprint = sb.ToString();
            if (fingerprint == _savedFingerprint && File.Exists(_baselinePath)) return;
            _baseline.Save(_baselinePath);
            _savedFingerprint = fingerprint;
        }

        private sealed class Pending
        {
            public StartupEntry Entry;
            public int Attempts;
            /// <summary>Registro anterior de la entrada (otro destino), o null si es nueva.</summary>
            public StartupBaseline.Record Previous;
            public bool UpdateChecked;
            public bool TrustedUpdate;
        }

        // --- Bucle del servicio -----------------------------------------------------------

        /// <summary>Arranca el sondeo cada 30 s y los vigilantes de las carpetas de Inicio y Tasks.</summary>
        public void Start(CancellationToken token)
        {
            if (_thread != null) return;
            _token = token;
            _thread = new Thread(Loop);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard arranque";
            _thread.Priority = ThreadPriority.BelowNormal;
            _thread.Start();
        }

        public void Stop()
        {
            try
            {
                _kick.Set();
                if (_thread != null) _thread.Join(TimeSpan.FromSeconds(10));
            }
            catch (Exception ex)
            {
                AppLog.Warn("Arranque: al detener la vigilancia: " + ex.Message);
            }
            finally
            {
                DisposeWatchers();
                _thread = null;
            }
        }

        private void Loop()
        {
            int cycles = 0;
            AppLog.Info("Vigilancia del arranque en marcha.");
            while (!_token.IsCancellationRequested)
            {
                try
                {
                    if (cycles++ % 10 == 0) RefreshWatchers();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Arranque: vigilantes de carpetas: " + ex.Message);
                }
                Poll();
                DateTime lastPoll = DateTime.UtcNow;

                int which = WaitHandle.WaitAny(new WaitHandle[] { _token.WaitHandle, _kick }, TimeSpan.FromSeconds(PollSeconds));
                if (which == 0 || _token.IsCancellationRequested) break;
                if (which == 1)
                {
                    // Un cambio en las carpetas adelanta el sondeo: se espera a que termine de
                    // escribirse y, como mucho, un sondeo cada 10 s aunque haya cambios seguidos.
                    TimeSpan wait = TimeSpan.FromSeconds(10) - (DateTime.UtcNow - lastPoll);
                    if (wait < TimeSpan.FromSeconds(3)) wait = TimeSpan.FromSeconds(3);
                    if (_token.WaitHandle.WaitOne(wait)) break;
                    _kick.Reset();
                }
            }
            AppLog.Info("Vigilancia del arranque detenida.");
        }

        /// <summary>Carpetas de Inicio (común y de cada perfil) y System32\Tasks.</summary>
        public static IList<string> WatchFolders()
        {
            List<string> folders = new List<string>();
            try { folders.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)); }
            catch { }
            try
            {
                using (RegistryKey profiles = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"))
                {
                    if (profiles != null)
                    {
                        foreach (string sid in profiles.GetSubKeyNames())
                        {
                            if (!SystemStartupSource.IsRealUserSid(sid)) continue;
                            using (RegistryKey p = profiles.OpenSubKey(sid))
                            {
                                string profile = p == null ? null : p.GetValue("ProfileImagePath") as string;
                                if (string.IsNullOrEmpty(profile)) continue;
                                folders.Add(Path.Combine(Environment.ExpandEnvironmentVariables(profile),
                                    @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
                            }
                        }
                    }
                }
            }
            catch { }
            try { folders.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"System32\Tasks")); }
            catch { }
            folders.RemoveAll(delegate (string f) { return string.IsNullOrEmpty(f); });
            return folders;
        }

        private void RefreshWatchers()
        {
            IList<string> wanted = WatchFolders();
            lock (_watchSync)
            {
                HashSet<string> keep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string folder in wanted)
                {
                    if (!Directory.Exists(folder)) continue;
                    keep.Add(folder);
                    if (_watchers.ContainsKey(folder)) continue;
                    try
                    {
                        bool tasks = folder.EndsWith(@"\Tasks", StringComparison.OrdinalIgnoreCase);
                        FileSystemWatcher w = new FileSystemWatcher(folder);
                        w.IncludeSubdirectories = tasks;
                        w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite;
                        w.InternalBufferSize = 64 * 1024;
                        FileSystemEventHandler changed = delegate { _kick.Set(); };
                        w.Created += changed;
                        w.Changed += changed;
                        w.Deleted += changed;
                        w.Renamed += delegate { _kick.Set(); };
                        string watched = folder;
                        w.Error += delegate { DropWatcher(watched); _kick.Set(); };
                        w.EnableRaisingEvents = true;
                        _watchers[folder] = w;
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Arranque: no se puede vigilar " + folder + ": " + ex.Message);
                    }
                }
                List<string> stale = new List<string>();
                foreach (string folder in _watchers.Keys) if (!keep.Contains(folder)) stale.Add(folder);
                foreach (string folder in stale) DropWatcherLocked(folder);
            }
        }

        // Un vigilante con error (desbordamiento, carpeta borrada) se suelta; se recrea en la siguiente revisión.
        private void DropWatcher(string folder)
        {
            lock (_watchSync) { DropWatcherLocked(folder); }
        }

        private void DropWatcherLocked(string folder)
        {
            FileSystemWatcher w;
            if (!_watchers.TryGetValue(folder, out w)) return;
            _watchers.Remove(folder);
            try
            {
                w.EnableRaisingEvents = false;
                w.Dispose();
            }
            catch { }
        }

        private void DisposeWatchers()
        {
            lock (_watchSync)
            {
                foreach (string folder in new List<string>(_watchers.Keys)) DropWatcherLocked(folder);
            }
        }
    }
}
