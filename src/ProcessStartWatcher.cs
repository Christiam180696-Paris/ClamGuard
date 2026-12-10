using System;
using System.Collections.Generic;
using System.IO;
using System.Management;
using System.Threading;

namespace ClamGuard
{
    /// <summary>Origen de los arranques de procesos (el real por WMI o uno de prueba).</summary>
    public interface IProcessStartSource
    {
        /// <summary>Un proceso nuevo: su PID y su línea de comandos (puede ser null).</summary>
        event Action<int, string> Started;
        /// <summary>Se suscribe; lanza si no puede.</summary>
        void Start();
        void Stop();
    }

    /// <summary>Origen que avisa si su suscripción se cae después de arrancar.</summary>
    public interface IProcessStartSourceFault
    {
        event Action<string> Faulted;
    }

    /// <summary>
    /// Analiza los programas al arrancar. Por cada proceso nuevo juzga su ejecutable o, si es
    /// un lanzador de Microsoft (powershell, cmd, wscript...), la carga útil de su línea de
    /// comandos. Antes de analizar se salta lo firmado por Microsoft bajo %WINDIR% (con
    /// caché), lo ya analizado sin cambios (ruta, tamaño y fecha; hasta 5000 entradas que se
    /// vacían al cambiar las firmas) y lo permitido o excluido. El análisis va en un hilo
    /// propio, sin esperar a la cola del residente. Nunca lanza hacia la fuente.
    /// </summary>
    public sealed class ProcessStartWatcher
    {
        public const int MaxCacheEntries = 5000;
        private const int MaxQueue = 2000;

        /// <summary>Descripción del interruptor de Ajustes (también para pruebas).</summary>
        public const string SettingDescription =
            "Analiza cada programa (o el script que ejecuta) al abrirse. Se salta lo firmado por Microsoft y lo ya analizado sin cambios. Requiere el análisis en tiempo real.";
        /// <summary>Evento del registro cuando se detiene un programa malicioso.</summary>
        public const string StoppedEventPrefix = "Programa malicioso detenido: ";
        /// <summary>Evento del registro cuando no se ha cortado ningún proceso.</summary>
        public const string DetectedEventPrefix = "Programa malicioso detectado al arrancar: ";

        private readonly IProcessStartSource _source;
        private readonly Func<int, string> _imageOf;
        private readonly Func<string, ClamdScanResult> _scan;
        private readonly Func<string, bool> _isTrustedMicrosoft;
        private readonly Func<string, bool> _isAllowed;
        private readonly Action<string, string> _onThreat;
        private readonly Func<DateTime> _clock;

        private readonly object _sync = new object();
        private readonly Dictionary<string, bool> _clean = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, bool> _trust = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

        private readonly object _queueSync = new object();
        private readonly Queue<KeyValuePair<ProcessIdentity, string>> _queue = new Queue<KeyValuePair<ProcessIdentity, string>>();
        private int _busy;
        private DateTime _queueFullWarnedUtc = DateTime.MinValue;

        private ManualResetEvent _stopEvent;
        private AutoResetEvent _faultEvent;
        // Serializa Start/Stop de la fuente: una suscripción que termina de arrancar después
        // de un Stop la para quien la arrancó (nunca quedan dos ni una huérfana).
        private readonly object _sourceSync = new object();
        // Cada Start/Stop cambia la generación: los hilos de una anterior se retiran solos.
        private int _generation;
        private Thread _worker;
        private Thread _supervisor;
        private volatile bool _running;
        private string _faultMessage;

        /// <summary>
        /// «longitud|fecha» del archivo, o null si no existe (sustituible en las pruebas).
        /// </summary>
        public Func<string, string> StampOf = RealStamp;
        /// <summary>Espera entre reintentos; true si hay que parar (sustituible en las pruebas).</summary>
        public Func<TimeSpan, bool> Delay;
        /// <summary>Registro (sustituible en las pruebas).</summary>
        public Action<LogLevel, string> Log = AppLog.Write;
        /// <summary>
        /// PID, imagen y hora de inicio del proceso (para cortar un lanzador con el PID
        /// verificado). Null: se usa la imagen del constructor sin hora de inicio.
        /// </summary>
        public Func<int, ProcessIdentity> IdentityOf;
        /// <summary>
        /// Amenaza en la carga útil de un lanzador: ruta, firma y el proceso lanzador. Null: se
        /// usa el onThreat del constructor (sin corte del lanzador).
        /// </summary>
        public Action<string, string, ProcessIdentity> OnLauncherThreat;

        public ProcessStartWatcher(IProcessStartSource source, Func<int, string> imageOf,
            Func<string, ClamdScanResult> scan, Func<string, bool> isTrustedMicrosoft,
            Func<string, bool> isAllowed, Action<string, string> onThreat, Func<DateTime> clock)
        {
            _source = source;
            _imageOf = imageOf;
            _scan = scan;
            _isTrustedMicrosoft = isTrustedMicrosoft;
            _isAllowed = isAllowed;
            _onThreat = onThreat;
            _clock = clock ?? delegate { return DateTime.UtcNow; };
            if (_source != null) _source.Started += OnStarted;
            IProcessStartSourceFault faulting = _source as IProcessStartSourceFault;
            if (faulting != null) faulting.Faulted += OnFaulted;
        }

        /// <summary>
        /// El de verdad: WMI, imagen por PID (QueryFullProcessImageName), análisis propio con
        /// clamd (respeta el tamaño máximo), confianza de Microsoft bajo %WINDIR%, exclusiones
        /// y lista de permitidos del usuario. Ante una amenaza, ThreatActions.Apply (corta el
        /// lanzador si lo hay y los procesos del archivo, luego cuarentena o borrado) y el
        /// evento «Programa malicioso detenido» solo si se cortó algo.
        /// </summary>
        public static ProcessStartWatcher CreateDefault(Func<AppSettings> settings)
        {
            Func<AppSettings> current = delegate
            {
                AppSettings s = settings == null ? null : settings();
                return s ?? AppSettings.Load();
            };
            Func<int, string> imageOf = delegate (int pid)
            {
                ProcessIdentity id = CulpritFinder.Identify(pid);
                return id == null ? null : id.Image;
            };
            Func<string, ClamdScanResult> scan = delegate (string path)
            {
                AppSettings s = current();
                try
                {
                    long maxBytes = (long)Math.Max(1, s.MaxScanFileSizeMB) * 1024 * 1024;
                    FileInfo fi = new FileInfo(path);
                    if (fi.Exists && fi.Length > maxBytes) return ClamdScanResult.ErrorResult("omitido por tamaño");
                }
                catch
                {
                }
                return ClamAv.ScanStream(path, s.ClamdPort, ScanTimeoutMs);
            };
            Func<string, bool> isAllowed = delegate (string path)
            {
                AppSettings s = current();
                if (s != null && s.IsUserExcluded(path)) return true;
                string sha;
                return AllowList.IsAllowed(path, out sha);
            };
            Action<string, string> onThreat = delegate (string path, string signature)
            {
                ThreatApplyResult result = ThreatActions.Apply(current(), path, signature, AppLog.Write,
                    ThreatActions.NoteProcessStart, null);
                LogThreatEvent(path, result);
            };
            ProcessStartWatcher watcher = new ProcessStartWatcher(new WmiProcessStartSource(), imageOf, scan,
                StartupTrust.IsTrustedMicrosoft, isAllowed, onThreat, delegate { return DateTime.UtcNow; });
            watcher.IdentityOf = CulpritFinder.Identify;
            // Lanzador con carga útil maliciosa: primero se corta ese PID (imagen y hora de
            // inicio verificadas), luego la carga útil va a cuarentena o se borra.
            watcher.OnLauncherThreat = delegate (string path, string signature, ProcessIdentity launcher)
            {
                ThreatApplyResult result = ThreatActions.Apply(current(), path, signature, AppLog.Write,
                    ThreatActions.NoteProcessStart, delegate { return ProcessTerminator.StopLauncher(launcher, path, signature); });
                LogThreatEvent(path, result);
            };
            return watcher;
        }

        /// <summary>
        /// Evento del registro tras actuar: «detenido» solo si se cortó algún proceso.
        /// </summary>
        public static string ThreatEventText(string path, ThreatApplyResult result)
        {
            return (result != null && result.Stopped > 0 ? StoppedEventPrefix : DetectedEventPrefix) + path;
        }

        private static void LogThreatEvent(string path, ThreatApplyResult result)
        {
            // Excluido o permitido: Apply ya lo anotó; no es un evento de amenaza.
            if (result == null || !result.Acted) return;
            AppLog.Write(result.Stopped > 0 ? LogLevel.Threat : LogLevel.Warn, ThreatEventText(path, result));
        }

        /// <summary>Tiempo máximo de un análisis al arrancar.</summary>
        public const int ScanTimeoutMs = 60000;

        /// <summary>Ejecutables limpios en la caché.</summary>
        public int CacheCount
        {
            get { lock (_sync) { return _clean.Count; } }
        }

        public bool IsRunning
        {
            get { return _running; }
        }

        /// <summary>Vacía la caché de limpios (las firmas han cambiado).</summary>
        public void InvalidateCache()
        {
            lock (_sync) { _clean.Clear(); }
        }

        /// <summary>Espera de los reintentos tras <paramref name="failures"/> fallos previos: 30 s, 2 min y 10 min.</summary>
        public static TimeSpan RetryDelay(int failures)
        {
            if (failures <= 0) return TimeSpan.FromSeconds(30);
            if (failures == 1) return TimeSpan.FromMinutes(2);
            return TimeSpan.FromMinutes(10);
        }

        /// <summary>Marca de la base de firmas (fecha y tamaño de sus archivos); cambia al actualizarse.</summary>
        public static long DatabaseStamp(string dir)
        {
            long stamp = 0;
            try
            {
                foreach (FileInfo fi in new DirectoryInfo(dir).GetFiles())
                    stamp = unchecked(stamp * 31 + fi.LastWriteTimeUtc.Ticks + fi.Length);
            }
            catch
            {
            }
            return stamp;
        }

        // --- Juicio de un arranque (síncrono) ---------------------------------------------

        /// <summary>Juzga un arranque ya: imagen por PID, filtros y análisis. Nunca lanza.</summary>
        public void Handle(int pid, string commandLine)
        {
            ProcessIdentity process;
            try { process = IdentityFor(pid); }
            catch { return; }
            HandleProcess(process, commandLine);
        }

        // PID, imagen y hora de inicio; null si el proceso ya terminó.
        private ProcessIdentity IdentityFor(int pid)
        {
            if (IdentityOf != null) return IdentityOf(pid);
            string image = _imageOf == null ? null : _imageOf(pid);
            if (string.IsNullOrEmpty(image)) return null;
            ProcessIdentity id = new ProcessIdentity();
            id.Pid = pid;
            id.Image = image;
            return id;
        }

        private void HandleProcess(ProcessIdentity process, string commandLine)
        {
            try
            {
                // El proceso ya terminó: nada que juzgar.
                if (process == null || string.IsNullOrEmpty(process.Image)) return;
                string image = process.Image;
                string judged = JudgedPath(image, commandLine);
                // Una carga útil relativa depende de la carpeta del proceso, que no se conoce:
                // no se adivina (podría acabar actuando sobre otro archivo).
                if (string.IsNullOrEmpty(judged) || !Path.IsPathRooted(judged)) return;
                bool launcher = !string.Equals(judged, image, StringComparison.OrdinalIgnoreCase);
                Judge(judged, launcher ? process : null);
            }
            catch (Exception ex)
            {
                Write(LogLevel.Warn, "Análisis al arrancar: " + ex.Message);
            }
        }

        /// <summary>
        /// Archivo que se juzga: la carga útil si la imagen es un lanzador de Microsoft (o null
        /// si no tiene: comando en línea, -EncodedCommand...), y si no la propia imagen. Un
        /// «cmd.exe» que no es el de Windows se juzga como programa.
        /// </summary>
        private string JudgedPath(string image, string commandLine)
        {
            if (StartupCommand.LauncherName(image) == null || !IsTrusted(image)) return image;
            // La línea de comandos la escribe quien lanza el proceso: el ejecutable es la imagen real.
            string command = "\"" + image + "\" " + ArgumentsOf(commandLine);
            LaunchTarget target = StartupCommand.Resolve(command, File.Exists);
            if (target == null || !target.IsLauncher || target.InlineOnly) return null;
            return target.Payload;
        }

        /// <summary>Argumentos de una línea de comandos (sin el primer elemento).</summary>
        public static string ArgumentsOf(string commandLine)
        {
            if (string.IsNullOrEmpty(commandLine)) return string.Empty;
            string text = commandLine.TrimStart();
            if (text.Length == 0) return string.Empty;
            int end;
            if (text[0] == '"')
            {
                end = text.IndexOf('"', 1);
                if (end < 0) return string.Empty;
                end++;
            }
            else
            {
                end = 0;
                while (end < text.Length && !char.IsWhiteSpace(text[end])) end++;
            }
            return end >= text.Length ? string.Empty : text.Substring(end).Trim();
        }

        private void Judge(string path, ProcessIdentity launcher)
        {
            string stamp = StampOf == null ? null : StampOf(path);
            // Ya no existe (o no se puede leer): no hay nada que analizar.
            if (stamp == null) return;
            string key = path + "|" + stamp;

            lock (_sync)
            {
                if (_clean.ContainsKey(key)) return;
            }
            if (IsTrustedKey(path, key)) return;
            if (_isAllowed != null && _isAllowed(path)) return;
            if (_scan == null) return;

            ClamdScanResult scan = _scan(path);
            if (scan == null) return;
            if (scan.Infected && !FileMonitor.IsLimitsExceeded(scan.Signature))
            {
                Write(LogLevel.Threat, "AMENAZA al arrancar: " + path + "  [" + scan.Signature + "]");
                if (launcher != null && OnLauncherThreat != null) OnLauncherThreat(path, scan.Signature, launcher);
                else if (_onThreat != null) _onThreat(path, scan.Signature);
                return;
            }
            // Limpio, o demasiado grande para el motor: con las mismas firmas daría lo mismo.
            if (scan.Clean || scan.Infected) Remember(_clean, key);
        }

        private bool IsTrusted(string path)
        {
            string stamp = StampOf == null ? null : StampOf(path);
            if (stamp == null) return false;
            return IsTrustedKey(path, path + "|" + stamp);
        }

        private bool IsTrustedKey(string path, string key)
        {
            bool trusted;
            lock (_sync)
            {
                if (_trust.TryGetValue(key, out trusted)) return trusted;
            }
            trusted = _isTrustedMicrosoft != null && _isTrustedMicrosoft(path);
            lock (_sync)
            {
                if (_trust.Count >= MaxCacheEntries) _trust.Clear();
                _trust[key] = trusted;
            }
            return trusted;
        }

        private void Remember(Dictionary<string, bool> cache, string key)
        {
            lock (_sync)
            {
                if (cache.Count >= MaxCacheEntries) cache.Clear();
                cache[key] = true;
            }
        }

        private static string RealStamp(string path)
        {
            try
            {
                FileInfo fi = new FileInfo(path);
                if (!fi.Exists) return null;
                return fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
            }
            catch
            {
                return null;
            }
        }

        private void Write(LogLevel level, string message)
        {
            try { if (Log != null) Log(level, message); }
            catch { }
        }

        // --- En marcha: cola, hilo de análisis y suscripción con reintentos --------------

        /// <summary>Arranca el hilo de análisis y la suscripción (con reintentos). Nunca lanza.</summary>
        public void Start()
        {
            if (_running) return;
            int generation = Interlocked.Increment(ref _generation);
            ManualResetEvent stopEvent = new ManualResetEvent(false);
            AutoResetEvent faultEvent = new AutoResetEvent(false);
            _stopEvent = stopEvent;
            _faultEvent = faultEvent;
            _running = true;
            _worker = new Thread(delegate () { Work(generation); });
            _worker.IsBackground = true;
            _worker.Name = "ClamGuard análisis al arrancar";
            _worker.Start();
            _supervisor = new Thread(delegate () { Supervise(generation, stopEvent, faultEvent); });
            _supervisor.IsBackground = true;
            _supervisor.Name = "ClamGuard suscripción de arranques";
            _supervisor.Start();
        }

        public void Stop()
        {
            if (!_running) return;
            Interlocked.Increment(ref _generation);
            _running = false;
            try { _stopEvent.Set(); } catch { }
            lock (_queueSync)
            {
                _queue.Clear();
                Monitor.PulseAll(_queueSync);
            }
            // Si la fuente se está suscribiendo ahora, no se espera: el supervisor ve la
            // generación cambiada al terminar y la para él mismo.
            if (Monitor.TryEnter(_sourceSync))
            {
                try { if (_source != null) _source.Stop(); }
                catch (Exception ex) { Write(LogLevel.Warn, "Análisis al arrancar: al detener la suscripción: " + ex.Message); }
                finally { Monitor.Exit(_sourceSync); }
            }
            try { if (_supervisor != null) _supervisor.Join(TimeSpan.FromSeconds(5)); } catch { }
            try { if (_worker != null) _worker.Join(TimeSpan.FromSeconds(5)); } catch { }
            _supervisor = null;
            _worker = null;
        }

        /// <summary>Espera a que la cola quede vacía (para pruebas). True si lo está.</summary>
        public bool WaitIdle(int timeoutMs)
        {
            DateTime until = DateTime.UtcNow.AddMilliseconds(timeoutMs);
            lock (_queueSync)
            {
                while (_queue.Count > 0 || _busy > 0)
                {
                    int left = (int)(until - DateTime.UtcNow).TotalMilliseconds;
                    if (left <= 0) return false;
                    Monitor.Wait(_queueSync, left);
                }
            }
            return true;
        }

        // Llega desde el hilo de la fuente: la imagen se lee ya, antes de que el proceso termine.
        private void OnStarted(int pid, string commandLine)
        {
            try
            {
                if (!_running) return;
                ProcessIdentity process = IdentityFor(pid);
                if (process == null || string.IsNullOrEmpty(process.Image)) return;
                lock (_queueSync)
                {
                    if (_queue.Count >= MaxQueue)
                    {
                        // Un aviso cada 10 minutos como mucho.
                        DateTime now = _clock();
                        if (now - _queueFullWarnedUtc >= TimeSpan.FromMinutes(10))
                        {
                            _queueFullWarnedUtc = now;
                            Write(LogLevel.Warn, "Análisis al arrancar: demasiados procesos a la vez; se omiten algunos.");
                        }
                        return;
                    }
                    _queue.Enqueue(new KeyValuePair<ProcessIdentity, string>(process, commandLine));
                    Monitor.PulseAll(_queueSync);
                }
            }
            catch
            {
                // Nunca hacia la fuente (el hilo de WMI).
            }
        }

        private bool IsCurrent(int generation)
        {
            return _running && Thread.VolatileRead(ref _generation) == generation;
        }

        private void Work(int generation)
        {
            while (IsCurrent(generation))
            {
                KeyValuePair<ProcessIdentity, string> item;
                lock (_queueSync)
                {
                    while (IsCurrent(generation) && _queue.Count == 0) Monitor.Wait(_queueSync, 1000);
                    if (!IsCurrent(generation)) return;
                    item = _queue.Dequeue();
                    _busy++;
                }
                try
                {
                    HandleProcess(item.Key, item.Value);
                }
                catch
                {
                }
                finally
                {
                    lock (_queueSync)
                    {
                        _busy--;
                        Monitor.PulseAll(_queueSync);
                    }
                }
            }
        }

        private void OnFaulted(string message)
        {
            if (!_running) return;
            _faultMessage = message;
            try { _faultEvent.Set(); } catch { }
        }

        private bool Wait(TimeSpan delay, int generation, ManualResetEvent stopEvent)
        {
            if (Delay != null) return Delay(delay) || !IsCurrent(generation);
            return stopEvent.WaitOne(delay) || !IsCurrent(generation);
        }

        private void Supervise(int generation, ManualResetEvent stopEvent, AutoResetEvent faultEvent)
        {
            int failures = 0;
            if (_source == null) return;
            while (IsCurrent(generation))
            {
                string error = null;
                lock (_sourceSync)
                {
                    // Otro Start/Stop llegó mientras se esperaba el candado.
                    if (!IsCurrent(generation)) return;
                    bool subscribed = false;
                    try
                    {
                        _source.Start();
                        subscribed = true;
                    }
                    catch (Exception ex)
                    {
                        error = ex.Message;
                    }
                    // Un Stop llegó durante la suscripción: se deshace aquí (no queda huérfana).
                    if (subscribed && !IsCurrent(generation))
                    {
                        try { _source.Stop(); } catch { }
                        return;
                    }
                }

                if (error == null)
                {
                    failures = 0;
                    // Suscrito: hasta que se pare o se caiga.
                    int which = WaitHandle.WaitAny(new WaitHandle[] { stopEvent, faultEvent });
                    if (which == 0 || !IsCurrent(generation)) return;
                    error = _faultMessage ?? "la suscripción se ha caído";
                    lock (_sourceSync)
                    {
                        try { _source.Stop(); } catch { }
                    }
                }

                TimeSpan delay = RetryDelay(failures);
                failures++;
                Write(LogLevel.Warn, "Análisis al arrancar: no se pudo suscribir a los arranques de procesos (WMI): " + error +
                    ". Se reintentará en " + Describe(delay) + ".");
                if (Wait(delay, generation, stopEvent)) return;
            }
        }

        private static string Describe(TimeSpan delay)
        {
            return delay.TotalMinutes >= 1 ? ((int)delay.TotalMinutes) + " min" : ((int)delay.TotalSeconds) + " s";
        }
    }

    /// <summary>
    /// Fuente real: suscripción WMI a Win32_ProcessStartTrace (root\cimv2). La línea de
    /// comandos (Win32_Process.CommandLine) solo se pide para los lanzadores, que son los
    /// únicos que la necesitan; si el proceso ya terminó llega null.
    /// </summary>
    public sealed class WmiProcessStartSource : IProcessStartSource, IProcessStartSourceFault
    {
        private readonly object _sync = new object();
        private ManagementEventWatcher _watcher;
        private volatile bool _stopping;

        public event Action<int, string> Started;
        public event Action<string> Faulted;

        public void Start()
        {
            lock (_sync)
            {
                StopCore();
                _stopping = false;
                ManagementEventWatcher watcher = new ManagementEventWatcher(new ManagementScope(@"\\.\root\cimv2"),
                    new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
                watcher.EventArrived += OnEventArrived;
                watcher.Stopped += OnStopped;
                try
                {
                    watcher.Start();
                }
                catch
                {
                    try { watcher.Dispose(); } catch { }
                    throw;
                }
                _watcher = watcher;
            }
        }

        public void Stop()
        {
            lock (_sync)
            {
                _stopping = true;
                StopCore();
            }
        }

        private void StopCore()
        {
            ManagementEventWatcher watcher = _watcher;
            _watcher = null;
            if (watcher == null) return;
            try { watcher.EventArrived -= OnEventArrived; } catch { }
            try { watcher.Stopped -= OnStopped; } catch { }
            try { watcher.Stop(); } catch { }
            try { watcher.Dispose(); } catch { }
        }

        private void OnStopped(object sender, StoppedEventArgs e)
        {
            if (_stopping) return;
            Action<string> handler = Faulted;
            if (handler == null) return;
            try { handler("la suscripción WMI se ha detenido (" + e.Status + ")"); }
            catch { }
        }

        private void OnEventArrived(object sender, EventArrivedEventArgs e)
        {
            try
            {
                ManagementBaseObject ev = e.NewEvent;
                if (ev == null) return;
                int pid = Convert.ToInt32(ev["ProcessID"]);
                if (pid <= 4) return;
                string name = ev["ProcessName"] as string;
                string commandLine = StartupCommand.LauncherName(name) != null ? CommandLineOf(pid) : null;
                Action<int, string> handler = Started;
                if (handler != null) handler(pid, commandLine);
            }
            catch
            {
                // Nunca hacia WMI.
            }
        }

        /// <summary>Línea de comandos de un proceso por WMI, o null si ya terminó.</summary>
        public static string CommandLineOf(int pid)
        {
            try
            {
                using (ManagementObjectSearcher searcher = new ManagementObjectSearcher(@"root\cimv2",
                    "SELECT CommandLine FROM Win32_Process WHERE ProcessId = " + pid))
                using (ManagementObjectCollection results = searcher.Get())
                {
                    foreach (ManagementBaseObject o in results)
                    {
                        using (o)
                        {
                            return o["CommandLine"] as string;
                        }
                    }
                }
            }
            catch
            {
            }
            return null;
        }
    }
}
