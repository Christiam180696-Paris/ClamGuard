using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Threading;

namespace ClamGuard
{
    /// <summary>Alarma del anti-ransomware: qué pasó, dónde y qué se hizo.</summary>
    public sealed class RansomwareAlarm
    {
        public string Root;
        public string CanaryPath;
        public string Signature;
        public int Pid;
        public string ImagePath;
        // Hora de creación del proceso (FILETIME UTC) cuando se detectó; 0 si no hay proceso.
        public long ProcessStartTime;
        public string Action;
        // Motivo adicional (p. ej. por qué no se pudo cortar).
        public string Detail;
    }

    /// <summary>
    /// Orquestador del anti-ransomware del servicio residente: coloca los archivos
    /// trampa en las carpetas vigiladas, los vigila con sus propios FileSystemWatcher
    /// (independientes de FileMonitor y de clamd) y, si se tocan, busca al culpable
    /// y reacciona. Los manejadores de los vigilantes solo encolan; todo el trabajo
    /// se hace en un hilo propio.
    /// </summary>
    public sealed class RansomwareGuard
    {
        public const string CanarySignature = "Heuristics.ClamGuard.Ransomware.Canary";
        public const string SuspectedSignature = "Heuristics.ClamGuard.Ransomware.Suspected";
        public const string BurstSignature = "Heuristics.ClamGuard.Ransomware.Burst";

        public const string ActionKilled = "cortado";
        public const string ActionWarned = "aviso";
        public const string ActionInfo = "informacion";

        // Alarmas de trampas de la misma raíz en menos de este tiempo se agrupan en una.
        private static readonly TimeSpan GroupWindow = TimeSpan.FromSeconds(5);
        // Ventana de actividad alrededor de un borrado de trampa (spec 5.3): [borrado - 10 s, borrado + 10 s].
        private static readonly TimeSpan DeleteWindow = TimeSpan.FromSeconds(10);
        // Verificación periódica de las trampas.
        private static readonly TimeSpan VerifyInterval = TimeSpan.FromMinutes(5);
        // Cada cuánto se despierta el hilo aunque no haya eventos (reintentos de recreación).
        private static readonly TimeSpan IdleWait = TimeSpan.FromSeconds(2);
        // Tope de la cola: por encima se descartan los eventos que no son de trampas.
        private const int MaxQueue = 100000;
        // Reintentos de recreación de una trampa que no se pudo recrear (bloqueada).
        private const int MaxRecreateAttempts = 30;
        private const int MaxKilledRemembered = 1000;
        private const string KillFailedText = "No se pudo detener el proceso";

        private enum EventKind
        {
            Changed,
            Deleted,
            Renamed,
            Overflow
        }

        // Borrado de trampa pendiente de decisión hasta cerrar su ventana de actividad.
        private sealed class PendingDelete
        {
            public string Root;
            public DateTime DeletedUtc;
        }

        private sealed class FsEvent
        {
            public EventKind Kind;
            public string Root;
            public string Path;
            public string OldPath;
            public DateTime ReceivedUtc;
        }

        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private readonly CanaryStore _store;
        private readonly Action<RansomwareAlarm> _respond;
        private List<RansomwareAlarm> _recorded;

        // _sync protege el estado (raíces, vigilantes, hilo). Nunca se liberan vigilantes con él tomado.
        private readonly object _sync = new object();
        private List<string> _roots = new List<string>();
        private readonly List<FileSystemWatcher> _watchers = new List<FileSystemWatcher>();
        private Thread _thread;
        private volatile bool _running;
        private bool _cleared;

        // _workLock serializa el trabajo del hilo (eventos, reintentos, verificación) con VerifyNow.
        private readonly object _workLock = new object();
        private readonly object _queueSync = new object();
        private readonly Queue<FsEvent> _queue = new Queue<FsEvent>();
        private readonly AutoResetEvent _signal = new AutoResetEvent(false);
        private readonly ManualResetEvent _stopEvent = new ManualResetEvent(false);
        private bool _overflowLogged;

        // Estado del hilo de trabajo (se toca solo con _workLock tomado).
        private readonly ActivityWindow _activity = new ActivityWindow(DeleteWindow);
        private readonly BurstDetector _burst = new BurstDetector(20, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10));
        private readonly Dictionary<string, DateTime> _lastTrapAlarm = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        // Procesos ya cortados, por "PID:hora de creación" (un PID reutilizado es otro proceso).
        private readonly HashSet<string> _killed = new HashSet<string>(StringComparer.Ordinal);
        private readonly Dictionary<string, int> _pendingRecreate = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, PendingDelete> _pendingDeletes = new Dictionary<string, PendingDelete>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<string> _overflowPending = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Como mucho un aviso de desbordamiento por raíz cada 10 min y una verificación cada 30 s.
        private readonly KeyedThrottle _overflowLog = new KeyedThrottle(TimeSpan.FromMinutes(10));
        private readonly KeyedThrottle _overflowVerify = new KeyedThrottle(TimeSpan.FromSeconds(30));
        // Como mucho un aviso por trampa ilegible cada hora.
        private readonly KeyedThrottle _unreadableLog = new KeyedThrottle(TimeSpan.FromHours(1));

        // Ganchos de prueba (solo tienen efecto en guardas creadas con ForTesting).
        private bool _trustNothing;
        private volatile bool _testKillSucceeds = true;
        private volatile string _recycleBinRoot;
        private int _samplingRuns;

        /// <summary>
        /// Con <paramref name="respond"/> nulo se usa la reacción real (cortar, cuarentena
        /// y registro); las pruebas pasan un delegado que solo anota.
        /// </summary>
        public RansomwareGuard(Func<AppSettings> settings, CancellationToken token, string manifestPath, Action<RansomwareAlarm> respond)
        {
            _settings = settings;
            _token = token;
            _respond = respond;
            _store = new CanaryStore(manifestPath, CanaryStore.MachineTag());
        }

        /// <summary>Guarda de prueba: anota las alarmas en una lista en lugar de reaccionar.</summary>
        public static RansomwareGuard ForTesting(AppSettings settings, CancellationToken token, string manifestPath)
        {
            List<RansomwareAlarm> list = new List<RansomwareAlarm>();
            RansomwareGuard guard = null;
            guard = new RansomwareGuard(
                delegate { return settings; },
                token,
                manifestPath,
                delegate(RansomwareAlarm alarm)
                {
                    // Simula un corte que no se confirma (como RespondReal): queda en aviso.
                    if (alarm.Action == ActionKilled && guard != null && !guard._testKillSucceeds)
                    {
                        alarm.Action = ActionWarned;
                        alarm.Detail = KillFailedText;
                    }
                    lock (list) { list.Add(alarm); }
                });
            guard._recorded = list;
            return guard;
        }

        /// <summary>
        /// Prueba: ningún ejecutable cuenta como de confianza. Solo en guardas de prueba,
        /// que anotan las alarmas y nunca cortan nada.
        /// </summary>
        public void TrustNothingForTesting()
        {
            if (_recorded == null) throw new InvalidOperationException("Solo para guardas de prueba.");
            _trustNothing = true;
        }

        /// <summary>Prueba: si el corte simulado se confirma (por defecto) o falla.</summary>
        public bool KillSucceedsForTesting
        {
            get { return _testKillSucceeds; }
            set { _testKillSucceeds = value; }
        }

        /// <summary>Carpeta $Recycle.Bin que se consulta (null: la de la unidad de la trampa).</summary>
        public string RecycleBinRoot
        {
            get { return _recycleBinRoot; }
            set { _recycleBinRoot = value; }
        }

        /// <summary>Veces que se ha hecho el muestreo de E/S para buscar culpable.</summary>
        public int SamplingRuns
        {
            get { return Thread.VolatileRead(ref _samplingRuns); }
        }

        /// <summary>Borrados de trampa pendientes de decisión.</summary>
        public int PendingDeleteCount
        {
            get { lock (_workLock) { return _pendingDeletes.Count; } }
        }

        /// <summary>Copia de las alarmas anotadas (vacía si la guarda no es de prueba).</summary>
        public RansomwareAlarm[] RecordedAlarms()
        {
            List<RansomwareAlarm> list = _recorded;
            if (list == null) return new RansomwareAlarm[0];
            lock (list) { return list.ToArray(); }
        }

        public bool IsRunning
        {
            get { return _running; }
        }

        public void Start()
        {
            Thread thread;
            lock (_sync)
            {
                if (_running || _token.IsCancellationRequested) return;
                _running = true;
                _stopEvent.Reset();
                thread = new Thread(Work);
                thread.IsBackground = true;
                thread.Name = "ClamGuard anti-ransomware";
                _thread = thread;
            }
            RebuildWatchers();
            thread.Start();
        }

        public void Stop()
        {
            Thread thread;
            FileSystemWatcher[] old;
            lock (_sync)
            {
                _running = false;
                old = DetachWatchers();
                thread = _thread;
                _thread = null;
            }
            _stopEvent.Set();
            DisposeWatchers(old);
            if (thread != null && thread != Thread.CurrentThread)
            {
                try { thread.Join(TimeSpan.FromSeconds(5)); } catch { }
            }
            lock (_queueSync) { _queue.Clear(); }
        }

        /// <summary>
        /// Aplica las rutas vigiladas: coloca las trampas y recrea los vigilantes si
        /// cambiaron las raíces. Con la función desactivada, para y borra las trampas.
        /// </summary>
        public void UpdateRoots(List<string> monitorPaths)
        {
            AppSettings settings = CurrentSettings();
            if (settings == null) return;

            if (!settings.AntiRansomwareEnabled)
            {
                bool wasRunning = _running;
                if (wasRunning) Stop();
                bool remove;
                lock (_sync)
                {
                    remove = !_cleared;
                    _cleared = true;
                    _roots = new List<string>();
                }
                if (remove)
                {
                    _store.RemoveAll();
                    if (wasRunning) AppLog.Info("Anti-ransomware desactivado: se retiran los archivos trampa.");
                }
                return;
            }

            // Activado: si estaba parado por configuración, se vuelve a poner en marcha.
            if (!_running && !_token.IsCancellationRequested) Start();

            List<string> roots = ExistingRoots(CanaryStore.CanaryRoots(monitorPaths));
            bool changed;
            lock (_sync)
            {
                _cleared = false;
                changed = !SameRoots(roots, _roots);
                if (changed) _roots = roots;
            }
            if (!changed) return;

            lock (_workLock) { _store.Ensure(roots, new List<string>(_pendingDeletes.Keys)); }
            RebuildWatchers();
            AppLog.Info("Anti-ransomware: archivos trampa en " + roots.Count + " carpeta(s).");
        }

        // ------------------------------------------------------------------
        // Vigilantes
        // ------------------------------------------------------------------

        private void RebuildWatchers()
        {
            List<string> roots;
            lock (_sync)
            {
                if (!_running) return;
                roots = new List<string>(_roots);
            }

            List<FileSystemWatcher> created = new List<FileSystemWatcher>();
            for (int i = 0; i < roots.Count; i++)
            {
                FileSystemWatcher w = CreateWatcher(roots[i]);
                if (w != null) created.Add(w);
            }

            FileSystemWatcher[] old;
            bool keep;
            lock (_sync)
            {
                keep = _running;
                old = DetachWatchers();
                if (keep) _watchers.AddRange(created);
            }
            DisposeWatchers(old);
            if (!keep) DisposeWatchers(created.ToArray());
        }

        private FileSystemWatcher CreateWatcher(string root)
        {
            FileSystemWatcher w = null;
            try
            {
                w = new FileSystemWatcher(root);
                w.IncludeSubdirectories = true;
                w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
                w.InternalBufferSize = 64 * 1024;
                string r = root;
                w.Changed += delegate(object sender, FileSystemEventArgs e) { Enqueue(EventKind.Changed, r, e.FullPath, null); };
                w.Deleted += delegate(object sender, FileSystemEventArgs e) { Enqueue(EventKind.Deleted, r, e.FullPath, null); };
                w.Renamed += delegate(object sender, RenamedEventArgs e) { Enqueue(EventKind.Renamed, r, e.FullPath, e.OldFullPath); };
                w.Error += delegate(object sender, ErrorEventArgs e) { Enqueue(EventKind.Overflow, r, null, null); };
                w.EnableRaisingEvents = true;
                return w;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Anti-ransomware: no se pudo vigilar " + root + ": " + ex.Message);
                if (w != null)
                {
                    try { w.Dispose(); } catch { }
                }
                return null;
            }
        }

        /// <summary>Saca los vigilantes de la lista. Se llama con _sync tomado.</summary>
        private FileSystemWatcher[] DetachWatchers()
        {
            FileSystemWatcher[] old = _watchers.ToArray();
            _watchers.Clear();
            return old;
        }

        /// <summary>
        /// Libera vigilantes FUERA de _sync: Dispose toma el candado del vigilante,
        /// bajo el que .NET ejecuta los manejadores de eventos (ver ResidentMonitor).
        /// </summary>
        private static void DisposeWatchers(FileSystemWatcher[] watchers)
        {
            if (watchers == null) return;
            for (int i = 0; i < watchers.Length; i++)
            {
                try { watchers[i].EnableRaisingEvents = false; } catch { }
                try { watchers[i].Dispose(); } catch { }
            }
        }

        // Manejador de los vigilantes: solo encola, con la hora de recepción.
        private void Enqueue(EventKind kind, string root, string path, string oldPath)
        {
            if (!_running) return;
            FsEvent ev = new FsEvent();
            ev.Kind = kind;
            ev.Root = root;
            ev.Path = path;
            ev.OldPath = oldPath;
            ev.ReceivedUtc = DateTime.UtcNow;
            bool logOverflow = false;
            lock (_queueSync)
            {
                if (_queue.Count >= MaxQueue && kind != EventKind.Overflow &&
                    !CanaryStore.IsCanaryName(SafeFileName(path)) &&
                    !CanaryStore.IsCanaryName(SafeFileName(oldPath)))
                {
                    // Cola llena: se descartan los eventos que no son de trampas.
                    if (!_overflowLogged) { _overflowLogged = true; logOverflow = true; }
                }
                else
                {
                    _queue.Enqueue(ev);
                }
            }
            if (logOverflow) AppLog.Warn("Anti-ransomware: demasiados eventos; se descartan los que no son de trampas.");
            _signal.Set();
        }

        // ------------------------------------------------------------------
        // Hilo de trabajo
        // ------------------------------------------------------------------

        private void Work()
        {
            DateTime nextVerify = DateTime.UtcNow + VerifyInterval;
            WaitHandle[] handles = new WaitHandle[] { _signal, _stopEvent, _token.WaitHandle };
            while (_running && !_token.IsCancellationRequested)
            {
                try { WaitHandle.WaitAny(handles, IdleWait); }
                catch { }
                if (!_running || _token.IsCancellationRequested) break;

                while (_running && !_token.IsCancellationRequested)
                {
                    FsEvent ev;
                    lock (_queueSync)
                    {
                        if (_queue.Count == 0)
                        {
                            _overflowLogged = false;
                            break;
                        }
                        ev = _queue.Dequeue();
                    }
                    try { lock (_workLock) { ProcessEvent(ev); } }
                    catch (Exception ex) { AppLog.Warn("Anti-ransomware: error al procesar un evento: " + ex.Message); }
                }
                if (!_running || _token.IsCancellationRequested) break;

                try { lock (_workLock) { DecidePendingDeletes(DateTime.UtcNow); } }
                catch (Exception ex) { AppLog.Warn("Anti-ransomware: borrados pendientes de trampas: " + ex.Message); }

                try { lock (_workLock) { RunPendingOverflowVerifies(DateTime.UtcNow); } }
                catch (Exception ex) { AppLog.Warn("Anti-ransomware: verificación tras perder eventos: " + ex.Message); }

                try { lock (_workLock) { RetryPendingRecreates(); } }
                catch (Exception ex) { AppLog.Warn("Anti-ransomware: reintento de trampas: " + ex.Message); }

                if (DateTime.UtcNow >= nextVerify)
                {
                    nextVerify = DateTime.UtcNow + VerifyInterval;
                    try { lock (_workLock) { Verify(null, false); } }
                    catch (Exception ex) { AppLog.Warn("Anti-ransomware: verificación de trampas: " + ex.Message); }
                }
            }

            // Si se paró por el token (servicio deteniéndose), se liberan los vigilantes.
            if (_token.IsCancellationRequested)
            {
                FileSystemWatcher[] old;
                lock (_sync)
                {
                    _running = false;
                    old = DetachWatchers();
                }
                DisposeWatchers(old);
            }
        }

        private void ProcessEvent(FsEvent ev)
        {
            if (ev.Kind == EventKind.Overflow)
            {
                if (_overflowLog.Allow(ev.Root, ev.ReceivedUtc))
                    AppLog.Warn("Anti-ransomware: se perdieron eventos en " + ev.Root + "; se revisan las trampas.");
                _overflowPending.Add(ev.Root);
                RunPendingOverflowVerifies(ev.ReceivedUtc);
                return;
            }

            string path = ev.Path;
            string oldPath = ev.OldPath;

            // Trampas de otros equipos (carpetas sincronizadas): se ignoran por completo.
            if (_store.IsForeignCanary(path) || (oldPath != null && _store.IsForeignCanary(oldPath))) return;

            if (ev.Kind == EventKind.Renamed && IsTrap(oldPath, ev.Root))
            {
                if (RansomwareRules.IsInRecycleBin(path))
                {
                    // Enviada a la Papelera dentro de la propia raíz vigilada: la borró el usuario.
                    AppLog.Info("Anti-ransomware: la trampa " + oldPath + " se envió a la Papelera; se recrea.");
                    RecreateTrap(oldPath);
                    return;
                }
                HandleTrap(ev.Root, oldPath, path, TrapChange.Renamed, false, true);
                return;
            }
            if (IsTrap(path, ev.Root))
            {
                // Se mira el estado real: así se descartan los eventos de las propias
                // recreaciones y los cambios sin efecto (p. ej. metadatos).
                string error;
                CanaryState state = _store.Check(path, out error);
                if (state == CanaryState.Modified)
                    HandleTrap(ev.Root, path, null, TrapChange.Modified, false, true);
                else if (state == CanaryState.Missing && ev.Kind == EventKind.Deleted)
                    OnTrapDeleted(ev.Root, path, ev.ReceivedUtc);
                else if (state == CanaryState.Unreadable)
                    LogUnreadable(path, error);
                return;
            }

            // Resto de archivos: los cambios y renombrados cuentan como actividad de la raíz
            // (los borrados no: vaciar una carpeta no es cifrarla).
            if (RansomwareRules.IsNoise(path) || (oldPath != null && RansomwareRules.IsNoise(oldPath))) return;
            if (ev.Kind == EventKind.Changed || ev.Kind == EventKind.Renamed)
                _activity.Add(ev.Root, path, ev.ReceivedUtc);
            if (ev.Kind == EventKind.Renamed && oldPath != null &&
                RansomwareRules.IsExtensionChange(oldPath, path) &&
                _burst.AddRename(ev.Root, ev.ReceivedUtc))
            {
                RansomwareAlarm alarm = new RansomwareAlarm();
                alarm.Root = ev.Root;
                alarm.Signature = BurstSignature;
                alarm.Action = ActionWarned;
                Raise(alarm);
            }
        }

        // assumeActivity: tras perder eventos (desbordamiento) no se sabe qué actividad hubo;
        // se supone la suficiente para que un borrado dé alarma.
        // allowSampling: solo las alarmas que vienen de un evento pueden usar el muestreo
        // de E/S; las de la verificación usan solo Restart Manager.
        private void HandleTrap(string root, string trapPath, string newPath, TrapChange change, bool assumeActivity, bool allowSampling)
        {
            int activity = _activity.Count(root, DateTime.UtcNow);
            if (assumeActivity) activity = Math.Max(activity, RansomwareRules.DeleteActivityThreshold);
            TrapDecision decision = RansomwareRules.Decide(change, activity);
            if (decision == TrapDecision.Ignore) return;
            if (decision == TrapDecision.RecreateQuietly)
            {
                AppLog.Info("Anti-ransomware: la trampa " + trapPath + " desapareció sin más actividad; se recrea.");
                RecreateTrap(trapPath);
                return;
            }
            RaiseTrapAlarm(root, trapPath, newPath, allowSampling);
            RecreateTrap(trapPath);
        }

        // Trampa borrada (evento): la decisión se toma sobre [borrado - 10 s, borrado + 10 s];
        // con bastante actividad, al momento; si no, al cerrar la ventana. Hasta decidir no
        // se recrea.
        private void OnTrapDeleted(string root, string trapPath, DateTime deletedUtc)
        {
            if (_pendingDeletes.ContainsKey(trapPath)) return;
            PendingDelete pending = new PendingDelete();
            pending.Root = root;
            pending.DeletedUtc = deletedUtc;
            _pendingDeletes[trapPath] = pending;
            DecidePendingDelete(trapPath, pending, DateTime.UtcNow);
        }

        private void DecidePendingDeletes(DateTime nowUtc)
        {
            if (_pendingDeletes.Count == 0) return;
            List<KeyValuePair<string, PendingDelete>> items = new List<KeyValuePair<string, PendingDelete>>(_pendingDeletes);
            for (int i = 0; i < items.Count; i++)
            {
                if (!_running || _token.IsCancellationRequested) return;
                DecidePendingDelete(items[i].Key, items[i].Value, nowUtc);
            }
        }

        private void DecidePendingDelete(string trapPath, PendingDelete pending, DateTime nowUtc)
        {
            bool complete = nowUtc >= pending.DeletedUtc + DeleteWindow;
            int activity = _activity.Count(pending.Root, pending.DeletedUtc);
            bool recycled = false;
            if (complete || activity >= RansomwareRules.DeleteActivityThreshold)
                recycled = FindRecycledDelete(RecycleRootFor(trapPath), trapPath,
                    pending.DeletedUtc - DeleteWindow, pending.DeletedUtc + DeleteWindow);
            TrapDecision decision = RansomwareRules.DecideDeleted(activity, complete, recycled);
            if (decision == TrapDecision.Defer) return;

            _pendingDeletes.Remove(trapPath);
            if (!IsCurrentRoot(pending.Root)) return;
            if (decision == TrapDecision.Alarm)
            {
                RaiseTrapAlarm(pending.Root, trapPath, null, true);
                RecreateTrap(trapPath);
                return;
            }
            if (recycled)
                AppLog.Info("Anti-ransomware: la trampa " + trapPath + " se envió a la Papelera; se recrea.");
            else
                AppLog.Info("Anti-ransomware: la trampa " + trapPath + " desapareció sin más actividad; se recrea.");
            if (_store.Check(trapPath) != CanaryState.Intact) RecreateTrap(trapPath);
        }

        private string RecycleRootFor(string trapPath)
        {
            string over = _recycleBinRoot;
            if (!string.IsNullOrEmpty(over)) return over;
            try
            {
                string drive = Path.GetPathRoot(Path.GetFullPath(trapPath));
                if (string.IsNullOrEmpty(drive)) return null;
                return Path.Combine(drive, "$Recycle.Bin");
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// True si en <paramref name="recycleRoot"/> (una carpeta $Recycle.Bin) hay, en
        /// cualquier subcarpeta de usuario (SID), un archivo $I* escrito dentro de la
        /// ventana cuya ruta original es la de la trampa: el usuario la envió a la Papelera.
        /// Nunca lanza.
        /// </summary>
        public static bool FindRecycledDelete(string recycleRoot, string trapPath, DateTime fromUtc, DateTime toUtc)
        {
            try
            {
                if (string.IsNullOrEmpty(recycleRoot) || string.IsNullOrEmpty(trapPath) || !Directory.Exists(recycleRoot)) return false;
                string full = Normalize(Path.GetFullPath(trapPath));
                string[] dirs;
                try { dirs = Directory.GetDirectories(recycleRoot); }
                catch { return false; }
                for (int d = 0; d < dirs.Length; d++)
                {
                    string[] files;
                    try { files = Directory.GetFiles(dirs[d], "$I*"); }
                    catch { continue; }
                    for (int f = 0; f < files.Length; f++)
                    {
                        try
                        {
                            DateTime written = File.GetLastWriteTimeUtc(files[f]);
                            DateTime created = File.GetCreationTimeUtc(files[f]);
                            bool inWindow = (written >= fromUtc && written <= toUtc) || (created >= fromUtc && created <= toUtc);
                            if (!inWindow) continue;
                            byte[] data;
                            using (FileStream fs = new FileStream(files[f], FileMode.Open, FileAccess.Read,
                                FileShare.ReadWrite | FileShare.Delete))
                            {
                                data = new byte[(int)Math.Min(fs.Length, 4096)];
                                int read = 0;
                                while (read < data.Length)
                                {
                                    int n = fs.Read(data, read, data.Length - read);
                                    if (n <= 0) break;
                                    read += n;
                                }
                            }
                            string original = RansomwareRules.RecycleInfoPath(data);
                            if (original != null && string.Equals(Normalize(original), full, StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                        catch
                        {
                        }
                    }
                }
            }
            catch
            {
            }
            return false;
        }

        private void RaiseTrapAlarm(string root, string trapPath, string newPath, bool allowSampling)
        {
            DateTime now = DateTime.UtcNow;
            DateTime last;
            bool grouped = _lastTrapAlarm.TryGetValue(root, out last) && now - last < GroupWindow;

            // 1. Restart Manager sobre la trampa (y sobre la ruta nueva si se renombró).
            //    Cada candidato se identifica una sola vez (ejecutable y hora de creación con
            //    el mismo handle) y esa ruta sirve para la confianza, la alarma y la cuarentena.
            List<ProcessIdentity> found = new List<ProcessIdentity>();
            AddProcesses(found, CulpritFinder.ProcessesUsingDetailed(trapPath));
            if (!string.IsNullOrEmpty(newPath)) AddProcesses(found, CulpritFinder.ProcessesUsingDetailed(newPath));

            List<ProcessIdentity> untrusted = new List<ProcessIdentity>();
            List<ProcessIdentity> trusted = new List<ProcessIdentity>();
            for (int i = 0; i < found.Count; i++)
            {
                ProcessIdentity rm = found[i];
                if (_killed.Contains(KillKey(rm.Pid, rm.StartTime))) continue;
                ProcessIdentity id = CulpritFinder.Identify(rm.Pid);
                if (id == null)
                {
                    // Sin datos del proceso no se corta.
                    ProcessIdentity unknown = new ProcessIdentity();
                    unknown.Pid = rm.Pid;
                    unknown.StartTime = rm.StartTime;
                    trusted.Add(unknown);
                    continue;
                }
                // El PID ya es de otro proceso: el que tenía la trampa ha terminado.
                if (rm.StartTime != 0 && id.StartTime != rm.StartTime) continue;
                if (IsTrusted(id.Image)) trusted.Add(id);
                else untrusted.Add(id);
            }

            // 2. Sin culpable no de confianza: muestreo de escrituras durante ~1 s
            //    (solo en alarmas que vienen de un evento; nunca en la verificación).
            if (untrusted.Count == 0 && !grouped && allowSampling)
            {
                ProcessIdentity top = SampleTopWriter();
                if (top != null && !_killed.Contains(KillKey(top.Pid, top.StartTime))) untrusted.Add(top);
            }

            // 3. Culpable no de confianza: se corta (cada proceso como mucho una vez, si se confirma).
            if (untrusted.Count > 0)
            {
                _lastTrapAlarm[root] = now;
                if (_killed.Count > MaxKilledRemembered) _killed.Clear();
                for (int i = 0; i < untrusted.Count; i++)
                {
                    ProcessIdentity id = untrusted[i];
                    RansomwareAlarm alarm = TrapAlarm(root, trapPath, CanarySignature, id, ActionKilled);
                    Raise(alarm);
                    // Si no se confirmó el corte, una alarma posterior podrá reintentarlo.
                    if (alarm.Action == ActionKilled) _killed.Add(KillKey(id.Pid, id.StartTime));
                }
                return;
            }

            // Alarmas repetidas de la misma raíz en pocos segundos: se agrupan en una.
            if (grouped) return;
            _lastTrapAlarm[root] = now;

            if (trusted.Count > 0)
            {
                // 4. Culpable de confianza: no se corta.
                ProcessIdentity id = trusted[0];
                string action = CulpritFinder.IsQuietTrusted(id.Image) ? ActionInfo : ActionWarned;
                Raise(TrapAlarm(root, trapPath, SuspectedSignature, id, action));
            }
            else
            {
                // 5. Sin culpable: aviso urgente sin cortar.
                Raise(TrapAlarm(root, trapPath, SuspectedSignature, null, ActionWarned));
            }
        }

        // Mayor escritor no de confianza en ~1 s, o null. Las muestras van por (PID, hora de
        // creación) y el candidato se identifica con un handle cuya hora de creación debe
        // coincidir con la de las muestras.
        private ProcessIdentity SampleTopWriter()
        {
            Interlocked.Increment(ref _samplingRuns);
            Dictionary<int, IoSample> before = CulpritFinder.SampleWritesTimed();
            Stopwatch sw = Stopwatch.StartNew();
            try { WaitHandle.WaitAny(new WaitHandle[] { _stopEvent, _token.WaitHandle }, 1000); }
            catch { }
            Dictionary<int, IoSample> after = CulpritFinder.SampleWritesTimed();
            double seconds = Math.Max(0.1, sw.Elapsed.TotalSeconds);
            // Cada PID que escribió algo se identifica una vez (con la hora de creación de la
            // muestra). Los procesos de ClamGuard y ClamAV (clamd escribe una copia temporal
            // de cada archivo que analiza, así que repite lo que escribe el ransomware) quedan
            // fuera de la clasificación. Si no se puede identificar, no se excluye.
            Dictionary<int, ProcessIdentity> ids = new Dictionary<int, ProcessIdentity>();
            HashSet<int> excluded = new HashSet<int>();
            string clamAvDir = ClamAvDir();
            foreach (KeyValuePair<int, IoSample> kv in after)
            {
                IoSample prev;
                if (kv.Value == null || !before.TryGetValue(kv.Key, out prev) || prev == null) continue;
                if (kv.Value.StartTime == 0 || prev.StartTime != kv.Value.StartTime || kv.Value.Bytes <= prev.Bytes) continue;
                ProcessIdentity id = CulpritFinder.Identify(kv.Key);
                if (id == null || id.StartTime != kv.Value.StartTime) continue;
                ids[kv.Key] = id;
                if (IsOwnProcessImage(id.Image, clamAvDir)) excluded.Add(kv.Key);
            }
            int top = CulpritFinder.PickTopWriterTimed(before, after, seconds,
                delegate(int pid)
                {
                    ProcessIdentity id;
                    if (!ids.TryGetValue(pid, out id)) return false;
                    return !IsTrusted(id.Image);
                },
                delegate(int pid) { return excluded.Contains(pid); });
            ProcessIdentity result;
            if (top == 0 || !ids.TryGetValue(top, out result)) return null;
            return result;
        }

        // Ejecutables de ClamGuard (carpeta de instalación o la del ejecutable en marcha) y de ClamAV.
        private static bool IsOwnProcessImage(string image, string clamAvDir)
        {
            if (string.IsNullOrEmpty(image)) return false;
            try
            {
                if (AppPaths.IsUnder(image, Deployment.InstallDir)) return true;
                if (AppPaths.IsUnder(image, AppPaths.AppDir)) return true;
                if (!string.IsNullOrEmpty(clamAvDir) && AppPaths.IsUnder(image, clamAvDir)) return true;
                // Defender escribe mucho al actualizar definiciones o analizar: si
                // contara, taparía al proceso que de verdad está cifrando archivos.
                if (DefenderPaths.IsDefenderImage(image)) return true;
            }
            catch
            {
            }
            return false;
        }

        private bool IsTrusted(string image)
        {
            if (_trustNothing && _recorded != null) return false;
            return CulpritFinder.IsTrustedImage(image, ClamAvDir());
        }

        private static string KillKey(int pid, long startTime)
        {
            return pid.ToString() + ":" + startTime.ToString();
        }

        private void LogUnreadable(string trapPath, string error)
        {
            if (_unreadableLog.Allow(trapPath, DateTime.UtcNow))
                AppLog.Warn("Anti-ransomware: no se pudo leer la trampa " + trapPath +
                    (string.IsNullOrEmpty(error) ? string.Empty : " (" + error + ")") + "; se volverá a comprobar.");
        }

        private static RansomwareAlarm TrapAlarm(string root, string trapPath, string signature, ProcessIdentity id, string action)
        {
            RansomwareAlarm alarm = new RansomwareAlarm();
            alarm.Root = root;
            alarm.CanaryPath = trapPath;
            alarm.Signature = signature;
            if (id != null)
            {
                alarm.Pid = id.Pid;
                alarm.ImagePath = id.Image;
                alarm.ProcessStartTime = id.StartTime;
            }
            alarm.Action = action;
            return alarm;
        }

        private static void AddProcesses(List<ProcessIdentity> into, ProcessIdentity[] found)
        {
            if (found == null) return;
            for (int i = 0; i < found.Length; i++)
            {
                if (found[i] == null || found[i].Pid <= 0) continue;
                bool dup = false;
                for (int j = 0; j < into.Count; j++)
                    if (into[j].Pid == found[i].Pid) { dup = true; break; }
                if (!dup) into.Add(found[i]);
            }
        }

        // ------------------------------------------------------------------
        // Trampas: recreación y verificación
        // ------------------------------------------------------------------

        private void RecreateTrap(string path)
        {
            _store.Recreate(path);
            if (_store.Check(path) == CanaryState.Intact)
            {
                _pendingRecreate.Remove(path);
                return;
            }
            // Bloqueada (p. ej. el culpable aún la tiene abierta): se reintenta más tarde.
            int attempts;
            _pendingRecreate.TryGetValue(path, out attempts);
            attempts++;
            if (attempts >= MaxRecreateAttempts)
            {
                _pendingRecreate.Remove(path);
                AppLog.Warn("Anti-ransomware: no se pudo recrear la trampa " + path + "; se reintentará en la verificación periódica.");
            }
            else
            {
                _pendingRecreate[path] = attempts;
            }
        }

        private void RetryPendingRecreates()
        {
            if (_pendingRecreate.Count == 0) return;
            List<string> paths = new List<string>(_pendingRecreate.Keys);
            for (int i = 0; i < paths.Count; i++)
            {
                if (!_running || _token.IsCancellationRequested) return;
                string dir = SafeDirectory(paths[i]);
                if (dir == null || !Directory.Exists(dir) || !IsCurrentRoot(dir))
                {
                    _pendingRecreate.Remove(paths[i]);
                    continue;
                }
                RecreateTrap(paths[i]);
            }
        }

        /// <summary>
        /// Ejecuta ya una verificación de las trampas (también sirve a las pruebas).
        /// Con afterOverflow, todas las raíces se tratan como si su vigilante hubiera
        /// perdido eventos: una trampa que falte cuenta como borrado con actividad.
        /// </summary>
        public void VerifyNow(bool afterOverflow)
        {
            lock (_workLock) { Verify(null, afterOverflow); }
        }

        // Verificaciones pendientes tras perder eventos: como mucho una por raíz cada 30 s.
        private void RunPendingOverflowVerifies(DateTime nowUtc)
        {
            if (_overflowPending.Count == 0) return;
            List<string> roots = new List<string>(_overflowPending);
            for (int i = 0; i < roots.Count; i++)
            {
                if (!_overflowVerify.Allow(roots[i], nowUtc)) continue;
                _overflowPending.Remove(roots[i]);
                Verify(roots[i], false);
            }
        }

        // Verificación (cada 5 min o tras perder eventos). Una trampa alterada da alarma
        // como un evento Modified, pero buscando al culpable solo con Restart Manager (sin
        // muestreo de E/S: no hay un instante del cambio al que atribuirlo). Una que falte
        // solo da alarma si se perdieron eventos en su raíz; si no, se recoloca en silencio.
        // Las ilegibles y las que tienen un borrado pendiente se dejan para más tarde.
        // Se llama con _workLock tomado.
        private void Verify(string overflowRoot, bool allOverflowed)
        {
            List<string> roots;
            lock (_sync) { roots = new List<string>(_roots); }
            if (roots.Count == 0) return;
            List<string> existing = ExistingRoots(roots);
            List<string> traps = _store.All();
            for (int r = 0; r < existing.Count; r++)
            {
                string root = existing[r];
                bool overflowed = allOverflowed ||
                    (overflowRoot != null && string.Equals(Normalize(root), Normalize(overflowRoot), StringComparison.OrdinalIgnoreCase));
                for (int i = 0; i < traps.Count; i++)
                {
                    if (!IsTrap(traps[i], root)) continue;
                    if (_pendingDeletes.ContainsKey(traps[i])) continue;
                    string error;
                    CanaryState state = _store.Check(traps[i], out error);
                    if (state == CanaryState.Modified)
                    {
                        AppLog.Warn("Anti-ransomware: la verificación encontró alterada la trampa " + traps[i] + ".");
                        HandleTrap(root, traps[i], null, TrapChange.Modified, false, false);
                    }
                    else if (state == CanaryState.Missing && overflowed)
                    {
                        AppLog.Warn("Anti-ransomware: falta la trampa " + traps[i] + " tras perder eventos.");
                        HandleTrap(root, traps[i], null, TrapChange.Deleted, true, false);
                    }
                    else if (state == CanaryState.Unreadable)
                    {
                        LogUnreadable(traps[i], error);
                    }
                }
            }
            // Las que sigan faltando (sin desbordamiento) se recolocan en silencio.
            _store.Ensure(existing, new List<string>(_pendingDeletes.Keys));
        }

        // ------------------------------------------------------------------
        // Reacción
        // ------------------------------------------------------------------

        private void Raise(RansomwareAlarm alarm)
        {
            try
            {
                if (_respond != null) _respond(alarm);
                else RespondReal(alarm);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Anti-ransomware: error al reaccionar a una alarma: " + ex.Message);
            }
        }

        private void RespondReal(RansomwareAlarm alarm)
        {
            string where = string.IsNullOrEmpty(alarm.CanaryPath) ? alarm.Root : alarm.CanaryPath;
            if (alarm.Action == ActionKilled)
            {
                string clamAvDir = ClamAvDir();
                string detail;
                KillOutcome outcome = CulpritFinder.TerminateVerified(alarm.Pid, alarm.ImagePath, alarm.ProcessStartTime, clamAvDir, out detail);
                if (outcome != KillOutcome.Exited)
                {
                    // Sin salida confirmada no se informa de corte ni se pone nada en cuarentena.
                    alarm.Action = ActionWarned;
                    alarm.Detail = KillFailedText + ": " + detail;
                    AppLog.Warn("Anti-ransomware: no se pudo detener el proceso " + alarm.Pid + " (" + alarm.ImagePath + "): " + detail + ".");
                    AppLog.Threat("Posible ransomware (" + alarm.Signature + ") en " + where + ". " + KillFailedText +
                        " " + alarm.Pid + ". Programa: " + alarm.ImagePath + ".");
                    StateStore.RecordThreat(where, alarm.Signature);
                    ThreatHistory.Add(where, alarm.Signature, "aviso (no se pudo detener el proceso)", string.Empty);
                    return;
                }

                // Nunca se pone en cuarentena un ejecutable de confianza (Windows, Program Files, firmado...).
                QuarantineResult q = null;
                bool trustedImage = CulpritFinder.IsTrustedImage(alarm.ImagePath, clamAvDir);
                if (!trustedImage) q = QuarantineStore.QuarantineFile(alarm.ImagePath, alarm.Signature);
                if (q == null || !q.Success)
                {
                    // Sin cuarentena no queda registrada la amenaza: se registra aquí.
                    AppLog.Warn("Anti-ransomware: no se pudo poner en cuarentena " + alarm.ImagePath +
                        (trustedImage ? ": es un ejecutable de confianza." : (q == null ? string.Empty : ": " + q.Error)));
                    string path = string.IsNullOrEmpty(alarm.ImagePath) ? where : alarm.ImagePath;
                    StateStore.RecordThreat(path, alarm.Signature);
                    ThreatHistory.Add(path, alarm.Signature, "cortado (sin cuarentena)", string.Empty);
                }
                AppLog.Threat("Ransomware detenido: " + alarm.ImagePath);
            }
            else if (alarm.Action == ActionWarned)
            {
                string who = string.IsNullOrEmpty(alarm.ImagePath) ? string.Empty : " Programa: " + alarm.ImagePath + ".";
                AppLog.Threat("Posible ransomware (" + alarm.Signature + ") en " + where + "; no se cortó." + who);
                StateStore.RecordThreat(where, alarm.Signature);
                ThreatHistory.Add(where, alarm.Signature, "aviso (no se cortó)", string.Empty);
            }
            else
            {
                AppLog.Info("Anti-ransomware: " + alarm.ImagePath + " tocó la trampa " + where +
                    " (programa de confianza; solo información).");
            }
        }

        // ------------------------------------------------------------------
        // Utilidades
        // ------------------------------------------------------------------

        private AppSettings CurrentSettings()
        {
            try { return _settings == null ? null : _settings(); }
            catch { return null; }
        }

        private string ClamAvDir()
        {
            AppSettings s = CurrentSettings();
            return s == null ? null : s.ClamAvDirectory;
        }

        private bool IsTrap(string path, string root)
        {
            if (string.IsNullOrEmpty(path) || !_store.IsOwnCanary(path)) return false;
            string dir = SafeDirectory(path);
            return dir != null && string.Equals(Normalize(dir), Normalize(root), StringComparison.OrdinalIgnoreCase);
        }

        private bool IsCurrentRoot(string dir)
        {
            lock (_sync)
            {
                for (int i = 0; i < _roots.Count; i++)
                    if (string.Equals(Normalize(_roots[i]), Normalize(dir), StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static List<string> ExistingRoots(List<string> roots)
        {
            List<string> result = new List<string>();
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < roots.Count; i++)
            {
                try
                {
                    if (!Directory.Exists(roots[i])) continue;
                    if (seen.Add(Normalize(roots[i]))) result.Add(roots[i]);
                }
                catch
                {
                }
            }
            return result;
        }

        private static bool SameRoots(List<string> a, List<string> b)
        {
            if (a.Count != b.Count) return false;
            HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < a.Count; i++) set.Add(Normalize(a[i]));
            for (int i = 0; i < b.Count; i++)
                if (!set.Contains(Normalize(b[i]))) return false;
            return true;
        }

        private static string Normalize(string path)
        {
            return path == null ? string.Empty : path.TrimEnd('\\', '/');
        }

        private static string SafeDirectory(string path)
        {
            try { return Path.GetDirectoryName(path); }
            catch { return null; }
        }

        private static string SafeFileName(string path)
        {
            if (string.IsNullOrEmpty(path)) return null;
            try { return Path.GetFileName(path); }
            catch { return null; }
        }
    }
}
