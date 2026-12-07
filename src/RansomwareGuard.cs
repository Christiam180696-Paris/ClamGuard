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
        public string Action;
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
        // Verificación periódica de las trampas.
        private static readonly TimeSpan VerifyInterval = TimeSpan.FromMinutes(5);
        // Cada cuánto se despierta el hilo aunque no haya eventos (reintentos de recreación).
        private static readonly TimeSpan IdleWait = TimeSpan.FromSeconds(2);
        // Tope de la cola: por encima se descartan los eventos que no son de trampas.
        private const int MaxQueue = 100000;
        // Reintentos de recreación de una trampa que no se pudo recrear (bloqueada).
        private const int MaxRecreateAttempts = 30;
        private const int MaxKilledRemembered = 1000;

        private enum EventKind
        {
            Changed,
            Deleted,
            Renamed,
            Overflow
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

        // Estado del hilo de trabajo (solo lo toca ese hilo).
        private readonly ActivityWindow _activity = new ActivityWindow(TimeSpan.FromSeconds(10));
        private readonly BurstDetector _burst = new BurstDetector(20, TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(10));
        private readonly Dictionary<string, DateTime> _lastTrapAlarm = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        private readonly HashSet<int> _killed = new HashSet<int>();
        private readonly Dictionary<string, int> _pendingRecreate = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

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
            RansomwareGuard guard = new RansomwareGuard(
                delegate { return settings; },
                token,
                manifestPath,
                delegate(RansomwareAlarm alarm) { lock (list) { list.Add(alarm); } });
            guard._recorded = list;
            return guard;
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

            _store.Ensure(roots);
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
                AppLog.Warn("Anti-ransomware: se perdieron eventos en " + ev.Root + "; se revisan las trampas.");
                Verify(ev.Root, false);
                return;
            }

            string path = ev.Path;
            string oldPath = ev.OldPath;

            // Trampas de otros equipos (carpetas sincronizadas): se ignoran por completo.
            if (_store.IsForeignCanary(path) || (oldPath != null && _store.IsForeignCanary(oldPath))) return;

            if (ev.Kind == EventKind.Renamed && IsTrap(oldPath, ev.Root))
            {
                HandleTrap(ev.Root, oldPath, path, TrapChange.Renamed);
                return;
            }
            if (IsTrap(path, ev.Root))
            {
                // Se mira el estado real: así se descartan los eventos de las propias
                // recreaciones y los cambios sin efecto (p. ej. metadatos).
                CanaryState state = _store.Check(path);
                TrapChange change;
                if (state == CanaryState.Modified) change = TrapChange.Modified;
                else if (state == CanaryState.Missing && ev.Kind == EventKind.Deleted) change = TrapChange.Deleted;
                else change = TrapChange.Unchanged;
                HandleTrap(ev.Root, path, null, change);
                return;
            }

            // Resto de archivos: cuentan como actividad de la raíz.
            if (RansomwareRules.IsNoise(path) || (oldPath != null && RansomwareRules.IsNoise(oldPath))) return;
            _activity.Add(ev.Root, ev.ReceivedUtc);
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

        private void HandleTrap(string root, string trapPath, string newPath, TrapChange change)
        {
            HandleTrap(root, trapPath, newPath, change, false);
        }

        // assumeActivity: tras perder eventos (desbordamiento) no se sabe qué actividad hubo;
        // se supone la suficiente para que un borrado dé alarma.
        private void HandleTrap(string root, string trapPath, string newPath, TrapChange change, bool assumeActivity)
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
            RaiseTrapAlarm(root, trapPath, newPath);
            RecreateTrap(trapPath);
        }

        private void RaiseTrapAlarm(string root, string trapPath, string newPath)
        {
            DateTime now = DateTime.UtcNow;
            DateTime last;
            bool grouped = _lastTrapAlarm.TryGetValue(root, out last) && now - last < GroupWindow;
            string clamAvDir = ClamAvDir();

            // 1. Restart Manager sobre la trampa (y sobre la ruta nueva si se renombró).
            List<int> pids = new List<int>();
            AddPids(pids, CulpritFinder.ProcessesUsing(trapPath));
            if (!string.IsNullOrEmpty(newPath)) AddPids(pids, CulpritFinder.ProcessesUsing(newPath));

            List<int> untrusted = new List<int>();
            List<int> trusted = new List<int>();
            Dictionary<int, string> images = new Dictionary<int, string>();
            for (int i = 0; i < pids.Count; i++)
            {
                int pid = pids[i];
                if (_killed.Contains(pid)) continue;
                string image = CulpritFinder.ImagePath(pid);
                images[pid] = image;
                if (CulpritFinder.IsTrustedImage(image, clamAvDir)) trusted.Add(pid);
                else untrusted.Add(pid);
            }

            // 2. Sin culpable no de confianza: muestreo de escrituras durante ~1 s.
            if (untrusted.Count == 0 && !grouped)
            {
                Dictionary<int, ulong> before = CulpritFinder.SampleWrites();
                Stopwatch sw = Stopwatch.StartNew();
                try { WaitHandle.WaitAny(new WaitHandle[] { _stopEvent, _token.WaitHandle }, 1000); }
                catch { }
                Dictionary<int, ulong> after = CulpritFinder.SampleWrites();
                double seconds = Math.Max(0.1, sw.Elapsed.TotalSeconds);
                int top = CulpritFinder.PickTopWriter(before, after, seconds,
                    delegate(int pid) { return !CulpritFinder.IsTrustedImage(CulpritFinder.ImagePath(pid), clamAvDir); });
                if (top != 0 && !_killed.Contains(top))
                {
                    untrusted.Add(top);
                    images[top] = CulpritFinder.ImagePath(top);
                }
            }

            // 3. Culpable no de confianza: se corta (cada PID como mucho una vez).
            if (untrusted.Count > 0)
            {
                _lastTrapAlarm[root] = now;
                if (_killed.Count > MaxKilledRemembered) _killed.Clear();
                for (int i = 0; i < untrusted.Count; i++)
                {
                    int pid = untrusted[i];
                    _killed.Add(pid);
                    Raise(TrapAlarm(root, trapPath, CanarySignature, pid, images[pid], ActionKilled));
                }
                return;
            }

            // Alarmas repetidas de la misma raíz en pocos segundos: se agrupan en una.
            if (grouped) return;
            _lastTrapAlarm[root] = now;

            if (trusted.Count > 0)
            {
                // 4. Culpable de confianza: no se corta.
                int pid = trusted[0];
                string image = images[pid];
                string action = CulpritFinder.IsQuietTrusted(image) ? ActionInfo : ActionWarned;
                Raise(TrapAlarm(root, trapPath, SuspectedSignature, pid, image, action));
            }
            else
            {
                // 5. Sin culpable: aviso urgente sin cortar.
                Raise(TrapAlarm(root, trapPath, SuspectedSignature, 0, null, ActionWarned));
            }
        }

        private static RansomwareAlarm TrapAlarm(string root, string trapPath, string signature, int pid, string image, string action)
        {
            RansomwareAlarm alarm = new RansomwareAlarm();
            alarm.Root = root;
            alarm.CanaryPath = trapPath;
            alarm.Signature = signature;
            alarm.Pid = pid;
            alarm.ImagePath = image;
            alarm.Action = action;
            return alarm;
        }

        private static void AddPids(List<int> into, int[] pids)
        {
            if (pids == null) return;
            for (int i = 0; i < pids.Length; i++)
                if (pids[i] > 0 && !into.Contains(pids[i])) into.Add(pids[i]);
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

        // Verificación (cada 5 min o tras perder eventos). Una trampa alterada sigue el mismo
        // camino que un evento Modified (culpable, reacción y recreación). Una que falte solo
        // da alarma si se perdieron eventos en su raíz; si no, se recoloca en silencio.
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
                    CanaryState state = _store.Check(traps[i]);
                    if (state == CanaryState.Modified)
                    {
                        AppLog.Warn("Anti-ransomware: la verificación encontró alterada la trampa " + traps[i] + ".");
                        HandleTrap(root, traps[i], null, TrapChange.Modified);
                    }
                    else if (state == CanaryState.Missing && overflowed)
                    {
                        AppLog.Warn("Anti-ransomware: falta la trampa " + traps[i] + " tras perder eventos.");
                        HandleTrap(root, traps[i], null, TrapChange.Deleted, true);
                    }
                }
            }
            // Las que sigan faltando (sin desbordamiento) se recolocan en silencio.
            _store.Ensure(existing);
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

        private static void RespondReal(RansomwareAlarm alarm)
        {
            string where = string.IsNullOrEmpty(alarm.CanaryPath) ? alarm.Root : alarm.CanaryPath;
            if (alarm.Action == ActionKilled)
            {
                try
                {
                    using (Process p = Process.GetProcessById(alarm.Pid))
                    {
                        Proc.Kill(p);
                    }
                }
                catch (ArgumentException)
                {
                    // El proceso ya había terminado.
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Anti-ransomware: no se pudo terminar el proceso " + alarm.Pid + ": " + ex.Message);
                }

                QuarantineResult q = QuarantineStore.QuarantineFile(alarm.ImagePath, alarm.Signature);
                if (q == null || !q.Success)
                {
                    // Sin cuarentena no queda registrada la amenaza: se registra aquí.
                    AppLog.Warn("Anti-ransomware: no se pudo poner en cuarentena " + alarm.ImagePath +
                        (q == null ? string.Empty : ": " + q.Error));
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
