using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace ClamGuard
{
    /// <summary>
    /// Servicio residente de ClamGuard. Mantiene clamd en ejecución, vigila las
    /// carpetas configuradas, analiza archivos nuevos o modificados, revisa
    /// unidades extraíbles y actualiza las firmas periódicamente.
    /// </summary>
    public sealed class ClamGuardService : ServiceBase
    {
        private CancellationTokenSource _stop;
        private AppSettings _settings;
        private ClamdHost _clamd;
        private FileMonitor _monitor;
        private RemovableDriveWatcher _usb;
        private UpdaterLoop _updater;
        private ScheduledScanLoop _scheduled;
        private Thread _supervisor;
        private readonly object _settingsSync = new object();
        private DateTime _settingsWriteUtc = DateTime.MinValue;

        public ClamGuardService()
        {
            ServiceName = AppPaths.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanHandlePowerEvent = true;
            AutoLog = false;
        }

        public AppSettings CurrentSettings
        {
            get { lock (_settingsSync) { return _settings; } }
        }

        protected override void OnStart(string[] args)
        {
            AppLog.Init("resident");
            AppLog.Info("Servicio residente iniciando (versión " + AppPaths.ProductVersion + ").");

            _stop = new CancellationTokenSource();
            _settings = AppSettings.Load();
            try
            {
                AppPaths.EnsureLayout();
                ClamAv.WriteConfigs(_settings);
                if (File.Exists(AppPaths.SettingsFile))
                    _settingsWriteUtc = File.GetLastWriteTimeUtc(AppPaths.SettingsFile);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Preparación inicial: " + ex.Message);
            }

            _clamd = new ClamdHost(delegate { return CurrentSettings; }, _stop.Token);
            _monitor = new FileMonitor(delegate { return CurrentSettings; }, _clamd, _stop.Token);
            _usb = new RemovableDriveWatcher(delegate { return CurrentSettings; }, _stop.Token);
            _updater = new UpdaterLoop(delegate { return CurrentSettings; }, _stop.Token);
            _scheduled = new ScheduledScanLoop(delegate { return CurrentSettings; }, _stop.Token);

            // La preparación de Windows Defender (PowerShell, varios segundos) se
            // hace en el hilo supervisor: en OnStart podía superar el tiempo que
            // Windows concede al servicio para arrancar (error 1053).
            _supervisor = new Thread(Supervise);
            _supervisor.IsBackground = true;
            _supervisor.Name = "ClamGuard supervisor";
            _supervisor.Start();

            _updater.Start();
            _usb.Start();
            _scheduled.Start();

            AppLog.Ok("Servicio residente en marcha.");
        }

        private void Supervise()
        {
            CancellationToken token = _stop.Token;
            bool started = false;
            int defenderTicks = 0;
            int quarantineTicks = 0;

            // Convivencia con Windows Defender: exclusiones y, si se eligió,
            // pausa de la protección en tiempo real mientras el residente esté activo.
            try
            {
                Defender.Prepare(CurrentSettings, null);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Preparación de Windows Defender: " + ex.Message);
            }
            try
            {
                QuarantineStore.EnforceLimits(CurrentSettings);
            }
            catch
            {
            }

            while (!token.IsCancellationRequested)
            {
                try
                {
                    // Límites de la cuarentena (caducidad y espacio) cada ~6 horas.
                    if (++quarantineTicks >= 1080)
                    {
                        quarantineTicks = 0;
                        QuarantineStore.EnforceLimits(CurrentSettings);
                    }

                    bool running = _clamd.EnsureRunning();
                    if (running && !started)
                    {
                        started = true;
                        if (CurrentSettings.OnAccessEnabled)
                            _monitor.Start();
                        else
                            AppLog.Info("La protección al acceder está desactivada en la configuración.");
                    }
                    else if (!running && started)
                    {
                        started = false;
                        AppLog.Warn("clamd no está disponible; se reintentará automáticamente.");
                    }

                    ReloadSettingsIfChanged();

                    // Cada ~10 minutos se comprueba que Defender siga en pausa.
                    defenderTicks++;
                    if (defenderTicks >= 30)
                    {
                        defenderTicks = 0;
                        try
                        {
                            Defender.Enforce(CurrentSettings, null);
                        }
                        catch (Exception ex)
                        {
                            AppLog.Warn("Comprobación de Windows Defender: " + ex.Message);
                        }
                    }

                    AppSettings settings = CurrentSettings;
                    if (settings.OnAccessEnabled)
                    {
                        if (!_monitor.IsRunning && running) _monitor.Start();
                        _monitor.UpdatePaths(AppPaths.EffectiveMonitorPaths(settings));
                    }
                    else if (_monitor.IsRunning)
                    {
                        _monitor.Stop();
                        AppLog.Info("Protección al acceder detenida por configuración.");
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Error("Supervisor: " + ex.Message);
                }

                if (token.WaitHandle.WaitOne(TimeSpan.FromSeconds(20))) break;
            }

            AppLog.Info("Supervisor detenido.");
        }

        private void ReloadSettingsIfChanged()
        {
            try
            {
                if (!File.Exists(AppPaths.SettingsFile)) return;
                DateTime write = File.GetLastWriteTimeUtc(AppPaths.SettingsFile);
                if (write == _settingsWriteUtc) return;

                AppSettings fresh = AppSettings.Load();
                AppSettings previous = _settings;
                bool portChanged = previous == null || fresh.ClamdPort != previous.ClamdPort;
                bool defenderChanged = previous == null || fresh.PauseDefender != previous.PauseDefender;
                lock (_settingsSync) { _settings = fresh; }
                _settingsWriteUtc = write;
                ClamAv.WriteConfigs(fresh);

                if (portChanged && _clamd != null)
                {
                    AppLog.Info("El puerto de clamd cambió; se reinicia el motor.");
                    _clamd.Restart();
                }
                if (defenderChanged && _stop != null && !_stop.IsCancellationRequested)
                {
                    AppLog.Info("La configuración de Windows Defender cambió; se aplica.");
                    Defender.Prepare(fresh, null);
                }
                AppLog.Info("Configuración recargada.");
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo recargar la configuración: " + ex.Message);
            }
        }

        protected override void OnStop()
        {
            AppLog.Info("Servicio residente deteniéndose...");
            try
            {
                if (_stop != null) _stop.Cancel();
                if (_monitor != null) _monitor.Stop();
                if (_usb != null) _usb.Stop();
                if (_updater != null) _updater.Stop();
                if (_scheduled != null) _scheduled.Stop();
                if (_clamd != null) _clamd.Stop();
                if (_supervisor != null) _supervisor.Join(TimeSpan.FromSeconds(15));
            }
            catch (Exception ex)
            {
                AppLog.Warn("Al detener: " + ex.Message);
            }
            finally
            {
                // Al dejar de estar residente se reactiva Windows Defender.
                try
                {
                    Defender.Restore(null);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Restauración de Windows Defender: " + ex.Message);
                }
                try { if (_stop != null) _stop.Dispose(); } catch { }
                _stop = null;
            }
            AppLog.Ok("Servicio residente detenido.");
        }

        protected override void OnShutdown()
        {
            OnStop();
            base.OnShutdown();
        }

        protected override bool OnPowerEvent(PowerBroadcastStatus powerStatus)
        {
            if (powerStatus == PowerBroadcastStatus.ResumeSuspend)
            {
                AppLog.Info("Equipo reanudado; comprobando el motor residente.");
                try
                {
                    if (_clamd != null) _clamd.EnsureRunning();
                }
                catch
                {
                }
            }
            return base.OnPowerEvent(powerStatus);
        }
    }

    /// <summary>
    /// Controla el proceso clamd.exe propiedad del servicio.
    /// </summary>
    public sealed class ClamdHost
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private readonly object _sync = new object();
        private Process _process;
        private bool _owned;
        private DateTime _lastFailure = DateTime.MinValue;
        private bool _reportedExternal;
        private bool _lowPrivilegeFailed;
        private int _unresponsiveChecks;

        public ClamdHost(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
        }

        public bool EnsureRunning()
        {
            lock (_sync)
            {
                int port = _settings().ClamdPort;
                if (ClamAv.Ping(port, 800))
                {
                    _unresponsiveChecks = 0;
                    ClamdTrust.Invalidate();
                    if (!ClamdTrust.IsTrusted(port))
                    {
                        // Otro programa ocupa el puerto y responde como clamd. No se
                        // le envían archivos: podría leerlos o marcarlos siempre limpios.
                        if (!_reportedExternal)
                        {
                            AppLog.Error("Se ignora el programa que ocupa el puerto " + port + ": " +
                                ClamdTrust.LastProblem + ". Cambia el puerto en Configuración o cierra ese programa.");
                            _reportedExternal = true;
                        }
                        EngineHealth.Report(EngineHealth.PortBusy, ClamdTrust.LastProblem);
                        _lastFailure = DateTime.UtcNow;
                        return false;
                    }
                    if (!_owned && !_reportedExternal)
                    {
                        AppLog.Info("Se usará la instancia de clamd de confianza que ya está en el puerto " + port + ".");
                        _reportedExternal = true;
                    }
                    EngineHealth.Report(EngineHealth.Ok, CurrentModeText());
                    return true;
                }

                if (_process != null)
                {
                    bool exited;
                    try { exited = _process.HasExited; }
                    catch { exited = true; }
                    if (exited)
                    {
                        try { AppLog.Warn("clamd terminó (código " + _process.ExitCode + ")."); } catch { }
                        DisposeProcess();
                    }
                    else
                    {
                        // El proceso sigue vivo pero no responde (por ejemplo, saturado
                        // o recargando firmas). No se lanza otro clamd encima: se espera
                        // y solo se reinicia tras varios fallos seguidos.
                        _unresponsiveChecks++;
                        if (_unresponsiveChecks < 4) return false;
                        AppLog.Warn("clamd no responde desde hace rato; se reinicia.");
                        KillProcess();
                    }
                }

                if (DateTime.UtcNow - _lastFailure < TimeSpan.FromSeconds(30)) return false;

                AppSettings settings = _settings();
                string dir = AppPaths.FindClamAvDirectory(settings.ClamAvDirectory);
                string clamd = ClamAv.GetExe(dir, "clamd.exe");
                if (clamd == null)
                {
                    AppLog.Warn("No se encontró clamd.exe; el residente esperará a que ClamAV esté instalado.");
                    EngineHealth.Report(EngineHealth.NotInstalled, string.Empty);
                    _lastFailure = DateTime.UtcNow;
                    return false;
                }

                for (int attempt = 0; attempt < 2; attempt++)
                {
                    if (StartAndWait(settings, dir, clamd, port)) return true;
                    if (_token.IsCancellationRequested) return false;

                    // Si clamd rechazó la opción EnableShutdownCommand (ClamAV
                    // antiguo), se quita y se reintenta una vez.
                    if (!ClamAv.ShutdownToggleRejected && LogMentions("EnableShutdownCommand"))
                    {
                        AppLog.Warn("Esta versión de clamd no admite EnableShutdownCommand; se quita la opción.");
                        ClamAv.ShutdownToggleRejected = true;
                        continue;
                    }
                    break;
                }
                _lastFailure = DateTime.UtcNow;
                return false;
            }
        }

        private bool StartAndWait(AppSettings settings, string dir, string clamd, int port)
        {
            AppPaths.EnsureLayout();
            ClamAv.WriteConfigs(settings);
            Dictionary<string, string> env = new Dictionary<string, string>();
            env["TMP"] = AppPaths.EngineTempDir;
            env["TEMP"] = AppPaths.EngineTempDir;
            string arguments = "--config-file=" + Cmd.Quote(AppPaths.ClamdConf);

            bool lowPrivilege = settings.ClamdLowPrivilege && !_lowPrivilegeFailed && LowPrivilegeLauncher.IsRunningAsSystem;
            try
            {
                Process process = null;
                if (lowPrivilege)
                {
                    try
                    {
                        process = LowPrivilegeLauncher.Start(clamd, arguments, dir, env);
                    }
                    catch (Exception ex)
                    {
                        AppLog.Error("No se pudo iniciar clamd con la cuenta LocalService (" + ex.Message +
                            "); se usará la cuenta del sistema.");
                        _lowPrivilegeFailed = true;
                        lowPrivilege = false;
                    }
                }
                if (process == null)
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = clamd;
                    psi.Arguments = arguments;
                    psi.WorkingDirectory = dir;
                    psi.UseShellExecute = false;
                    psi.CreateNoWindow = true;
                    psi.WindowStyle = ProcessWindowStyle.Hidden;
                    foreach (KeyValuePair<string, string> pair in env) psi.EnvironmentVariables[pair.Key] = pair.Value;
                    process = Process.Start(psi);
                    if (process == null)
                    {
                        AppLog.Error("No se pudo iniciar clamd.exe.");
                        return false;
                    }
                }
                _process = process;
                _owned = true;
                _unresponsiveChecks = 0;
                AppLog.Info("clamd iniciado (PID " + SafePid(process) + ", cuenta " +
                    (lowPrivilege ? "LocalService" : "SYSTEM") + "); cargando firmas...");
            }
            catch (Exception ex)
            {
                AppLog.Error("No se pudo iniciar clamd: " + ex.Message);
                EngineHealth.Report(EngineHealth.Failed, ex.Message);
                return false;
            }

            EngineHealth.Report(EngineHealth.Starting, string.Empty);
            AppLog.Info("Esperando a que clamd cargue la base de firmas...");
            if (ClamAv.WaitForClamd(port, 180000, _token) && ClamdTrust.IsTrusted(port))
            {
                AppLog.Ok("clamd listo en el puerto " + port + ".");
                _reportedExternal = false;
                EngineHealth.Report(EngineHealth.Ok, CurrentModeText());
                return true;
            }

            string hint = LastLogHint();
            AppLog.Error("clamd no respondió en el tiempo esperado. " + hint);
            bool exitedEarly;
            try { exitedEarly = _process == null || _process.HasExited; }
            catch { exitedEarly = true; }
            KillProcess();
            if (lowPrivilege && exitedEarly && !LogMentions("EnableShutdownCommand"))
            {
                // Con LocalService no arrancó (por ejemplo, permisos de la
                // instalación de ClamAV): la próxima vez se usará SYSTEM.
                AppLog.Error("clamd no pudo arrancar con la cuenta LocalService; se probará con la cuenta del sistema.");
                _lowPrivilegeFailed = true;
            }
            EngineHealth.Report(EngineHealth.Failed, hint);
            return false;
        }

        private string CurrentModeText()
        {
            return _owned && !_lowPrivilegeFailed && _settings().ClamdLowPrivilege && LowPrivilegeLauncher.IsRunningAsSystem
                ? "LocalService" : "SYSTEM";
        }

        public void Restart()
        {
            Stop();
            _lastFailure = DateTime.MinValue;
            EnsureRunning();
        }

        /// <summary>
        /// Detiene clamd terminando su proceso. No se usa la orden SHUTDOWN, que
        /// se desactiva en clamd.conf para que otros programas no puedan usarla.
        /// </summary>
        public void Stop()
        {
            lock (_sync)
            {
                if (_process != null) AppLog.Info("Deteniendo clamd...");
                KillProcess();
                EngineHealth.Report(EngineHealth.Stopped, string.Empty);
            }
        }

        private void KillProcess()
        {
            if (_process != null)
            {
                try
                {
                    if (!_process.HasExited)
                    {
                        _process.Kill();
                        _process.WaitForExit(10000);
                    }
                }
                catch
                {
                }
            }
            DisposeProcess();
        }

        private void DisposeProcess()
        {
            try { if (_process != null) _process.Dispose(); } catch { }
            _process = null;
            _owned = false;
        }

        private static int SafePid(Process process)
        {
            try { return process.Id; } catch { return 0; }
        }

        private static bool LogMentions(string text)
        {
            try
            {
                if (!File.Exists(AppPaths.ClamdLog)) return false;
                string[] lines = File.ReadAllLines(AppPaths.ClamdLog);
                int start = Math.Max(0, lines.Length - 20);
                for (int i = start; i < lines.Length; i++)
                    if (lines[i].IndexOf(text, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            catch
            {
            }
            return false;
        }

        private static string LastLogHint()
        {
            try
            {
                if (!File.Exists(AppPaths.ClamdLog)) return string.Empty;
                string[] lines = File.ReadAllLines(AppPaths.ClamdLog);
                StringBuilder sb = new StringBuilder("Últimas líneas de clamd.log: ");
                int start = Math.Max(0, lines.Length - 4);
                for (int i = start; i < lines.Length; i++)
                {
                    if (i > start) sb.Append(" | ");
                    sb.Append(lines[i].Trim());
                }
                return sb.ToString();
            }
            catch
            {
                return string.Empty;
            }
        }
    }

    /// <summary>
    /// Detecta unidades extraíbles nuevas y las analiza por completo.
    /// </summary>
    public sealed class RemovableDriveWatcher
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private readonly HashSet<string> _known = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly object _sync = new object();
        private Thread _thread;
        private volatile bool _running;

        public RemovableDriveWatcher(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            _thread = new Thread(Work);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard removable drives";
            _thread.Start();
        }

        public void Stop()
        {
            _running = false;
            if (_thread != null)
            {
                try { _thread.Join(TimeSpan.FromSeconds(3)); } catch { }
                _thread = null;
            }
        }

        private void Work()
        {
            while (_running && !_token.IsCancellationRequested)
            {
                try
                {
                    if (_settings().ScanRemovableDrives) CheckDrives();
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Unidades extraíbles: " + ex.Message);
                }
                if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(15))) break;
            }
        }

        private void CheckDrives()
        {
            DriveInfo[] drives = DriveInfo.GetDrives();
            HashSet<string> present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < drives.Length; i++)
            {
                DriveInfo drive = drives[i];
                try
                {
                    if (drive.DriveType != DriveType.Removable || !drive.IsReady) continue;
                    // Se identifica por letra y número de serie del volumen: así un
                    // USB distinto (o el mismo reconectado) se vuelve a analizar.
                    string key = drive.RootDirectory.FullName + "|" + VolumeSerial(drive.RootDirectory.FullName);
                    present.Add(key);
                    bool isNew;
                    lock (_sync)
                    {
                        isNew = _known.Add(key);
                    }
                    if (isNew) ScanDrive(drive);
                }
                catch
                {
                }
            }
            lock (_sync)
            {
                // Las unidades retiradas se olvidan para analizarlas al volver.
                _known.RemoveWhere(delegate(string k) { return !present.Contains(k); });
            }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern bool GetVolumeInformationW(string root, StringBuilder name, int nameSize, out uint serial,
            out uint maxComponent, out uint flags, StringBuilder fileSystem, int fileSystemSize);

        private static string VolumeSerial(string root)
        {
            uint serial, maxComponent, flags;
            if (GetVolumeInformationW(root, null, 0, out serial, out maxComponent, out flags, null, 0))
                return serial.ToString("X8");
            return "?";
        }

        private void ScanDrive(DriveInfo drive)
        {
            string root = drive.RootDirectory.FullName;
            string label = string.IsNullOrEmpty(drive.VolumeLabel) ? root : drive.VolumeLabel + " (" + root + ")";
            AppLog.Info("Unidad extraíble detectada: " + label + ". Iniciando análisis...");

            Thread worker = new Thread(delegate()
            {
                try
                {
                    AppSettings settings = _settings();
                    List<string> targets = new List<string>();
                    targets.Add(root);
                    ScanResult result = Scanner.Scan(settings, targets, _token, null,
                        delegate(LogLevel level, string message)
                        {
                            if (level == LogLevel.Warn || level == LogLevel.Error || level == LogLevel.Threat)
                                AppLog.Write(level, message);
                        });

                    if (result.Canceled)
                    {
                        AppLog.Warn("Análisis de " + label + " cancelado.");
                        return;
                    }
                    if (result.Failed)
                    {
                        AppLog.Error("Análisis de " + label + " falló: " + result.Error);
                        return;
                    }
                    if (result.Threats.Count == 0)
                    {
                        AppLog.Ok("Unidad " + label + " limpia (" + result.FilesScanned + " archivo(s)).");
                        return;
                    }

                    AppLog.Threat("Unidad " + label + ": " + result.Threats.Count + " amenaza(s).");
                    for (int i = 0; i < result.Threats.Count; i++)
                    {
                        ScanThreat threat = result.Threats[i];
                        AppLog.Threat("AMENAZA: " + threat.Path + "  [" + threat.Signature + "]");
                        StateStore.RecordThreat(threat.Path, threat.Signature);
                        ThreatActions.Apply(settings, threat.Path, threat.Signature, AppLog.Write);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Error("Análisis de unidad extraíble: " + ex.Message);
                }
            });
            worker.IsBackground = true;
            worker.Name = "ClamGuard USB scan";
            worker.Start();
        }
    }

    /// <summary>
    /// Actualiza las firmas según el intervalo configurado.
    /// </summary>
    public sealed class UpdaterLoop
    {
        private readonly Func<AppSettings> _settings;
        private readonly CancellationToken _token;
        private Thread _thread;
        private volatile bool _running;

        public UpdaterLoop(Func<AppSettings> settings, CancellationToken token)
        {
            _settings = settings;
            _token = token;
        }

        public void Start()
        {
            if (_running) return;
            _running = true;
            _thread = new Thread(Work);
            _thread.IsBackground = true;
            _thread.Name = "ClamGuard updater";
            _thread.Start();
        }

        public void Stop()
        {
            _running = false;
            if (_thread != null)
            {
                try { _thread.Join(TimeSpan.FromSeconds(5)); } catch { }
                _thread = null;
            }
        }

        private void Work()
        {
            // Primera comprobación poco después de arrancar.
            if (_token.WaitHandle.WaitOne(TimeSpan.FromSeconds(90))) return;

            while (_running && !_token.IsCancellationRequested)
            {
                bool success = true;
                try
                {
                    AppSettings settings = _settings();
                    DateTime? last = AppState.ParseUtc(StateStore.Load().LastUpdateUtc);
                    TimeSpan interval = TimeSpan.FromHours(Math.Max(1, settings.UpdateIntervalHours));
                    bool due = !last.HasValue || DateTime.UtcNow - last.Value >= interval;

                    if (due)
                    {
                        AppLog.Info("Comprobando actualizaciones de firmas...");
                        UpdateResult update = ClamAv.RunFreshclam(settings, _token, delegate(string line)
                        {
                            AppLog.Info("freshclam: " + line);
                        });
                        success = update.Success;
                        if (update.Success) AppLog.Ok("Actualización: " + update.Message);
                        else if (!update.Canceled) AppLog.Warn("Actualización: " + update.Message);
                    }
                }
                catch (Exception ex)
                {
                    success = false;
                    AppLog.Warn("Actualizador: " + ex.Message);
                }

                TimeSpan delay;
                if (!success) delay = TimeSpan.FromMinutes(30);
                else
                {
                    int hours = 4;
                    try { hours = Math.Max(1, _settings().UpdateIntervalHours); } catch { }
                    delay = TimeSpan.FromHours(1);
                    TimeSpan interval = TimeSpan.FromHours(hours);
                    if (interval < delay) delay = interval;
                }
                if (_token.WaitHandle.WaitOne(delay)) break;
            }
        }
    }
}
