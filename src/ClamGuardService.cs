using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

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
        private DeviceRemovalNotifier _usbRemoval;
        private RansomwareGuard _ransomware;
        private UpdaterLoop _updater;
        private ScheduledScanLoop _scheduled;
        private StartupMonitor _startup;
        // Protección DNS: al arrancar, cada 5 min, al cambiar la red y al cambiar los ajustes.
        private DnsServiceWorker _dns;
        // Análisis de los programas al arrancar (lo crea y lo para el supervisor).
        private readonly object _processStartSync = new object();
        private ProcessStartWatcher _processStart;
        private long _processStartStamp;
        private Thread _supervisor;
        private Thread _ransomwareRoots;
        // Copia de la configuración propia del anti-ransomware: se recarga en su hilo, sin
        // esperar al supervisor (que puede quedarse minutos arrancando o reiniciando clamd).
        private readonly object _guardSettingsSync = new object();
        private AppSettings _guardSettings;
        private DateTime _guardSettingsWriteUtc = DateTime.MinValue;
        private readonly object _settingsSync = new object();
        // Serializa la lista de rutas del residente: la aplican el supervisor y los
        // cambios de unidades USB, cada uno desde su hilo.
        private readonly object _monitorPathsSync = new object();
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

            // Cuarentena pendiente (archivos que estaban en uso): antes de arrancar el
            // residente y de que inicie la sesión, cuando nada los tiene abiertos.
            RetryPendingQuarantine();

            _clamd = new ClamdHost(delegate { return CurrentSettings; }, _stop.Token);
            _monitor = new FileMonitor(delegate { return CurrentSettings; }, _clamd, _stop.Token);
            _usb = new RemovableDriveWatcher(delegate { return CurrentSettings; }, _stop.Token);
            _usb.RootsChanged += delegate { ApplyMonitorPaths(); };
            // Expulsión segura: se suelta el vigilante de la unidad antes de que Windows la expulse.
            // Una unidad solo se vigila si sus avisos quedan registrados; si el notificador no
            // arranca, las unidades USB se analizan al conectarlas pero no se vigilan.
            try
            {
                _usbRemoval = new DeviceRemovalNotifier();
                _usbRemoval.Start();
                if (!_usbRemoval.IsRunning)
                    AppLog.Warn("Avisos de expulsión de USB no disponibles: las unidades USB se analizarán al conectarlas, sin vigilancia en tiempo real.");
                _usb.RemovalNotifier = _usbRemoval;
            }
            catch (Exception ex)
            {
                AppLog.Warn("Avisos de expulsión de USB no disponibles: " + ex.Message);
            }
            lock (_guardSettingsSync)
            {
                _guardSettings = _settings;
                _guardSettingsWriteUtc = _settingsWriteUtc;
            }
            _ransomware = new RansomwareGuard(delegate { return GuardSettings; }, _stop.Token,
                Path.Combine(AppPaths.DataDir, "canaries.txt"), null);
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
            _ransomware.Start();
            _ransomwareRoots = new Thread(SuperviseRansomware);
            _ransomwareRoots.IsBackground = true;
            _ransomwareRoots.Name = "ClamGuard anti-ransomware (carpetas)";
            _ransomwareRoots.Start();
            _scheduled.Start();
            StartStartupMonitor();
            try
            {
                _dns = new DnsServiceWorker();
                _dns.Start(_stop.Token);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Protección DNS no disponible: " + ex.Message);
                _dns = null;
            }

            AppLog.Ok("Servicio residente en marcha.");
        }

        /// <summary>
        /// Vigilancia del arranque de Windows: sondeo cada 30 s y vigilantes de las carpetas
        /// de Inicio y de Tasks. Un fallo aquí nunca impide arrancar el residente.
        /// </summary>
        private void StartStartupMonitor()
        {
            try
            {
                _startup = StartupMonitor.CreateDefault(delegate { return CurrentSettings; });
                _startup.Start(_stop.Token);
            }
            catch (Exception ex)
            {
                AppLog.Warn("Vigilancia del arranque no disponible: " + ex.Message);
                _startup = null;
            }
        }

        private void Supervise()
        {
            CancellationToken token = _stop.Token;
            bool started = false;
            int quarantineTicks = 0;
            int pendingTicks = 0;

            // Convivencia con Windows Defender: exclusiones y reactivarlo si una
            // versión anterior lo dejó en pausa (también tras un cierre inesperado).
            // Va aparte para no retrasar el arranque de clamd si Defender tarda, y
            // si falla se reintenta una vez a los 10 minutos.
            Task<bool> defenderTask = PrepareDefenderAsync();
            int defenderTicks = 0;
            bool defenderRetried = false;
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

                    // Cuarentena pendiente cada ~10 minutos.
                    if (++pendingTicks >= 30)
                    {
                        pendingTicks = 0;
                        RetryPendingQuarantine();
                    }

                    if (!defenderRetried && defenderTask.IsCompleted && ++defenderTicks >= 30)
                    {
                        defenderRetried = true;
                        if (defenderTask.IsFaulted || !defenderTask.Result) defenderTask = PrepareDefenderAsync();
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

                    AppSettings settings = CurrentSettings;
                    UpdateProcessStartWatcher(settings);
                    if (settings.OnAccessEnabled)
                    {
                        if (!_monitor.IsRunning && running) _monitor.Start();
                        ApplyMonitorPaths();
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

        /// <summary>
        /// Arranca o para el análisis de los programas al arrancar según los ajustes (requiere
        /// la protección al acceder) y vacía su caché cuando cambian las firmas (la marca de la
        /// carpeta de la base de datos, como la caché del residente). Nunca lanza.
        /// </summary>
        private void UpdateProcessStartWatcher(AppSettings settings)
        {
            try
            {
                lock (_processStartSync)
                {
                    bool wanted = settings != null && settings.OnAccessEnabled && settings.ScanOnProcessStart
                        && _stop != null && !_stop.IsCancellationRequested;
                    if (wanted && _processStart == null)
                    {
                        _processStartStamp = ProcessStartWatcher.DatabaseStamp(AppPaths.DatabaseDir);
                        _processStart = ProcessStartWatcher.CreateDefault(delegate { return CurrentSettings; });
                        _processStart.Start();
                        AppLog.Info("Análisis de los programas al arrancar activado.");
                    }
                    else if (!wanted && _processStart != null)
                    {
                        _processStart.Stop();
                        _processStart = null;
                        AppLog.Info("Análisis de los programas al arrancar detenido por configuración.");
                    }
                    if (_processStart != null)
                    {
                        long stamp = ProcessStartWatcher.DatabaseStamp(AppPaths.DatabaseDir);
                        if (stamp != _processStartStamp)
                        {
                            _processStartStamp = stamp;
                            _processStart.InvalidateCache();
                            AppLog.Info("Firmas actualizadas: los programas se volverán a analizar al arrancar.");
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Análisis al arrancar: " + ex.Message);
            }
        }

        private void StopProcessStartWatcher()
        {
            lock (_processStartSync)
            {
                if (_processStart == null) return;
                _processStart.Stop();
                _processStart = null;
            }
        }

        /// <summary>Reintenta la cuarentena pendiente. Nunca lanza.</summary>
        private void RetryPendingQuarantine()
        {
            try
            {
                if (PendingQuarantine.Load().Count == 0) return;
                int left = PendingQuarantine.RetryAll(delegate (PendingItem item)
                {
                    return ThreatActions.RetryPending(CurrentSettings, item);
                });
                if (left > 0) AppLog.Warn("Cuarentena pendiente: " + left + " archivo(s) siguen en uso.");
                else AppLog.Ok("Cuarentena pendiente completada.");
            }
            catch (Exception ex)
            {
                AppLog.Warn("Cuarentena pendiente: " + ex.Message);
            }
        }

        /// <summary>
        /// Carpetas vigiladas (<see cref="AppPaths.EffectiveMonitorPaths(AppSettings)"/>) más
        /// las raíces de los discos USB conectados. Se lee todo dentro del candado,
        /// así quien aplica el último ve el estado más reciente.
        /// </summary>
        private void ApplyMonitorPaths()
        {
            try
            {
                lock (_monitorPathsSync)
                {
                    AppSettings settings = CurrentSettings;
                    if (_monitor == null || settings == null || !settings.OnAccessEnabled || !_monitor.IsRunning) return;
                    IList<string> usbRoots = _usb == null ? null : _usb.ConnectedRoots;
                    _monitor.UpdatePaths(RemovableDriveWatcher.MergeRoots(AppPaths.EffectiveMonitorPaths(settings), usbRoots));
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Carpetas vigiladas: " + ex.Message);
            }
        }

        private AppSettings GuardSettings
        {
            get
            {
                lock (_guardSettingsSync) { return _guardSettings ?? CurrentSettings; }
            }
        }

        /// <summary>
        /// Hilo propio del anti-ransomware: aplica las carpetas vigiladas y la activación
        /// cada 10 s. Es independiente de clamd y de la protección al acceder: activar,
        /// desactivar o cambiar carpetas no espera a que clamd arranque.
        /// </summary>
        private Task<bool> PrepareDefenderAsync()
        {
            return Task.Run(delegate
            {
                try
                {
                    return Defender.Prepare(CurrentSettings, null);
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Preparación de Windows Defender: " + ex.Message);
                    return false;
                }
            });
        }

        private void SuperviseRansomware()
        {
            CancellationToken token = _stop.Token;
            while (!token.IsCancellationRequested)
            {
                try
                {
                    RefreshGuardSettings();
                    // Los archivos trampa solo van en las carpetas de siempre: no en AppData,
                    // Inicio ni ProgramData (vigilancia ampliada).
                    _ransomware.UpdateRoots(AppPaths.BaseMonitorPaths(GuardSettings));
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Anti-ransomware: " + ex.Message);
                }
                if (token.WaitHandle.WaitOne(TimeSpan.FromSeconds(10))) break;
            }
        }

        // Relee settings.json para el anti-ransomware si cambió (solo lectura: no toca clamd.conf).
        private void RefreshGuardSettings()
        {
            try
            {
                if (!File.Exists(AppPaths.SettingsFile)) return;
                DateTime write = File.GetLastWriteTimeUtc(AppPaths.SettingsFile);
                lock (_guardSettingsSync)
                {
                    if (write == _guardSettingsWriteUtc && _guardSettings != null) return;
                }
                AppSettings fresh = AppSettings.Load();
                lock (_guardSettingsSync)
                {
                    _guardSettings = fresh;
                    _guardSettingsWriteUtc = write;
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Anti-ransomware: no se pudo recargar la configuración: " + ex.Message);
            }
        }

        private static string ReadTextOrEmpty(string path)
        {
            try { return File.Exists(path) ? File.ReadAllText(path) : ""; }
            catch { return ""; }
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
                lock (_settingsSync) { _settings = fresh; }
                _settingsWriteUtc = write;
                if (_dns != null && DnsSettingsChanged(previous, fresh)) _dns.Wake();
                string confBefore = ReadTextOrEmpty(AppPaths.ClamdConf);
                ClamAv.WriteConfigs(fresh);
                bool confChanged = ReadTextOrEmpty(AppPaths.ClamdConf) != confBefore;

                if (_clamd != null && (portChanged || confChanged))
                {
                    if (portChanged) AppLog.Info("El puerto de clamd cambió; se reinicia el motor.");
                    else AppLog.Info("La configuración del motor cambió; se reinicia clamd.");
                    _clamd.Restart();
                }
                AppLog.Info("Configuración recargada.");
            }
            catch (Exception ex)
            {
                AppLog.Warn("No se pudo recargar la configuración: " + ex.Message);
            }
        }

        private static bool DnsSettingsChanged(AppSettings a, AppSettings b)
        {
            if (a == null || b == null) return true;
            return a.DnsProtectionEnabled != b.DnsProtectionEnabled ||
                !string.Equals(a.DnsProvider, b.DnsProvider, StringComparison.Ordinal) ||
                !string.Equals(a.DnsCustomV4, b.DnsCustomV4, StringComparison.Ordinal) ||
                !string.Equals(a.DnsCustomV6, b.DnsCustomV6, StringComparison.Ordinal);
        }

        protected override void OnStop()
        {
            AppLog.Info("Servicio residente deteniéndose...");
            try
            {
                if (_stop != null) _stop.Cancel();
                if (_monitor != null) _monitor.Stop();
                StopProcessStartWatcher();
                if (_usb != null) _usb.Stop();
                if (_usbRemoval != null) _usbRemoval.Dispose();
                if (_ransomware != null) _ransomware.Stop();
                if (_ransomwareRoots != null) _ransomwareRoots.Join(TimeSpan.FromSeconds(5));
                if (_updater != null) _updater.Stop();
                if (_scheduled != null) _scheduled.Stop();
                if (_startup != null) _startup.Stop();
                // El DNS se queda como está: la protección sigue al volver a arrancar.
                if (_dns != null) _dns.Stop(TimeSpan.FromSeconds(10));
                if (_clamd != null) _clamd.Stop();
                if (_supervisor != null) _supervisor.Join(TimeSpan.FromSeconds(15));
                // Por si el supervisor lo creó mientras se paraba.
                StopProcessStartWatcher();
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
}
