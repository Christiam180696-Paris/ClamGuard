using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    public sealed class MainForm : Form
    {
        private AppSettings _settings;
        private CancellationTokenSource _operation;
        private bool _busy;
        // Paginas cuya accion larga tiene ocupada la ventana. Si una operacion de la
        // propia ventana toma el estado ocupado, se vacia: el fin de esas acciones
        // ya no libera la ventana.
        private readonly HashSet<PageBase> _pageActions = new HashSet<PageBase>();
        private bool _settingBusyForPage;
        private bool _refreshing;
        private bool _allowClose;

        private NavSidebar _nav;
        private PageHost _pages;

        /// <summary>
        /// Pregunta qué hacer con los cambios sin guardar al salir de una página
        /// (Sí: guardar, No: descartar, Cancelar: quedarse). Público para las pruebas.
        /// </summary>
        public Func<DialogResult> AskUnsaved;

        /// <summary>
        /// Muestra los avisos al cerrar o salir con una tarea en curso. Si es null,
        /// se usa un MessageBox. Público para las pruebas.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        /// <summary>
        /// Corte de los procesos de una detección del análisis manual al conocerse el resultado
        /// (sustituible en las pruebas). Sigue la política: las heurísticas y PUA firmadas no se
        /// cortan hasta que el usuario elige Cuarentena o Borrar en <see cref="ThreatDialog"/>.
        /// </summary>
        public Func<string, string, KillReport> StopProcesses = ProcessTerminator.StopForDetection;

        /// <summary>
        /// Comprueba si el servicio residente está activo; si es null, se consulta
        /// el servicio. Tambien para pruebas.
        /// </summary>
        public Func<bool> ResidentRunningCheck;

        private bool _exiting;

        private const string WaitForActionMessage = "Hay una acción en curso. Espera a que termine y vuelve a intentarlo.";

        private TableLayoutPanel _root;
        private CardPanel _banner;
        private IconBadge _bannerIcon;
        private Label _bannerTitle;
        private Label _bannerText;
        private RoundedButton _bannerButton;

        private Label _lblLastScan;
        private StatusPill _pillResident;
        private Label _lblSigDetail;
        private RoundedButton _btnQuick;
        private RoundedButton _btnResident;
        private RoundedButton _btnSignatures;
        private RoundedButton _btnIoc;
        private Label _lblIocCount;
        private RoundedButton _btnFirewall;
        private RoundedButton _btnAudit;
        private RoundedButton _btnStop;
        private LinkLabel _lnkChoose;
        private LinkLabel _lnkFolders;
        private LinkLabel _lnkSigInfo;

        private ProgressBarEx _progress;
        private Label _lblActivity;
        private Label _lblPercent;
        private Label _lblSummary;
        private RichTextBox _logBox;
        private int _logLines;
        private const int MaxLogLines = 3000;
        private const int TrimLogLines = 1000;
        private readonly System.Collections.Concurrent.ConcurrentQueue<KeyValuePair<LogLevel, string>> _pendingLog =
            new System.Collections.Concurrent.ConcurrentQueue<KeyValuePair<LogLevel, string>>();
        private int _logFlushScheduled;
        // Hilo que crea la ventana: antes de que exista su identificador, solo ese hilo
        // escribe directamente en el registro (otro hilo crearia los controles en el suyo).
        private readonly int _uiThreadId = Thread.CurrentThread.ManagedThreadId;
        private Font _logFont;
        private Font _logFontBold;

        private NotifyIcon _tray;
        // El último aviso de la bandeja fue el de una amenaza (al pulsarlo se abre el Historial).
        private bool _balloonShowsThreat;
        // El último aviso de la bandeja es de una novedad del arranque: al pulsarlo se abre su lista.
        private bool _balloonShowsStartup;
        // Último evento del arranque ya avisado (también se guarda en el estado).
        private long _lastStartupShown;
        // El último aviso de la bandeja es de la protección DNS: al pulsarlo se abre Ajustes.
        private bool _balloonShowsDns;
        // Hora (DnsEventUtc) del último aviso DNS ya mostrado (también se guarda en el estado).
        private string _lastDnsShown;

        /// <summary>
        /// Para pruebas: si no es null, los avisos de novedades del arranque se le pasan
        /// (título, texto, icono) en lugar de mostrarse en la bandeja.
        /// </summary>
        public Action<string, string, ToolTipIcon> BalloonHook;
        private ToolStripMenuItem _trayResidentItem;
        private ToolStripMenuItem _trayScanItem;
        private ToolStripMenuItem _trayStateItem;
        // Recomendación de reiniciar mientras hay cuarentena pendiente (oculta si no la hay).
        private ToolStripMenuItem _trayPendingItem;
        private int _pendingShown;
        private ToolStripMenuItem _trayUninstallItem;
        private System.Windows.Forms.Timer _trayTimer;
        private Icon _trayActiveIcon;
        private Icon _trayIdleIcon;
        private Icon _trayAttentionIcon;
        private Icon _trayDangerIcon;
        private bool _trayHintShown;
        // Hay una actualización de firmas de la propia ventana en curso.
        private bool _updatingSignatures;
        // ClamAV está instalado y hay firmas: el aviso de antigüedad puede ocupar la franja.
        private bool _signaturesReady;
        // La franja superior muestra ahora el aviso de antigüedad de las firmas.
        private bool _bannerAge;
        // Texto normal de la tarjeta Firmas (fecha y tamaño), sin aviso.
        private string _sigDetailNormal = string.Empty;
        private bool _startUninstall;
        private ResidentState _lastResidentState = ResidentState.Unknown;
        private string _initialScanPath;
        private string _lastThreatSeen;
        private readonly CancellationTokenSource _channelCts = new CancellationTokenSource();

        public MainForm() : this(false, null, false)
        {
        }

        public MainForm(bool startUninstall) : this(startUninstall, null, false)
        {
        }

        public MainForm(bool startUninstall, string initialScanPath) : this(startUninstall, initialScanPath, false)
        {
        }

        private readonly bool _startInTray;

        public MainForm(bool startUninstall, string initialScanPath, bool startInTray)
        {
            _startInTray = startInTray;
            _startUninstall = startUninstall;
            _initialScanPath = initialScanPath;
            _settings = AppSettings.Load();
            AppPaths.EnsureLayout();
            // Se guarda la configuración en el primer arranque: si no, el servicio
            // (que se ejecuta como SYSTEM) calcularía otras carpetas por defecto.
            if (!File.Exists(AppPaths.SettingsFile) && Elevation.IsElevated) _settings.Save();
            AppLog.Init("clamguard");
            L10n.Load(_settings.Language);
            AppState initialState = StateStore.Load();
            _lastThreatSeen = initialState.LastThreatUtc;
            _lastStartupShown = initialState.LastStartupEventShown;
            _lastDnsShown = initialState.DnsEventShownUtc;
            BuildUi();
            TrySetIcon();
            CreateTray();
            if (startInTray)
            {
                // Al iniciar sesión: sin parpadeo de la ventana ni globo de aviso.
                Opacity = 0;
                ShowInTaskbar = false;
                _trayHintShown = true;
            }
            Shown += delegate
            {
                AppendLog(LogLevel.Info, L10n.T("ClamGuard {0} iniciado.", AppPaths.ProductVersion));
                RefreshStatusAsync();
                LogDefenderStatusAsync();
                Task.Run(delegate
                {
                    Defender.RecoverIfNeeded(new Action<LogLevel, string>(LogFromAnyThread));
                });
                AppSettings startupSettings = _settings;
                bool startingForUninstall = _startUninstall;
                Task.Run(delegate
                {
                    // Abierto para desinstalar: no se reinstala nada ni se activa el residente.
                    if (startingForUninstall) return;
                    // Mueve el servicio de versiones anteriores a Archivos de programa
                    // y actualiza el registro de desinstalación y el menú contextual.
                    Deployment.OnGuiStartup(startupSettings, new Action<LogLevel, string>(LogFromAnyThread));
                    // La protección residente debe estar siempre activa.
                    try
                    {
                        bool residentOk;
                        string residentMessage = ResidentService.EnsureActive(out residentOk);
                        if (residentMessage != null)
                        {
                            LogFromAnyThread(residentOk ? LogLevel.Ok : LogLevel.Warn, residentMessage);
                            try { BeginInvoke(new Action(RefreshStatusAsync)); } catch { }
                        }
                    }
                    catch (Exception ex)
                    {
                        AppLog.Warn("Protección residente: " + ex.Message);
                    }
                    // Actualización diaria silenciosa: ClamGuard, ClamAV y firmas.
                    // Al iniciar sesión se espera un poco a que haya red.
                    if (_startInTray) Thread.Sleep(TimeSpan.FromSeconds(60));
                    RunDailyUpdate();
                });
                if (!startingForUninstall) StartDailyTimer();

                GuiChannel.StartServer(delegate(string path)
                {
                    if (IsDisposed) return;
                    try { BeginInvoke(new Action(delegate { ScanFromShell(path); })); } catch { }
                }, delegate
                {
                    // Se ha vuelto a abrir ClamGuard con esta ventana ya abierta
                    // (por ejemplo, oculta en la bandeja): se muestra.
                    if (IsDisposed) return;
                    try { BeginInvoke(new Action(ShowFromTray)); } catch { }
                }, _channelCts.Token);

                if (_startUninstall)
                {
                    // Con --tray la ventana arranca invisible (Opacity 0): se muestra
                    // antes para que el diálogo no tenga un dueño invisible.
                    BeginInvoke(new Action(delegate { ShowFromTray(); ShowUninstall(); }));
                }
                else if (!string.IsNullOrEmpty(_initialScanPath))
                {
                    string path = _initialScanPath;
                    _initialScanPath = null;
                    BeginInvoke(new Action(delegate { ScanFromShell(path); }));
                }
                else if (_startInTray)
                {
                    BeginInvoke(new Action(HideToTray));
                }
            };
        }

        // ------------------------------------------------------------------
        // Actualización diaria silenciosa (DailyUpdate)
        // ------------------------------------------------------------------

        private System.Windows.Forms.Timer _dailyTimer;
        private readonly CancellationTokenSource _dailyCts = new CancellationTokenSource();

        /// <summary>
        /// Cada 15 minutos se comprueba si toca (cambio de día o reintento tras un
        /// fallo): así un equipo que no se apaga también se actualiza a diario.
        /// </summary>
        private void StartDailyTimer()
        {
            _dailyTimer = new System.Windows.Forms.Timer();
            _dailyTimer.Interval = 15 * 60 * 1000;
            _dailyTimer.Tick += delegate
            {
                if (_startUninstall) return;
                Task.Run(delegate { RunDailyUpdate(); });
            };
            _dailyTimer.Start();
            FormClosed += delegate
            {
                try { _dailyTimer.Stop(); } catch { }
                try { _dailyCts.Cancel(); } catch { }
            };
        }

        /// <summary>Se ejecuta fuera del hilo de la interfaz.</summary>
        private void RunDailyUpdate()
        {
            try
            {
                AppSettings settings = AppSettings.Load();
                DailyUpdateResult result = DailyUpdate.Run(settings, _dailyCts.Token,
                    new Action<LogLevel, string>(LogFromAnyThread), delegate { return _busy; });
                if (IsDisposed) return;
                if (result.RestartRequired)
                {
                    BeginInvoke(new Action(RestartAfterUpdate));
                    return;
                }
                BeginInvoke(new Action(RefreshStatusAsync));
                if (result.Offer != null)
                {
                    // Una versión que no se instala sola se ofrece como antes, una vez.
                    UpdateInfo offer = result.Offer;
                    LogFromAnyThread(LogLevel.Ok, "Nueva versión disponible: " + offer.Version);
                    BeginInvoke(new Action(delegate { OfferUpdate(offer); }));
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn("Actualización diaria: " + ex.Message);
            }
        }

        /// <summary>
        /// Se instaló una versión nueva en Archivos de programa: se abre la nueva
        /// (que espera a que esta se cierre) y esta se cierra.
        /// </summary>
        private void RestartAfterUpdate()
        {
            if (IsDisposed) return;
            // Ya no se comprueba nada más en esta versión: la nueva se encarga.
            if (_dailyTimer != null) _dailyTimer.Stop();
            if (!CanRestartNow())
            {
                // Hay un análisis, una ventana abierta o cambios sin guardar en
                // Ajustes: se reinicia cuando terminen.
                System.Windows.Forms.Timer retry = new System.Windows.Forms.Timer();
                retry.Interval = 30000;
                retry.Tick += delegate { retry.Stop(); retry.Dispose(); RestartAfterUpdate(); };
                retry.Start();
                return;
            }
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(Deployment.InstalledExe,
                    (Visible && Opacity >= 1 ? string.Empty : "--tray ") + "--after-update");
                psi.UseShellExecute = false;
                psi.WorkingDirectory = Deployment.InstallDir;
                Process.Start(psi);
            }
            catch (Exception ex)
            {
                AppendLog(LogLevel.Warn, "ClamGuard se actualizó; ábrelo de nuevo para usar la versión nueva (" + ex.Message + ").");
                return;
            }
            try { _tray.Visible = false; } catch { }
            _allowClose = true;
            Close();
        }

        private void TrySetIcon()
        {
            try
            {
                Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch
            {
            }
        }

        // ------------------------------------------------------------------
        // Icono en el área de notificación (bandeja del sistema)
        // ------------------------------------------------------------------

        [DllImport("user32.dll", CharSet = CharSet.Auto)]
        private static extern bool DestroyIcon(IntPtr handle);

        private void CreateTray()
        {
            _trayActiveIcon = BuildTrayIcon(Color.FromArgb(34, 197, 94));
            _trayIdleIcon = BuildTrayIcon(Color.FromArgb(148, 163, 184));
            _trayAttentionIcon = BuildTrayIcon(Color.FromArgb(245, 158, 11));
            _trayDangerIcon = BuildTrayIcon(Color.FromArgb(220, 38, 38));

            ContextMenuStrip menu = new ContextMenuStrip();
            menu.ShowImageMargin = false;
            menu.Font = Theme.Ui(9f, FontStyle.Regular);

            ToolStripMenuItem open = new ToolStripMenuItem("Abrir ClamGuard");
            open.Font = new Font(menu.Font.FontFamily, menu.Font.Size, FontStyle.Bold);
            open.Click += delegate { ShowFromTray(); };
            menu.Items.Add(open);

            _trayScanItem = new ToolStripMenuItem("Análisis rápido");
            _trayScanItem.Click += delegate { TrayQuickScan(); };
            menu.Items.Add(_trayScanItem);

            menu.Items.Add(new ToolStripSeparator());

            _trayStateItem = new ToolStripMenuItem("Protección residente: desconocida");
            _trayStateItem.Enabled = false;
            menu.Items.Add(_trayStateItem);

            _trayPendingItem = new ToolStripMenuItem(PendingRestartText);
            _trayPendingItem.Visible = false;
            _trayPendingItem.Click += delegate { ShowFromTray(); ShowHistory(); };
            menu.Items.Add(_trayPendingItem);

            _trayResidentItem = new ToolStripMenuItem("Activar protección residente");
            _trayResidentItem.Click += delegate { TrayResidentAction(); };
            menu.Items.Add(_trayResidentItem);

            menu.Items.Add(new ToolStripSeparator());

            _trayUninstallItem = new ToolStripMenuItem("Desinstalar ClamGuard…");
            _trayUninstallItem.Click += delegate { TrayUninstall(); };
            menu.Items.Add(_trayUninstallItem);

            ToolStripMenuItem exit = new ToolStripMenuItem("Salir de ClamGuard");
            exit.Click += delegate { TrayExit(); };
            menu.Items.Add(exit);

            _tray = new NotifyIcon();
            _tray.Text = L10n.T("ClamGuard");
            _tray.Icon = _trayIdleIcon != null ? _trayIdleIcon : SystemIcons.Application;
            _tray.ContextMenuStrip = menu;
            L10n.Apply(menu);
            _tray.Visible = true;
            _tray.DoubleClick += delegate { ShowFromTray(); };
            _tray.BalloonTipClicked += delegate
            {
                ShowFromTray();
                NavigateForBalloon();
            };

            _trayTimer = new System.Windows.Forms.Timer();
            _trayTimer.Interval = 7000;
            _trayTimer.Tick += delegate
            {
                if (IsDisposed) return;
                RefreshSignatureAge();
                ApplyResidentState(ResidentService.GetState());
                // Primero el arranque: así una amenaza del arranque solo muestra su propio globo.
                CheckStartupNotifications();
                CheckThreatNotification();
                CheckPendingQuarantine();
                CheckDnsNotification();
                RefreshVisibleDnsCard();
            };
            _trayTimer.Start();

            UpdateTray(ResidentService.GetState());
        }

        /// <summary>
        /// Genera el icono de la bandeja con un punto de color sobre el icono de
        /// la aplicación: verde (protegido), ámbar (atención), rojo (firmas
        /// desactualizadas) o gris (residente inactivo).
        /// </summary>
        private static Icon BuildTrayIcon(Color dot)
        {
            try
            {
                using (Bitmap bitmap = new Bitmap(32, 32))
                {
                    using (Graphics g = Graphics.FromImage(bitmap))
                    {
                        g.Clear(Color.Transparent);
                        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                        try
                        {
                            using (Icon baseIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath))
                            {
                                if (baseIcon != null) g.DrawIcon(baseIcon, new Rectangle(0, 0, 32, 32));
                            }
                        }
                        catch
                        {
                        }

                        using (Brush brush = new SolidBrush(dot))
                            g.FillEllipse(brush, 19, 19, 13, 13);
                        using (Pen pen = new Pen(Color.White, 2f))
                            g.DrawEllipse(pen, 19, 19, 13, 13);
                    }

                    IntPtr handle = bitmap.GetHicon();
                    try
                    {
                        using (Icon temp = Icon.FromHandle(handle))
                        {
                            return (Icon)temp.Clone();
                        }
                    }
                    finally
                    {
                        DestroyIcon(handle);
                    }
                }
            }
            catch
            {
                return (Icon)SystemIcons.Application.Clone();
            }
        }

        private void UpdateTray(ResidentState state)
        {
            if (_tray == null || IsDisposed) return;
            bool running = state == ResidentState.Running;
            SignatureFreshness freshness;
            int days;
            string problem = ProtectionProblem(out freshness, out days);
            // El punto verde solo aparece si la protección funciona de verdad.
            bool active = running && problem == null;
            string signatureWarning = SignatureAge.Describe(freshness, days);
            try
            {
                Icon icon;
                if (freshness == SignatureFreshness.Stale) icon = _trayDangerIcon;
                else if (active) icon = _trayActiveIcon;
                else if (running || freshness == SignatureFreshness.Aging) icon = _trayAttentionIcon;
                else icon = _trayIdleIcon;
                _tray.Icon = icon ?? _trayIdleIcon;
                string text;
                if (signatureWarning != null) text = "ClamGuard · " + signatureWarning;
                else
                    text = L10n.Tr(active
                        ? "ClamGuard · Protección residente activa"
                        : (running ? "ClamGuard · Protección con problemas" : "ClamGuard · Protección residente inactiva"));
                // NotifyIcon.Text no admite más de 63 caracteres.
                if (text.Length > 63) text = text.Substring(0, 62) + "…";
                _tray.Text = text;

                if (_trayStateItem != null)
                {
                    _trayStateItem.Text = L10n.T("Protección residente: ") + ResidentService.DescribeState(state);
                }
                if (_trayResidentItem != null)
                {
                    _trayResidentItem.Text = state == ResidentState.Running
                        ? "Detener protección residente"
                        : (state == ResidentState.NotInstalled
                            ? "Instalar protección residente"
                            : "Activar protección residente");
                    _trayResidentItem.Enabled = !_busy &&
                        state != ResidentState.StartPending && state != ResidentState.StopPending;
                }
                if (_trayScanItem != null) _trayScanItem.Enabled = !_busy;
                if (_trayUninstallItem != null) _trayUninstallItem.Enabled = !_busy;
            }
            catch
            {
            }

            if (active && _lastResidentState != ResidentState.Running && !Visible && !_trayHintShown)
            {
                _trayHintShown = true;
                ShowTrayBalloon("ClamGuard",
                    "La protección residente está activa. ClamGuard sigue analizando en segundo plano.");
            }
            _lastResidentState = state;
        }

        private void ShowTrayBalloon(string title, string text)
        {
            _balloonShowsThreat = false;
            _balloonShowsStartup = false;
            try
            {
                if (_tray == null) return;
                _tray.BalloonTipTitle = L10n.Tr(title);
                _tray.BalloonTipText = L10n.Tr(text);
                _tray.BalloonTipIcon = ToolTipIcon.Info;
                _tray.ShowBalloonTip(5000);
            }
            catch
            {
            }
        }

        /// <summary>
        /// Tras pulsar un aviso de la bandeja: el de una amenaza lleva al Historial y el
        /// de una novedad del arranque, a la lista «Inicio de Windows» del Historial.
        /// </summary>
        public void NavigateForBalloon()
        {
            if (IsDisposed) return;
            if (_balloonShowsDns)
            {
                ShowSettings(SettingsSection.Dns);
            }
            else if (_balloonShowsStartup)
            {
                if (!NavigateTo("history", true)) return;
                HistoryPage history = _pages == null ? null : _pages.Get("history") as HistoryPage;
                if (history != null) history.ShowStartupEvents();
            }
            else if (_balloonShowsThreat)
            {
                ShowHistory();
            }
        }

        private void ShowFromTray()
        {
            try
            {
                Opacity = 1;
                ShowInTaskbar = true;
                if (!Visible) Show();
                if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                FitToWorkingArea(false);
                Activate();
                BringToFront();
            }
            catch
            {
            }
        }

        private void HideToTray()
        {
            // Con cambios sin guardar en Ajustes (aunque no sea la página actual) se
            // pregunta antes; Cancelar deja la ventana abierta.
            if (!ConfirmPendingSettings()) return;
            Hide();
            ShowInTaskbar = false;
            if (!_trayHintShown)
            {
                _trayHintShown = true;
                ShowTrayBalloon("ClamGuard sigue activo",
                    "La protección residente continúa en segundo plano. Usa el icono de la bandeja para volver a abrir ClamGuard.");
            }
        }

        private void TrayQuickScan()
        {
            ShowFromTray();
            // El progreso se ve en Panel; los cambios de Ajustes se conservan.
            if (!_busy) NavigateTo("panel", false);
            QuickScan_Click(null, EventArgs.Empty);
        }

        private void TrayResidentAction()
        {
            ShowFromTray();
            Resident_Click(null, EventArgs.Empty);
        }

        private void TrayUninstall()
        {
            if (_busy) return;
            ShowFromTray();
            ShowUninstall();
        }

        private bool IsResidentRunning()
        {
            Func<bool> check = ResidentRunningCheck;
            return check != null ? check() : ResidentService.IsRunning();
        }

        private async void TrayExit()
        {
            // Mientras se pregunta o se espera, un segundo Salir no empieza otra salida.
            if (_exiting) return;
            _exiting = true;
            try
            {
                await TrayExitCore();
            }
            finally
            {
                _exiting = false;
            }
        }

        private async Task TrayExitCore()
        {
            // Una acción de página que no se puede cancelar (cortafuegos, auditoría,
            // servicio) o una restauración de la cuarentena: hay que esperar.
            if (PageWorkBlocksExit())
            {
                AskUser(null, WaitForActionMessage, "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            // Tambien con trabajo de pagina que se puede cancelar sin ocupar la
            // aplicacion (SFC, DISM): se pregunta, y se cancela solo cuando ya es
            // seguro que se sale (tras la pregunta del residente, si la hay).
            bool cancelWork = false;
            if (_busy || PageWorkCancellable())
            {
                DialogResult busyAnswer = AskUser(null, BusyExitMessage(true),
                    "Salir de ClamGuard", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (busyAnswer != DialogResult.Yes) return;
                cancelWork = true;
            }
            else if (!ConfirmPendingSettings())
            {
                return;
            }

            if (IsResidentRunning())
            {
                // Salir de la ventana ya no detiene la protección: el residente es
                // un servicio de Windows y sigue funcionando sin la interfaz.
                // Por Ask (sustituible en pruebas); Msg.Show propone «Sí» (el primero).
                DialogResult answer = AskUser(null,
                    "La protección residente es un servicio de Windows y seguirá activa aunque cierres ClamGuard.\n\n" +
                    "Sí: salir y mantener la protección (recomendado).\n" +
                    "No: detener la protección residente y salir (se volverá a activar al abrir ClamGuard o al iniciar sesión).\n" +
                    "Cancelar: no salir.",
                    "Salir de ClamGuard", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
                // Cancelar: no se sale y SFC, DISM o el análisis siguen en marcha.
                if (answer == DialogResult.Cancel) return;
                // Mientras se preguntaba pudo empezar otra acción de página.
                if (PageWorkBlocksExit())
                {
                    AskUser(null, WaitForActionMessage, "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                if (cancelWork) CancelExitWork();
                if (answer == DialogResult.Yes)
                {
                    _allowClose = true;
                    Close();
                    return;
                }

                // Detener el servicio ocupa la ventana: antes deben terminar las
                // acciones de página canceladas, o SetBusy las olvidaría en marcha.
                if (!await WaitForPageActionsAsync())
                {
                    AskUser(null, WaitForActionMessage, "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                // Mientras se esperaba pudo empezar una operación de la ventana.
                if (_operation != null) return;
                SetBusy(true, "Deteniendo el servicio residente…", false);
                string error = string.Empty;
                bool ok = false;
                try
                {
                    ok = await Task.Run(delegate { return ResidentService.Stop(out error); });
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }
                SetBusy(false, "Listo.", false);
                if (!ok)
                {
                    AppendLog(LogLevel.Error, error);
                    Msg.Show(error, "Protección residente", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return;
                }
                AppendLog(LogLevel.Ok, "Protección residente detenida.");
            }
            else if (cancelWork)
            {
                CancelExitWork();
            }

            _allowClose = true;
            Close();
        }

        /// <summary>Se sale de verdad: se cancela la operación y las acciones de las páginas.</summary>
        private void CancelExitWork()
        {
            if (_operation != null)
            {
                try { _operation.Cancel(); } catch { }
            }
            CancelPageActions();
        }

        private async void LogDefenderStatusAsync()
        {
            DefenderStatus status = null;
            try
            {
                status = await Task.Run(delegate { return Defender.Query(); });
            }
            catch
            {
            }
            if (IsDisposed || status == null) return;

            // Lo normal y recomendado es que Defender y ClamGuard protejan a la vez.
            // Solo se avisa si Defender está instalado con el tiempo real apagado.
            bool realTimeOff = status.Present && !status.RealTimeEnabled;
            AppendLog(realTimeOff ? LogLevel.Warn : LogLevel.Info,
                "Windows Defender: " + Defender.Describe(status) + ".");
            if (status.Present && status.RealTimeEnabled && ResidentService.IsRunning())
                AppendLog(LogLevel.Info, "Windows Defender y ClamGuard protegen a la vez (configuración recomendada).");
        }

        private void BuildUi()
        {
            SuspendLayout();
            Text = L10n.T("ClamGuard — Antivirus ClamAV");
            BackColor = Theme.Background;
            ClientSize = new Size(1320, 800);
            MinimumSize = new Size(1200, 640);
            StartPosition = FormStartPosition.CenterScreen;
            // En pantallas pequeñas (por ejemplo, 1366x768) la ventana no se sale:
            // se ajusta al área de trabajo y el registro de actividad se encoge.
            try
            {
                Rectangle area = Screen.PrimaryScreen.WorkingArea;
                Size outer = SizeFromClientSize(ClientSize);
                if (outer.Height > area.Height || outer.Width > area.Width)
                    Size = new Size(Math.Min(outer.Width, area.Width), Math.Min(outer.Height, area.Height));
            }
            catch
            {
            }
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            DoubleBuffered = true;
            KeyPreview = true;

            _root = new TableLayoutPanel();
            _root.Dock = DockStyle.Fill;
            _root.BackColor = Theme.Background;
            // La cabecera y los márgenes laterales los pone el anfitrión de páginas.
            _root.Padding = new Padding(0, 4, 0, 0);
            _root.ColumnCount = 1;
            _root.RowCount = 4;
            _root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            _root.RowStyles.Add(new RowStyle(SizeType.Absolute, 0f));
            _root.RowStyles.Add(new RowStyle(SizeType.Absolute, CardHeight * 2 + 12));
            _root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            _root.RowStyles.Add(new RowStyle(SizeType.Absolute, 28f));

            _banner = BuildBanner();
            _root.Controls.Add(_banner, 0, 0);

            TableLayoutPanel cards = new TableLayoutPanel();
            cards.Dock = DockStyle.Fill;
            cards.BackColor = Theme.Background;
            cards.Margin = new Padding(0);
            // 3 columnas x 2 filas: con 6 columnas las tarjetas eran tan estrechas
            // que títulos, descripciones y botones se cortaban (más aún en inglés).
            cards.ColumnCount = 3;
            cards.RowCount = 2;
            for (int i = 0; i < 3; i++)
                cards.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.333f));
            // Filas proporcionales (no absolutas): al escalar por DPI, TableLayoutPanel
            // no escala la ultima fila absoluta como las demas y la segunda fila de
            // tarjetas se cortaba al 125 %. La altura total la fija la fila de _root.
            cards.RowStyles.Add(new RowStyle(SizeType.Percent, CardHeight + 12));
            cards.RowStyles.Add(new RowStyle(SizeType.Percent, CardHeight));

            CardPanel scanCard = BuildScanCard();
            scanCard.Margin = new Padding(0, 0, 10, 12);
            CardPanel residentCard = BuildResidentCard();
            residentCard.Margin = new Padding(0, 0, 10, 12);
            CardPanel signatureCard = BuildSignatureCard();
            signatureCard.Margin = new Padding(0, 0, 0, 12);
            CardPanel iocCard = BuildIocCard();
            iocCard.Margin = new Padding(0, 0, 10, 0);
            CardPanel firewallCard = BuildFirewallCard();
            firewallCard.Margin = new Padding(0, 0, 10, 0);
            CardPanel auditCard = BuildAuditCard();
            auditCard.Margin = new Padding(0, 0, 0, 0);
            cards.Controls.Add(scanCard, 0, 0);
            cards.Controls.Add(residentCard, 1, 0);
            cards.Controls.Add(signatureCard, 2, 0);
            cards.Controls.Add(iocCard, 0, 1);
            cards.Controls.Add(firewallCard, 1, 1);
            cards.Controls.Add(auditCard, 2, 1);
            _root.Controls.Add(cards, 0, 1);
            // La fila absoluta de las tarjetas no siempre la escala WinForms (_root
            // vive dentro de la pagina Panel): se ajusta a la escala real que tienen
            // los controles de las tarjetas para que la segunda fila no se corte.
            _root.Layout += delegate { FitCardRows(); };

            CardPanel activity = BuildActivityCard();
            _root.Controls.Add(activity, 0, 2);

            _root.Controls.Add(BuildFooter(), 0, 3);

            BuildNavigation();

            KeyDown += delegate(object sender, KeyEventArgs e)
            {
                // Escape detiene la operación en curso desde cualquier página; si no
                // hay, la acción cancelable de la página actual (búsqueda de IOC).
                if (e.KeyCode != Keys.Escape) return;
                if (_operation != null) StopOperation();
                else if (_pages != null && _pages.Current != null) _pages.Current.CancelActionByUser();
            };
            FormClosing += OnFormClosing;

            ResumeLayout(true);
            PerformLayout();
        }

        // ------------------------------------------------------------------
        // Menú lateral y páginas
        // ------------------------------------------------------------------

        /// <summary>Páginas de la ventana (también para las pruebas).</summary>
        public PageHost Pages { get { return _pages; } }

        /// <summary>Menú lateral (también para las pruebas).</summary>
        public NavSidebar Nav { get { return _nav; } }

        private void BuildNavigation()
        {
            AskUnsaved = delegate
            {
                return Msg.Show(this, "Hay cambios sin guardar en Ajustes.\n\n¿Quieres guardarlos?", "Ajustes",
                    MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            };

            _nav = new NavSidebar();
            _nav.AddItem("panel", Theme.GlyphShield, "Panel", true);
            _nav.AddItem("firewall", Theme.GlyphLock, "Cortafuegos", true);
            _nav.AddItem("quarantine", Theme.GlyphQuarantine, "Cuarentena", true);
            _nav.AddItem("ioc", Theme.GlyphSearch, "IOC", true);
            _nav.AddItem("audit", Theme.GlyphAudit, "Auditoría", true);
            _nav.AddItem("history", Theme.GlyphHistory, "Historial", true);
            _nav.AddItem("tools", Theme.GlyphTools, "Herramientas", true);
            _nav.AddSeparator();
            _nav.AddItem("settings", Theme.GlyphSettings, "Ajustes", true);
            _nav.AddItem("about", Theme.GlyphInfo, "Acerca de", true);
            _nav.ItemClicked += OnNavItemClicked;

            _pages = new PageHost();
            RegisterPage("panel", delegate
            {
                DashboardPage page = new DashboardPage(_root);
                page.Subtitle = "Protección antivirus con el motor ClamAV";
                return page;
            });
            RegisterPage("firewall", delegate { return new FirewallPage(); });
            RegisterPage("quarantine", delegate
            {
                QuarantinePage page = new QuarantinePage();
                // Como al cerrar el antiguo dialogo: el estado refleja la cuarentena.
                page.QuarantineChanged = delegate { RefreshStatusAsync(); };
                return page;
            });
            RegisterPage("ioc", delegate
            {
                IocPage page = new IocPage();
                // Tras descargar indicadores, la tarjeta del Panel muestra la cifra nueva.
                page.IndicatorsChanged = delegate { UpdateIocCount(); };
                return page;
            });
            RegisterPage("audit", delegate { return new AuditPage(); });
            RegisterPage("history", delegate { return new HistoryPage(); });
            // Las herramientas ejecutan utilidades de Windows y limpian este equipo:
            // el motor de limpieza se crea al analizar o limpiar, no al abrir la página.
            RegisterPage("tools", delegate
            {
                return new ToolsPage(new RealToolRunner(), delegate { return new CleanupEngine(CleanupRoots.ForThisComputer()); });
            });
            RegisterPage("about", delegate { return new AboutPage(); });
            RegisterPage("settings", CreateSettingsPage);

            // El que rellena va primero para que el menú se acople a la izquierda.
            Controls.Add(_pages);
            Controls.Add(_nav);
            NavigateTo("panel", false);
        }

        private PageBase CreateSettingsPage()
        {
            SettingsPageActions actions = new SettingsPageActions();
            actions.Saved = delegate
            {
                _settings = AppSettings.Load();
                AppendLog(LogLevel.Ok, "Configuración guardada. El residente la aplicará automáticamente.");
                RefreshStatusAsync();
            };
            actions.CheckUpdates = delegate { CheckUpdates(); };
            actions.RequestUninstall = delegate { ShowUninstall(); };
            actions.OpenQuarantine = delegate { ShowQuarantine(); };
            return new SettingsPage(_settings, actions);
        }

        /// <summary>
        /// Registra una página. Una acción larga de cualquier página (por ejemplo,
        /// iniciar o detener el servicio desde Ajustes) ocupa la ventana: no se
        /// puede empezar un análisis ni reiniciar, y el menú lateral lo muestra.
        /// </summary>
        private void RegisterPage(string key, Func<PageBase> factory)
        {
            _pages.Register(key, delegate
            {
                PageBase page = factory();
                page.ActionRunningHandler = delegate(bool running, string status)
                {
                    OnPageActionRunning(page, running, status);
                };
                return page;
            });
        }

        /// <summary>
        /// Solo se libera la ventana que ocupó la acción de esa página: un fin sin
        /// inicio, o el de una acción cuyo estado ocupado tomó después una operación
        /// de la ventana, se ignora.
        /// </summary>
        private void OnPageActionRunning(PageBase page, bool running, string status)
        {
            if (running)
            {
                // Con la ventana ya ocupada por otra cosa, la página no se adueña de ella.
                if (_busy && _pageActions.Count == 0) return;
                _pageActions.Add(page);
                SetBusyForPage(true, status);
                return;
            }
            if (!_pageActions.Remove(page) || _pageActions.Count > 0) return;
            if (IsDisposed || Disposing) return;
            SetBusyForPage(false, "Listo.");
            RefreshStatusAsync();
        }

        private void SetBusyForPage(bool busy, string status)
        {
            _settingBusyForPage = true;
            try { SetBusy(busy, status, false); }
            finally { _settingBusyForPage = false; }
        }

        private void OnNavItemClicked(object sender, NavEventArgs e)
        {
            if (e.IsPage) NavigateTo(e.Key, true);
        }

        /// <summary>
        /// Cambia de página. Con <paramref name="askIfDirty"/>, si la página actual
        /// tiene cambios sin guardar se pregunta antes (ConfirmLeave); sin él, los
        /// cambios se conservan en su página. Devuelve si se cambió.
        /// </summary>
        public bool NavigateTo(string key, bool askIfDirty)
        {
            if (_pages == null || string.IsNullOrEmpty(key)) return false;
            PageBase current = _pages.Current;
            bool leaving = current != null && !string.Equals(_pages.CurrentKey, key, StringComparison.Ordinal);
            if (askIfDirty && leaving && current.IsDirty && !ConfirmLeave()) return false;
            if (_pages.Show(key) == null) return false;
            _nav.Select(key);
            return true;
        }

        /// <summary>
        /// Si la página actual tiene cambios sin guardar, pregunta qué hacer:
        /// Sí guarda (si no se puede, no se sale), No descarta y Cancelar se queda.
        /// Con una operación en curso no se pregunta ni se guarda: los cambios
        /// siguen pendientes en su página y el reinicio queda bloqueado.
        /// </summary>
        public bool ConfirmLeave()
        {
            PageBase current = _pages == null ? null : _pages.Current;
            if (current == null || !current.IsDirty) return true;
            if (_busy || current.AppBusy) return true;
            DialogResult answer = AskUnsaved != null ? AskUnsaved() : DialogResult.Cancel;
            if (answer == DialogResult.Yes) return current.TrySave();
            if (answer == DialogResult.No)
            {
                current.Discard();
                return true;
            }
            return false;
        }

        /// <summary>Ajustes tiene cambios sin guardar (sea o no la página actual).</summary>
        private bool SettingsHavePendingChanges()
        {
            PageBase settings = _pages == null ? null : _pages.Get("settings");
            return settings != null && settings.IsDirty;
        }

        /// <summary>
        /// Antes de ocultar, desinstalar o cerrar ClamGuard: si Ajustes tiene cambios
        /// sin guardar (aunque no sea la página actual), se muestra y se pregunta.
        /// Con una operación en curso no se pregunta (los cambios siguen pendientes).
        /// </summary>
        private bool ConfirmPendingSettings()
        {
            PageBase settings = _pages == null ? null : _pages.Get("settings");
            if (settings == null || !settings.IsDirty || _busy || settings.AppBusy) return true;
            if (!Visible || Opacity < 1) ShowFromTray();
            if (_pages.Current != settings) NavigateTo("settings", false);
            return ConfirmLeave();
        }

        /// <summary>
        /// Aviso al salir con una tarea en curso; si se va a salir de verdad y
        /// Ajustes tiene cambios sin guardar, dice también que se perderán.
        /// </summary>
        private string BusyExitMessage(bool exiting)
        {
            if (exiting && SettingsHavePendingChanges())
                return "Hay una tarea en curso. Si sales ahora, la tarea se cancelará y se perderán los cambios sin guardar de Ajustes.\n\n¿Salir de todos modos?";
            return "Hay una tarea en curso. Si sales ahora, la tarea se cancelará.\n\n¿Salir de todos modos?";
        }

        private DialogResult AskUser(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> ask = Ask;
            if (ask != null) return ask(text, caption, buttons, icon);
            return owner != null ? Msg.Show(owner, text, caption, buttons, icon) : Msg.Show(text, caption, buttons, icon);
        }

        /// <summary>
        /// Alguna página tiene trabajo en marcha que no se puede cancelar: no se
        /// sale hasta que termine. Público para las pruebas.
        /// </summary>
        public bool PageWorkBlocksExit()
        {
            if (_pages == null) return false;
            foreach (PageBase page in _pages.CreatedPages)
                if (page.BlocksExit) return true;
            return false;
        }

        /// <summary>
        /// Alguna página tiene trabajo en marcha que se puede cancelar (aunque no
        /// ocupe la aplicación, como SFC o DISM): al salir se pregunta y se cancela.
        /// </summary>
        public bool PageWorkCancellable()
        {
            if (_pages == null) return false;
            foreach (PageBase page in _pages.CreatedPages)
                if (page.CanCancelAction) return true;
            return false;
        }

        /// <summary>Cancela las acciones de página que se pueden cancelar.</summary>
        private void CancelPageActions()
        {
            if (_pages == null) return;
            foreach (PageBase page in _pages.CreatedPages)
            {
                try { page.CancelAction(); }
                catch (Exception ex) { AppLog.Error("Cancelar la acción de la página: " + ex.Message); }
            }
        }

        private bool AnyPageActionRunning()
        {
            if (_pages == null) return false;
            foreach (PageBase page in _pages.CreatedPages)
                if (page.ActionRunning || page.BlocksExit) return true;
            return false;
        }

        /// <summary>Espera (hasta 15 s) a que terminen las acciones de página.</summary>
        private async Task<bool> WaitForPageActionsAsync()
        {
            for (int i = 0; i < 150 && AnyPageActionRunning(); i++) await Task.Delay(100);
            return !AnyPageActionRunning();
        }

        // Tambien para pruebas
        public void FitToWorkingAreaNow()
        {
            FitToWorkingArea(false);
        }

        private bool _fitCentered;

        private void FitToWorkingArea()
        {
            FitToWorkingArea(false);
        }

        private void FitToWorkingArea(bool center)
        {
            // Tras escalar por DPI la ventana (y su tamaño mínimo) puede no caber en
            // pantallas pequeñas, por ejemplo 1366x768 al 125 %: se limita al área de trabajo.
            try
            {
                Rectangle area = Screen.FromControl(this).WorkingArea;
                Size min = MinimumSize;
                if (min.Width > area.Width || min.Height > area.Height)
                    MinimumSize = new Size(Math.Min(min.Width, area.Width), Math.Min(min.Height, area.Height));
                if (Width > area.Width || Height > area.Height)
                    Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));
                if (WindowState != FormWindowState.Normal) return;
                if (center)
                {
                    // CenterScreen se calculo con el tamano sin escalar: se recentra ya escalado.
                    Location = new Point(area.Left + (area.Width - Width) / 2, area.Top + (area.Height - Height) / 2);
                }
                else if (!area.Contains(Bounds))
                {
                    int x = Math.Max(area.Left, Math.Min(Left, area.Right - Width));
                    int y = Math.Max(area.Top, Math.Min(Top, area.Bottom - Height));
                    Location = new Point(x, y);
                }
            }
            catch
            {
            }
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            FitToWorkingArea(!_fitCentered);
            _fitCentered = true;
            if (!_pendingLog.IsEmpty) ScheduleLogFlush();
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            // El escalado puede ocurrir despues de Load: se vuelve a comprobar.
            FitToWorkingArea(false);
        }

        protected override void OnDpiChanged(DpiChangedEventArgs e)
        {
            base.OnDpiChanged(e);
            FitToWorkingArea();
        }

        /// <summary>Se puede reiniciar tras una actualización sin perder nada.</summary>
        public bool CanRestartNow()
        {
            // Los MessageBox y diálogos de archivo de las páginas no cuentan en
            // OpenForms, pero deshabilitan la ventana mientras están abiertos.
            if (IsHandleCreated && !IsWindowEnabled(Handle)) return false;
            return !_busy && Application.OpenForms.Count <= 1 && (_pages == null || _pages.SafeToRestart);
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindowEnabled(IntPtr hWnd);

        private CardPanel BuildBanner()
        {
            CardPanel banner = new CardPanel();
            banner.Dock = DockStyle.Fill;
            banner.Margin = new Padding(0, 0, 0, 14);
            banner.FillColor = Theme.AccentSoft;
            banner.BorderColor = Theme.AccentBorder;
            banner.CornerRadius = 12;
            banner.Visible = false;

            _bannerIcon = new IconBadge();
            _bannerIcon.Glyph = Theme.GlyphInfo;
            _bannerIcon.BadgeColor = Color.White;
            _bannerIcon.GlyphColor = Theme.Accent;
            _bannerIcon.BackColor = Theme.AccentSoft;
            _bannerIcon.Size = new Size(38, 38);
            _bannerIcon.Location = new Point(18, 17);
            banner.Controls.Add(_bannerIcon);

            _bannerTitle = MakeLabel("ClamAV no está instalado", 10f, FontStyle.Bold, Theme.TextPrimary);
            _bannerTitle.BackColor = Theme.AccentSoft;
            _bannerTitle.Location = new Point(68, 11);
            banner.Controls.Add(_bannerTitle);

            _bannerText = MakeLabel(string.Empty, 8.75f, FontStyle.Regular, Theme.TextSecondary);
            _bannerText.BackColor = Theme.AccentSoft;
            _bannerText.AutoSize = false;
            _bannerText.Location = new Point(69, 34);
            _bannerText.Height = 22;
            banner.Controls.Add(_bannerText);

            _bannerButton = new RoundedButton();
            _bannerButton.Text = L10n.T("Instalar ClamAV");
            _bannerButton.Style = ButtonStyle.Primary;
            _bannerButton.BackColor = Theme.AccentSoft;
            _bannerButton.Size = new Size(176, 36);
            _bannerButton.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _bannerButton.Click += delegate { BannerAction(); };
            banner.Controls.Add(_bannerButton);

            banner.Resize += delegate
            {
                if (_bannerButton != null)
                    _bannerButton.Location = new Point(banner.ClientSize.Width - _bannerButton.Width - 18, 17);
                if (_bannerText != null)
                    _bannerText.Width = Math.Max(100, banner.ClientSize.Width - 280);
            };
            return banner;
        }

        private void FitCardRows()
        {
            if (_btnQuick == null || _root.RowStyles.Count < 2) return;
            float height = (float)Math.Round((CardHeight * 2 + 12) * CardScale());
            RowStyle row = _root.RowStyles[1];
            if (row.SizeType == SizeType.Absolute && Math.Abs(row.Height - height) >= 1f) row.Height = height;
            // La fila del aviso superior tampoco la escala WinForms: se cortaba con más de 96 ppp.
            RowStyle bannerRow = _root.RowStyles[0];
            if (_banner != null && _banner.Visible && Math.Abs(bannerRow.Height - BannerRowHeight()) >= 1f)
                bannerRow.Height = BannerRowHeight();
        }

        /// <summary>Escala real de las tarjetas (DPI y Scale de la ventana).</summary>
        private float CardScale()
        {
            if (_btnQuick == null) return 1f;
            return Math.Max(1f, _btnQuick.Top / (float)CardButtonTop);
        }

        private float BannerRowHeight()
        {
            return (float)Math.Round(72f * CardScale());
        }

        private const int CardHeight = 192;
        private const int CardStatusTop = 88;
        private const int CardButtonTop = 112;
        private const int CardLinkTop = 160;

        private CardPanel CreateBaseCard(string glyph, Color badgeColor, Color glyphColor,
            string title, string description, out Label status)
        {
            CardPanel card = new CardPanel();
            card.Dock = DockStyle.Fill;
            card.FillColor = Theme.Surface;
            card.CornerRadius = 12;

            IconBadge badge = new IconBadge();
            badge.Glyph = glyph;
            badge.BadgeColor = badgeColor;
            badge.GlyphColor = glyphColor;
            badge.BackColor = Theme.Surface;
            badge.Size = new Size(42, 42);
            badge.Location = new Point(20, 18);
            card.Controls.Add(badge);

            Label lblTitle = MakeLabel(title, 12f, FontStyle.Bold, Theme.TextPrimary);
            lblTitle.BackColor = Theme.Surface;
            lblTitle.AutoSize = false;
            lblTitle.Location = new Point(74, 16);
            lblTitle.Height = 24;
            // Si no cabe (ventana estrecha o traducción larga) termina en «…» en vez de cortarse.
            lblTitle.AutoEllipsis = true;
            lblTitle.Name = "CardTitle";
            card.Controls.Add(lblTitle);

            Label lblDescription = MakeLabel(description, 8.75f, FontStyle.Regular, Theme.TextSecondary);
            lblDescription.BackColor = Theme.Surface;
            lblDescription.AutoSize = false;
            lblDescription.Location = new Point(74, 42);
            // Hasta la línea de estado: caben tres líneas.
            lblDescription.Height = CardStatusTop - 42;
            lblDescription.AutoEllipsis = true;
            lblDescription.Name = "CardDescription";
            card.Controls.Add(lblDescription);

            status = MakeLabel(string.Empty, 8.5f, FontStyle.Regular, Theme.TextMuted);
            status.BackColor = Theme.Surface;
            status.AutoSize = false;
            status.Location = new Point(20, CardStatusTop);
            status.Height = 20;
            status.AutoEllipsis = true;
            card.Controls.Add(status);

            Label resizableStatus = status;
            card.Resize += delegate
            {
                int width = Math.Max(100, card.ClientSize.Width - 40);
                lblTitle.Width = Math.Max(80, card.ClientSize.Width - 94);
                lblDescription.Width = Math.Max(80, card.ClientSize.Width - 94);
                resizableStatus.Width = width;
            };
            return card;
        }

        private CardPanel BuildScanCard()
        {
            Label status;
            CardPanel card = CreateBaseCard(Theme.GlyphScan, Theme.AccentSoft, Theme.Accent,
                "Analizar el equipo", "Busca virus y programas dañinos en las carpetas habituales.", out status);
            _lblLastScan = status;
            Label statusLabel = status;

            _btnQuick = new RoundedButton();
            _btnQuick.Text = L10n.T("Análisis rápido");
            _btnQuick.Style = ButtonStyle.Primary;
            _btnQuick.Location = new Point(20, CardButtonTop);
            _btnQuick.Height = 38;
            _btnQuick.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnQuick.Click += QuickScan_Click;
            card.Controls.Add(_btnQuick);

            _lnkChoose = Links.Create("Elegir otra carpeta…", ChooseFolder_Click);
            _lnkChoose.BackColor = Theme.Surface;
            _lnkChoose.Location = new Point(20, CardLinkTop);
            card.Controls.Add(_lnkChoose);

            LinkLabel memory = Links.Create("Analizar memoria", delegate { MemoryScan(); });
            memory.BackColor = Theme.Surface;
            memory.Location = new Point(_lnkChoose.Right + 18, CardLinkTop);
            card.Controls.Add(memory);
            // Los dos enlaces van en la misma línea; si el primero cambia de ancho
            // (por ejemplo, al traducirlo), el segundo se recoloca.
            _lnkChoose.SizeChanged += delegate { memory.Left = _lnkChoose.Right + 18; };

            card.Resize += delegate { _btnQuick.Width = Math.Max(100, card.ClientSize.Width - 40); };
            return card;
        }

        private CardPanel BuildResidentCard()
        {
            Label status;
            CardPanel card = CreateBaseCard(Theme.GlyphShield, Theme.SuccessSoft, Theme.Success,
                "Protección residente", "Analiza en segundo plano cada archivo nuevo o modificado.", out status);
            status.Visible = false;

            _pillResident = new StatusPill();
            _pillResident.BackColor = Theme.Surface;
            _pillResident.Location = new Point(20, CardStatusTop - 1);
            _pillResident.SetState("No instalada", Color.FromArgb(248, 250, 252), Theme.TextMuted, Theme.Border);
            card.Controls.Add(_pillResident);

            _btnResident = new RoundedButton();
            _btnResident.Text = L10n.T("Instalar residente");
            _btnResident.Style = ButtonStyle.Primary;
            _btnResident.Location = new Point(20, CardButtonTop);
            _btnResident.Height = 38;
            _btnResident.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnResident.Click += Resident_Click;
            card.Controls.Add(_btnResident);

            _lnkFolders = Links.Create("Configurar carpetas vigiladas", delegate { ShowSettings(SettingsSection.Folders); });
            _lnkFolders.BackColor = Theme.Surface;
            _lnkFolders.Location = new Point(20, CardLinkTop);
            card.Controls.Add(_lnkFolders);

            card.Resize += delegate { _btnResident.Width = Math.Max(100, card.ClientSize.Width - 40); };
            return card;
        }

        private CardPanel BuildSignatureCard()
        {
            Label status;
            CardPanel card = CreateBaseCard(Theme.GlyphRefresh, Color.FromArgb(250, 245, 255), Color.FromArgb(124, 58, 237),
                "Firmas de virus", "Mantén actualizada la base de firmas de ClamAV.", out status);
            _lblSigDetail = status;

            _btnSignatures = new RoundedButton();
            _btnSignatures.Text = L10n.T("Comprobar y actualizar");
            _btnSignatures.Style = ButtonStyle.Primary;
            _btnSignatures.Location = new Point(20, CardButtonTop);
            _btnSignatures.Height = 38;
            _btnSignatures.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnSignatures.Click += Signatures_Click;
            card.Controls.Add(_btnSignatures);

            _lnkSigInfo = Links.Create("Ver detalles de las firmas", delegate { ShowSignatureDetails(); });
            _lnkSigInfo.BackColor = Theme.Surface;
            _lnkSigInfo.Location = new Point(20, CardLinkTop);
            card.Controls.Add(_lnkSigInfo);

            card.Resize += delegate { _btnSignatures.Width = Math.Max(100, card.ClientSize.Width - 40); };
            return card;
        }

        private CardPanel BuildIocCard()
        {
            Label status;
            CardPanel card = CreateBaseCard(Theme.GlyphInfo, Theme.AccentSoft, Theme.Accent,
                "Indicadores de compromiso", "Busca IOCs (STIX2) en el equipo.", out status);
            _lblIocCount = status;
            UpdateIocCount();

            _btnIoc = new RoundedButton();
            _btnIoc.Text = L10n.T("Buscar IOCs");
            _btnIoc.Style = ButtonStyle.Primary;
            _btnIoc.Location = new Point(20, CardButtonTop);
            _btnIoc.Height = 38;
            _btnIoc.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnIoc.Click += delegate { ShowIoc(); };
            card.Controls.Add(_btnIoc);

            LinkLabel selfTest = Links.Create("Autodiagnóstico", delegate { ShowSelfTest(); });
            selfTest.BackColor = Theme.Surface;
            selfTest.Location = new Point(20, CardLinkTop);
            card.Controls.Add(selfTest);

            card.Resize += delegate { _btnIoc.Width = Math.Max(100, card.ClientSize.Width - 40); };
            return card;
        }

        private void UpdateIocCount()
        {
            if (_lblIocCount != null) _lblIocCount.Text = L10n.T("IOCs disponibles: ") + IocStore.LocalIndicatorCount();
        }

        private CardPanel BuildFirewallCard()
        {
            Label status;
            CardPanel card = CreateBaseCard(Theme.GlyphShield, Theme.DangerSoft, Theme.Danger,
                "Cortafuegos", "Administra el firewall de Windows.", out status);
            status.Text = L10n.T("Modo Normal por defecto");

            _btnFirewall = new RoundedButton();
            _btnFirewall.Text = L10n.T("Abrir cortafuegos");
            _btnFirewall.Style = ButtonStyle.Primary;
            _btnFirewall.Location = new Point(20, CardButtonTop);
            _btnFirewall.Height = 38;
            _btnFirewall.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnFirewall.Click += delegate { ShowFirewall(); };
            card.Controls.Add(_btnFirewall);

            card.Resize += delegate { _btnFirewall.Width = Math.Max(100, card.ClientSize.Width - 40); };
            return card;
        }

        private CardPanel BuildAuditCard()
        {
            Label status;
            CardPanel card = CreateBaseCard(Theme.GlyphInfo, Theme.AccentSoft, Theme.Accent,
                "Auditoría", "Auditoría de archivos de Windows.", out status);
            status.Text = "Eventos de acceso a archivos";

            _btnAudit = new RoundedButton();
            _btnAudit.Text = "Abrir auditoría";
            _btnAudit.Style = ButtonStyle.Primary;
            _btnAudit.Location = new Point(20, CardButtonTop);
            _btnAudit.Height = 38;
            _btnAudit.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            _btnAudit.Click += delegate { ShowAudit(); };
            card.Controls.Add(_btnAudit);

            LinkLabel history = Links.Create("Historial de amenazas", delegate { ShowHistory(); });
            history.BackColor = Theme.Surface;
            history.Location = new Point(20, CardLinkTop);
            card.Controls.Add(history);

            card.Resize += delegate { _btnAudit.Width = Math.Max(100, card.ClientSize.Width - 40); };
            return card;
        }

        private CardPanel BuildActivityCard()
        {
            CardPanel card = new CardPanel();
            card.Dock = DockStyle.Fill;
            card.Margin = new Padding(0, 14, 0, 0);
            card.FillColor = Theme.Surface;
            card.CornerRadius = 12;

            Label title = MakeLabel("Actividad", 11f, FontStyle.Bold, Theme.TextPrimary);
            title.BackColor = Theme.Surface;
            title.Location = new Point(20, 15);
            card.Controls.Add(title);

            _lblActivity = MakeLabel("Listo.", 9f, FontStyle.Regular, Theme.TextSecondary);
            _lblActivity.BackColor = Theme.Surface;
            _lblActivity.Location = new Point(104, 18);
            _lblActivity.AutoSize = false;
            _lblActivity.Height = 20;
            card.Controls.Add(_lblActivity);

            _lblPercent = MakeLabel(string.Empty, 9f, FontStyle.Bold, Theme.TextSecondary);
            _lblPercent.BackColor = Theme.Surface;
            _lblPercent.AutoSize = false;
            _lblPercent.Width = 44;
            _lblPercent.Height = 20;
            _lblPercent.TextAlign = ContentAlignment.MiddleRight;
            card.Controls.Add(_lblPercent);

            _btnStop = new RoundedButton();
            _btnStop.Text = L10n.T("Detener");
            _btnStop.Style = ButtonStyle.Secondary;
            _btnStop.Size = new Size(92, 30);
            _btnStop.Visible = false;
            _btnStop.Click += delegate { StopOperation(); };
            card.Controls.Add(_btnStop);

            _progress = new ProgressBarEx();
            _progress.BackColor = Theme.Surface;
            _progress.Location = new Point(20, 48);
            _progress.Height = 6;
            _progress.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            card.Controls.Add(_progress);

            CardPanel console = new CardPanel();
            console.FillColor = Theme.ConsoleBack;
            console.BorderColor = Theme.ConsoleBack;
            console.CornerRadius = 8;
            console.DrawBorder = false;
            console.BackColor = Theme.Surface;
            console.Location = new Point(14, 66);
            console.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            card.Controls.Add(console);

            _logFont = new Font("Consolas", 8.75f, FontStyle.Regular, GraphicsUnit.Point);
            _logFontBold = new Font("Consolas", 8.75f, FontStyle.Bold, GraphicsUnit.Point);
            _logBox = new RichTextBox();
            _logBox.Dock = DockStyle.Fill;
            _logBox.BorderStyle = BorderStyle.None;
            _logBox.BackColor = Theme.ConsoleBack;
            _logBox.ForeColor = Theme.ConsoleText;
            _logBox.Font = _logFont;
            _logBox.ReadOnly = true;
            _logBox.WordWrap = false;
            _logBox.DetectUrls = false;
            _logBox.TabStop = false;
            _logBox.ShortcutsEnabled = true;
            _logBox.Margin = new Padding(10);
            Panel consoleInner = new Panel();
            consoleInner.Dock = DockStyle.Fill;
            consoleInner.BackColor = Theme.ConsoleBack;
            consoleInner.Padding = new Padding(10, 8, 8, 8);
            consoleInner.Controls.Add(_logBox);
            console.Controls.Add(consoleInner);

            _lblSummary = MakeLabel("Sin actividad reciente.", 8.5f, FontStyle.Regular, Theme.TextMuted);
            _lblSummary.BackColor = Theme.Surface;
            _lblSummary.AutoSize = false;
            _lblSummary.Height = 18;
            _lblSummary.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            card.Controls.Add(_lblSummary);

            card.Resize += delegate
            {
                int width = card.ClientSize.Width;
                int height = card.ClientSize.Height;
                _btnStop.Location = new Point(width - _btnStop.Width - 14, 10);
                _lblPercent.Location = new Point(_btnStop.Left - _lblPercent.Width - 6, 15);
                _lblActivity.Width = Math.Max(80, _lblPercent.Left - _lblActivity.Left - 12);
                _progress.Width = Math.Max(80, width - 40);
                int consoleHeight = height - 66 - 36;
                if (consoleHeight < 40) consoleHeight = 40;
                console.Bounds = new Rectangle(14, 66, Math.Max(80, width - 28), consoleHeight);
                _lblSummary.Location = new Point(20, height - 27);
                _lblSummary.Width = Math.Max(80, width - 40);
            };
            return card;
        }

        private Panel BuildFooter()
        {
            Panel footer = new Panel();
            footer.Dock = DockStyle.Fill;
            footer.BackColor = Theme.Background;
            footer.Margin = new Padding(0);

            Label note = MakeLabel("ClamAV® es un proyecto de Cisco Talos. ClamGuard es software libre, sin garantías.",
                8.25f, FontStyle.Regular, Theme.TextMuted);
            note.BackColor = Theme.Background;
            note.Location = new Point(2, 7);
            footer.Controls.Add(note);

            Label version = MakeLabel(L10n.T("Versión {0}", AppPaths.ProductVersion), 8.25f, FontStyle.Regular, Theme.TextMuted);
            version.BackColor = Theme.Background;
            version.AutoSize = false;
            version.TextAlign = ContentAlignment.MiddleRight;
            version.Size = new Size(160, 18);
            version.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            footer.Controls.Add(version);

            footer.Resize += delegate
            {
                version.Location = new Point(footer.ClientSize.Width - version.Width, 7);
            };
            return footer;
        }

        private Label MakeLabel(string text, float size, FontStyle style, Color color)
        {
            Label label = new Label();
            label.Text = text;
            label.AutoSize = true;
            label.Font = Theme.Ui(size, style);
            label.ForeColor = color;
            label.BackColor = Theme.Surface;
            label.Margin = new Padding(0);
            label.UseMnemonic = false;
            return label;
        }

        // ------------------------------------------------------------------
        // Registro visible
        // ------------------------------------------------------------------

        private void LogFromAnyThread(LogLevel level, string message)
        {
            if (IsDisposed || Disposing) return;
            if (!IsHandleCreated && Thread.CurrentThread.ManagedThreadId != _uiThreadId)
            {
                // Sin ventana todavia no hay a quien pasar el mensaje: se guarda y se
                // escribe al cargarse (OnLoad). Escribir aqui crearia los controles en
                // este hilo y el siguiente mensaje de otro hilo quedaria bloqueado.
                _pendingLog.Enqueue(new KeyValuePair<LogLevel, string>(level, message));
                return;
            }
            if (!InvokeRequired)
            {
                AppendLog(level, message);
                return;
            }
            // Los mensajes de otros hilos se agrupan: como mucho hay una escritura
            // pendiente en la cola de la ventana, en lugar de una por línea (freshclam
            // escribe miles y saturaba la ventana).
            _pendingLog.Enqueue(new KeyValuePair<LogLevel, string>(level, message));
            ScheduleLogFlush();
        }

        private void ScheduleLogFlush()
        {
            if (Interlocked.Exchange(ref _logFlushScheduled, 1) != 0) return;
            try
            {
                BeginInvoke(new Action(FlushPendingLog));
            }
            catch
            {
                Interlocked.Exchange(ref _logFlushScheduled, 0);
            }
        }

        private void FlushPendingLog()
        {
            Interlocked.Exchange(ref _logFlushScheduled, 0);
            if (IsDisposed) return;
            List<KeyValuePair<LogLevel, string>> batch = new List<KeyValuePair<LogLevel, string>>();
            KeyValuePair<LogLevel, string> item;
            while (batch.Count < 500 && _pendingLog.TryDequeue(out item)) batch.Add(item);
            if (batch.Count > 0) AppendLines(batch);
            if (!_pendingLog.IsEmpty) ScheduleLogFlush();
        }

        private void AppendLog(LogLevel level, string message)
        {
            if (message == null) return;
            List<KeyValuePair<LogLevel, string>> one = new List<KeyValuePair<LogLevel, string>>(1);
            one.Add(new KeyValuePair<LogLevel, string>(level, message));
            AppendLines(one);
        }

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);
        private const int WM_SETREDRAW = 0x000B;

        private static Color LogColor(LogLevel level)
        {
            switch (level)
            {
                case LogLevel.Ok: return Color.FromArgb(74, 222, 128);
                case LogLevel.Warn: return Color.FromArgb(251, 191, 36);
                case LogLevel.Error: return Color.FromArgb(248, 113, 113);
                case LogLevel.Threat: return Color.FromArgb(251, 113, 133);
                default: return Theme.ConsoleText;
            }
        }

        /// <summary>
        /// Escribe un lote de líneas en el registro visible y en disco. El
        /// redibujado se congela durante el lote y las líneas seguidas del mismo
        /// tipo se añaden de una vez, con una sola escritura en disco por lote.
        /// </summary>
        private void AppendLines(List<KeyValuePair<LogLevel, string>> batch)
        {
            for (int i = 0; i < batch.Count; i++)
                batch[i] = new KeyValuePair<LogLevel, string>(batch[i].Key, L10n.Tr(batch[i].Value ?? string.Empty));

            if (!IsDisposed && _logBox != null && !_logBox.IsDisposed)
            {
                bool redrawOff = false;
                try
                {
                    if (batch.Count > 1 && _logBox.IsHandleCreated)
                    {
                        SendMessage(_logBox.Handle, WM_SETREDRAW, IntPtr.Zero, IntPtr.Zero);
                        redrawOff = true;
                    }
                    string time = DateTime.Now.ToString("HH:mm:ss") + "  ";
                    int index = 0;
                    while (index < batch.Count)
                    {
                        LogLevel level = batch[index].Key;
                        System.Text.StringBuilder block = new System.Text.StringBuilder();
                        int lines = 0;
                        while (index < batch.Count && batch[index].Key == level && lines < 200)
                        {
                            block.Append(time).Append(batch[index].Value.Replace("\r", " ").Replace("\n", " ")).Append(Environment.NewLine);
                            index++;
                            lines++;
                        }
                        _logBox.SelectionStart = _logBox.TextLength;
                        _logBox.SelectionLength = 0;
                        _logBox.SelectionColor = LogColor(level);
                        _logBox.SelectionFont = level == LogLevel.Threat ? _logFontBold : _logFont;
                        _logBox.AppendText(block.ToString());
                        _logLines += lines;
                    }
                    _logBox.SelectionColor = Theme.ConsoleText;

                    // Recorte por líneas, sin copiar todo el texto. Antes el recorte no
                    // funcionaba (un RichTextBox de solo lectura ignora SelectedText) y el
                    // registro crecía sin límite, copiándose entero en cada línea.
                    if (_logLines > MaxLogLines)
                    {
                        int remove = _logLines - (MaxLogLines - TrimLogLines);
                        int end = _logBox.GetFirstCharIndexFromLine(remove);
                        if (end > 0)
                        {
                            _logBox.ReadOnly = false;
                            _logBox.Select(0, end);
                            _logBox.SelectedText = string.Empty;
                            _logBox.ReadOnly = true;
                            _logLines -= remove;
                        }
                    }
                    _logBox.SelectionStart = _logBox.TextLength;
                }
                catch
                {
                }
                finally
                {
                    if (redrawOff)
                    {
                        try
                        {
                            SendMessage(_logBox.Handle, WM_SETREDRAW, new IntPtr(1), IntPtr.Zero);
                            _logBox.Invalidate();
                        }
                        catch
                        {
                        }
                    }
                    try { _logBox.ScrollToCaret(); } catch { }
                }
            }

            AppLog.WriteMany(batch);
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        private async void RefreshStatusAsync()
        {
            if (_refreshing || IsDisposed) return;
            _refreshing = true;
            try
            {
                AppSettings settings = _settings;
                string dir = AppPaths.FindClamAvDirectory(settings.ClamAvDirectory);
                bool hasDb = ClamAv.HasDatabase(AppPaths.DatabaseDir);
                SignatureInfo signatures = ClamAv.GetSignatureInfo(AppPaths.DatabaseDir);
                EngineInfo engine = new EngineInfo();
                if (dir != null)
                {
                    EngineInfo queried = await Task.Run(delegate { return ClamAv.QueryEngine(settings); });
                    if (queried != null) engine = queried;
                }
                if (IsDisposed) return;

                _signaturesReady = dir != null && hasDb;
                _bannerAge = false;
                if (dir == null)
                    SetBanner(true, false);
                else if (!hasDb)
                    SetBanner(true, true);
                else
                    SetBanner(false, false);

                if (dir == null)
                {
                    _lblSigDetail.Text = L10n.T("ClamAV no instalado");
                    _btnSignatures.Enabled = !_busy;
                }
                else if (!hasDb)
                {
                    _lblSigDetail.Text = L10n.T("Faltan las firmas de virus");
                }
                else
                {
                    string sigText = L10n.T("Firmas: ") + signatures.DateText;
                    if (signatures.TotalBytes > 0) sigText += " · " + ClamAv.FormatBytes(signatures.TotalBytes);
                    _lblSigDetail.Text = sigText;
                }
                _sigDetailNormal = _lblSigDetail.Text;
                _lblSigDetail.ForeColor = Theme.TextMuted;
                _lnkSigInfo.Visible = dir != null;
                RefreshSignatureAge();

                ResidentState state = ResidentService.GetState();
                ApplyResidentState(state);

                AppState appState = StateStore.Load();
                DateTime? lastScan = AppState.ParseUtc(appState.LastScanUtc);
                if (lastScan.HasValue)
                {
                    _lblLastScan.Text = L10n.T("Último análisis: ") + RelativeTime(lastScan) +
                        (appState.LastScanFiles > 0 ? " · " + appState.LastScanFiles.ToString("N0") + " archivos" : string.Empty);
                }
                else
                {
                    _lblLastScan.Text = L10n.T("Último análisis: nunca");
                }

                _lblActivity.Text = L10n.T("Listo.");
            }
            catch (Exception ex)
            {
                AppendLog(LogLevel.Warn, "No se pudo actualizar el estado: " + ex.Message);
            }
            finally
            {
                _refreshing = false;
            }
        }

        private void SetBanner(bool visible, bool signaturesMissing)
        {
            _root.RowStyles[0].Height = visible ? BannerRowHeight() : 0f;
            _banner.Visible = visible;
            if (!visible) return;

            if (signaturesMissing)
            {
                SetBannerColors(Theme.WarningSoft, Theme.WarningBorder, Theme.Warning, Theme.GlyphWarning);
                _bannerTitle.Text = L10n.T("Faltan las firmas de virus");
                _bannerText.Text = L10n.T("Descarga la base de firmas de ClamAV para poder detectar amenazas.");
                _bannerButton.Text = L10n.T("Descargar firmas");
            }
            else
            {
                SetBannerColors(Theme.AccentSoft, Theme.AccentBorder, Theme.Accent, Theme.GlyphInfo);
                _bannerTitle.Text = L10n.T("ClamAV no está instalado");
                _bannerText.Text = L10n.T("ClamGuard utiliza el motor gratuito ClamAV. Instálalo para empezar a proteger el equipo.");
                _bannerButton.Text = L10n.T("Instalar ClamAV");
            }
            _bannerIcon.Invalidate();
        }

        private void SetBannerColors(Color fill, Color border, Color glyphColor, string glyph)
        {
            _banner.FillColor = fill;
            _banner.BorderColor = border;
            _banner.Invalidate();
            _bannerIcon.BadgeColor = Color.White;
            _bannerIcon.GlyphColor = glyphColor;
            _bannerIcon.Glyph = glyph;
            _bannerIcon.BackColor = fill;
            _bannerTitle.BackColor = fill;
            _bannerText.BackColor = fill;
            _bannerButton.BackColor = fill;
        }

        /// <summary>
        /// Aplica la antigüedad de las firmas a la tarjeta Firmas y a la franja
        /// superior (amarillo con más de 3 días, rojo con más de 7). Mientras se
        /// actualiza no se avisa. También para pruebas y capturas.
        /// </summary>
        public void RefreshSignatureAge()
        {
            if (IsDisposed || _lblSigDetail == null) return;
            SignatureFreshness freshness = SignatureFreshness.Missing;
            int days = 0;
            if (_signaturesReady) freshness = CurrentFreshness(out days);
            string warning = SignatureAge.Describe(freshness, days);
            bool stale = freshness == SignatureFreshness.Stale;

            if (warning == null)
            {
                if (_signaturesReady) _lblSigDetail.Text = _sigDetailNormal;
                _lblSigDetail.ForeColor = Theme.TextMuted;
                if (_bannerAge)
                {
                    _bannerAge = false;
                    SetBanner(false, false);
                }
                return;
            }

            _lblSigDetail.Text = warning;
            _lblSigDetail.ForeColor = stale ? Theme.Danger : Theme.Warning;

            _bannerAge = true;
            _root.RowStyles[0].Height = BannerRowHeight();
            _banner.Visible = true;
            if (stale)
                SetBannerColors(Theme.DangerSoft, Theme.DangerBorder, Theme.Danger, Theme.GlyphWarning);
            else
                SetBannerColors(Theme.WarningSoft, Theme.WarningBorder, Theme.Warning, Theme.GlyphWarning);
            _bannerTitle.Text = warning;
            _bannerText.Text = L10n.T(stale
                ? "La actualización automática no está funcionando: ClamGuard no detecta las amenazas recientes."
                : "Las firmas no se han actualizado en los últimos días. Actualízalas para detectar las amenazas recientes.");
            _bannerButton.Text = L10n.T("Actualizar ahora");
            _bannerButton.Enabled = !_busy;
            _bannerIcon.Invalidate();
        }

        /// <summary>Hay una actualización de firmas en curso (de la ventana o la diaria).</summary>
        private bool SignaturesUpdating
        {
            get { return _updatingSignatures || DailyUpdate.IsRunning; }
        }

        /// <summary>Antigüedad de las firmas instaladas; mientras se actualiza, Ok.</summary>
        private SignatureFreshness CurrentFreshness(out int days)
        {
            days = 0;
            if (SignaturesUpdating) return SignatureFreshness.Ok;
            return SignatureAge.Evaluate(SignatureAge.ReadBuildUtc(AppPaths.DatabaseDir), DateTime.UtcNow, out days);
        }

        private void ApplyResidentState(ResidentState state)
        {
            switch (state)
            {
                case ResidentState.Running:
                    SignatureFreshness freshness;
                    int days;
                    string problem = ProtectionProblem(out freshness, out days);
                    if (problem == null)
                        _pillResident.SetState("Activa", Theme.SuccessSoft, Theme.Success, Theme.SuccessBorder);
                    else if (freshness == SignatureFreshness.Stale)
                        _pillResident.SetState("Con problemas", Theme.DangerSoft, Theme.Danger, Theme.DangerBorder);
                    else
                        _pillResident.SetState("Con problemas", Theme.WarningSoft, Theme.Warning, Theme.WarningBorder);
                    _btnResident.Text = L10n.T("Detener residente");
                    _btnResident.Style = ButtonStyle.Secondary;
                    break;
                case ResidentState.Stopped:
                    _pillResident.SetState("Detenida", Theme.WarningSoft, Theme.Warning, Theme.WarningBorder);
                    _btnResident.Text = L10n.T("Activar residente");
                    _btnResident.Style = ButtonStyle.Primary;
                    break;
                case ResidentState.StartPending:
                case ResidentState.StopPending:
                case ResidentState.Paused:
                    _pillResident.SetState("Cambiando…", Theme.AccentSoft, Theme.Accent, Theme.AccentBorder);
                    _btnResident.Text = L10n.T("Espera…");
                    _btnResident.Style = ButtonStyle.Secondary;
                    break;
                case ResidentState.NotInstalled:
                    _pillResident.SetState("No instalada", Color.FromArgb(248, 250, 252), Theme.TextMuted, Theme.Border);
                    _btnResident.Text = L10n.T("Instalar residente");
                    _btnResident.Style = ButtonStyle.Primary;
                    break;
                default:
                    _pillResident.SetState("Desconocida", Color.FromArgb(248, 250, 252), Theme.TextMuted, Theme.Border);
                    _btnResident.Text = L10n.T("Protección residente");
                    _btnResident.Style = ButtonStyle.Secondary;
                    break;
            }
            _btnResident.Enabled = !_busy;
            UpdateTray(state);
        }

        private string _lastProblemLogged;

        /// <summary>
        /// Motivo por el que la protección residente no funciona por completo
        /// aunque el servicio esté en marcha, o null si todo va bien.
        /// </summary>
        private string ProtectionProblem()
        {
            SignatureFreshness freshness;
            int days;
            return ProtectionProblem(out freshness, out days);
        }

        /// <summary>Problema actual de la protección, o null (tambien para pruebas).</summary>
        public string CurrentProblem
        {
            get { return ProtectionProblem(); } // Tambien para pruebas
        }

        /// <summary>
        /// Como ProtectionProblem(), y además la antigüedad de las firmas que
        /// decide el color: rojo si están desactualizadas, amarillo si no.
        /// </summary>
        private string ProtectionProblem(out SignatureFreshness freshness, out int days)
        {
            freshness = CurrentFreshness(out days);
            string signatures = SignatureAge.Describe(freshness, days);
            string problem = null;
            // Las firmas desactualizadas van primero: es el aviso rojo.
            if (freshness == SignatureFreshness.Stale)
                problem = signatures;
            else if (_settings != null && !_settings.OnAccessEnabled)
                problem = "El análisis en tiempo real está desactivado en Configuración: el residente no vigila carpetas.";
            else
                problem = EngineHealth.Describe(StateStore.Load());
            if (problem == null) problem = signatures;
            if (problem != null && !string.Equals(problem, _lastProblemLogged, StringComparison.Ordinal))
            {
                _lastProblemLogged = problem;
                AppendLog(LogLevel.Warn, problem);
            }
            if (problem == null) _lastProblemLogged = null;
            return problem;
        }

        private static string RelativeTime(DateTime? utc)
        {
            if (!utc.HasValue) return "nunca";
            TimeSpan span = DateTime.UtcNow - utc.Value;
            if (span.TotalSeconds < 60) return "hace un momento";
            // Plantillas completas: el orden de las palabras cambia según el idioma.
            if (span.TotalMinutes < 60) return L10n.T("hace {0} min", (int)span.TotalMinutes);
            if (span.TotalHours < 24) return L10n.T("hace {0} h", (int)span.TotalHours);
            if (span.TotalDays < 7) return L10n.T("hace {0} días", (int)span.TotalDays);
            return utc.Value.ToLocalTime().ToString("dd/MM/yyyy");
        }

        private bool EnsureEngine()
        {
            string dir = AppPaths.FindClamAvDirectory(_settings.ClamAvDirectory);
            if (dir == null)
            {
                Msg.Show(this,
                    "ClamAV todavía no está instalado.\n\nPulsa «Instalar ClamAV» en el aviso superior para descargarlo e instalarlo automáticamente.",
                    "ClamAV no instalado", MessageBoxButtons.OK, MessageBoxIcon.Information);
                SetBanner(true, false);
                return false;
            }
            if (!ClamAv.HasDatabase(AppPaths.DatabaseDir))
            {
                DialogResult answer = Msg.Show(this,
                    "Todavía no hay firmas de virus descargadas.\n\n¿Quieres descargarlas ahora?",
                    "Firmas ausentes", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (answer == DialogResult.Yes) Signatures_Click(null, EventArgs.Empty);
                return false;
            }
            return true;
        }

        private void SetBusy(bool busy, string status, bool cancellable)
        {
            // Una operacion de la propia ventana se queda con el estado ocupado.
            if (!_settingBusyForPage) _pageActions.Clear();
            _busy = busy;
            _btnQuick.Enabled = !busy;
            _btnSignatures.Enabled = !busy;
            _btnResident.Enabled = !busy;
            _bannerButton.Enabled = !busy;
            _lnkChoose.Enabled = !busy;
            _lnkFolders.Enabled = !busy;
            _lnkSigInfo.Enabled = !busy;
            _progress.Cursor = Cursors.Default;
            _btnStop.Visible = busy && cancellable;
            _btnStop.Enabled = true;
            _btnStop.Text = L10n.T("Detener");
            if (!string.IsNullOrEmpty(status)) _lblActivity.Text = status;
            // Las páginas deshabilitan lo que no se permite durante una operación y
            // el menú lateral la muestra desde cualquier página.
            if (_pages != null) _pages.SetAppBusy(busy);
            if (_nav != null)
            {
                if (busy) _nav.SetActivity(string.IsNullOrEmpty(status) ? _lblActivity.Text : status, -1);
                else _nav.SetActivity(null, 0);
            }
        }

        private void StopOperation()
        {
            if (_operation == null) return;
            try
            {
                _operation.Cancel();
                _btnStop.Enabled = false;
                _btnStop.Text = L10n.T("Deteniendo…");
                AppendLog(LogLevel.Warn, "Cancelación solicitada.");
            }
            catch
            {
            }
        }

        private void EndOperation(string summary)
        {
            _progress.IsIndeterminate = false;
            _lblPercent.Text = string.Empty;
            _operation = null;
            SetBusy(false, "Listo.", false);
            if (summary != null) _lblSummary.Text = summary;
            RefreshStatusAsync();
        }

        // ------------------------------------------------------------------
        // Acciones
        // ------------------------------------------------------------------

        private async void QuickScan_Click(object sender, EventArgs e)
        {
            if (_busy || !EnsureEngine()) return;
            List<string> targets = Scanner.ExistingQuickTargets(_settings);
            if (targets.Count == 0)
            {
                Msg.Show(this, "No hay carpetas válidas configuradas para el análisis rápido.",
                    "Análisis rápido", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            await StartScan(targets);
        }

        private async void ChooseFolder_Click(object sender, EventArgs e)
        {
            if (_busy || !EnsureEngine()) return;
            using (FolderBrowserDialog dialog = new FolderBrowserDialog())
            {
                dialog.Description = "Selecciona la carpeta que quieres analizar";
                dialog.ShowNewFolderButton = false;
                if (Directory.Exists(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)))
                    dialog.SelectedPath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                List<string> targets = new List<string>();
                targets.Add(dialog.SelectedPath);
                await StartScan(targets);
            }
        }

        /// <summary>
        /// Análisis pedido desde «Analizar con ClamGuard» en el Explorador.
        /// </summary>
        private async void ScanFromShell(string path)
        {
            if (IsDisposed) return;
            if (!Visible || Opacity < 1) ShowFromTray();
            Activate();
            if (_busy)
            {
                Msg.Show(this, "ClamGuard está ocupado con otra operación. Inténtalo cuando termine.",
                    "Analizar con ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!File.Exists(path) && !Directory.Exists(path)) return;
            if (!EnsureEngine()) return;
            // Petición externa: no se pregunta; los cambios de Ajustes se conservan.
            NavigateTo("panel", false);
            List<string> targets = new List<string>();
            targets.Add(path);
            await StartScan(targets);
        }

        private async void MemoryScan()
        {
            if (_busy || !EnsureEngine()) return;
            CancellationTokenSource cts = new CancellationTokenSource();
            _operation = cts;
            SetBusy(true, "Analizando la memoria…", true);
            _progress.IsIndeterminate = true;
            _lblPercent.Text = string.Empty;
            Progress<ScanProgress> progress = new Progress<ScanProgress>(UpdateScanProgress);
            ScanResult result = null;
            Dictionary<string, string> stopNotes = null;
            DetectionStopper stopper = CreateDetectionStopper();
            try
            {
                result = await Task.Run(delegate
                {
                    // Cada detección se corta en cuanto clamscan la escribe; al terminar (también
                    // si el análisis falla) se espera la cola y se corta lo que faltase.
                    ScanResult found = null;
                    try
                    {
                        found = Scanner.ScanMemory(_settings, cts.Token, progress, new Action<LogLevel, string>(LogFromAnyThread),
                            stopper.AsCallback());
                    }
                    finally
                    {
                        stopNotes = stopper.Finish(found);
                    }
                    return found;
                });
            }
            catch (Exception ex)
            {
                AppendLog(LogLevel.Error, "Error en el análisis de memoria: " + ex.Message);
            }
            if (IsDisposed) return;
            _progress.IsIndeterminate = false;
            if (result == null) { EndOperation("El análisis de memoria no pudo completarse."); return; }
            if (result.Canceled) { EndOperation("Análisis de memoria cancelado."); return; }
            if (result.Failed)
            {
                EndOperation("El análisis de memoria falló.");
                Msg.Show(this, result.Error, "Análisis de memoria", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            EndOperation(string.Format("Memoria analizada · {0} amenaza(s) · {1:0.0} s",
                result.Threats.Count, result.Duration.TotalSeconds));
            if (result.Threats.Count > 0)
            {
                Msg.Show(this,
                    "Se encontraron amenazas en programas que están en ejecución. Si no puedes ponerlas en " +
                    "cuarentena porque el archivo está en uso, cierra el programa o reinicia y vuelve a intentarlo.",
                    "Análisis de memoria", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                using (ThreatDialog dialog = new ThreatDialog(result, _settings, new Action<LogLevel, string>(LogFromAnyThread)))
                {
                    dialog.DetectionNotes = stopNotes;
                    dialog.ShowDialog(this);
                }
                RefreshStatusAsync();
            }
            else
            {
                AppendLog(LogLevel.Ok, "No se encontraron amenazas en la memoria.");
            }
        }

        private async void ShowSelfTest()
        {
            if (_busy) return;
            bool eicar = Msg.Show(this,
                "¿Incluir la prueba EICAR? Se envía al motor un archivo de prueba inofensivo para comprobar " +
                "que detecta amenazas (solo si la protección residente está en marcha).",
                "Autodiagnóstico", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
            SetBusy(true, "Ejecutando el autodiagnóstico…", false);
            string report;
            try
            {
                AppSettings settings = _settings;
                report = await Task.Run(delegate { return SelfTest.Run(settings, eicar); });
            }
            catch (Exception ex)
            {
                report = "El autodiagnóstico falló: " + ex.Message;
            }
            if (IsDisposed) return;
            SetBusy(false, "Listo.", false);
            using (TextReportDialog dialog = new TextReportDialog("Autodiagnóstico", report))
                dialog.ShowDialog(this);
        }

        /// <summary>
        /// Muestra la página Historial (preguntando antes si Ajustes tiene cambios
        /// sin guardar). Funciona también con una operación en curso.
        /// </summary>
        private void ShowHistory()
        {
            NavigateTo("history", true);
        }

        public const string DnsOffTitle = "ClamGuard: protección DNS desactivada";

        /// <summary>
        /// Avisa una vez en la bandeja cuando el servicio deja un aviso de la protección DNS
        /// (DnsProtection.RecordEvent: por ejemplo, el DNS elegido no responde en esta red y se
        /// ha restaurado el anterior). Los de más de 24 h solo se anotan. También relee la
        /// tarjeta DNS de Ajustes, porque el servicio ha apagado la opción.
        /// </summary>
        public void CheckDnsNotification()
        {
            try
            {
                AppState state = StateStore.Load();
                if (string.IsNullOrEmpty(state.DnsEvent) || string.IsNullOrEmpty(state.DnsEventUtc) ||
                    string.Equals(state.DnsEventUtc, _lastDnsShown, StringComparison.Ordinal)) return;
                string shown = state.DnsEventUtc;
                _lastDnsShown = shown;
                StateStore.Mutate(delegate (AppState s) { s.DnsEventShownUtc = shown; });

                SettingsPage settings = _pages == null ? null : _pages.Get("settings") as SettingsPage;
                if (settings != null) settings.RefreshDnsState();

                DateTime? when = AppState.ParseUtc(shown);
                if (!when.HasValue || DateTime.UtcNow - when.Value > TimeSpan.FromHours(24)) return;
                string text = L10n.Tr(state.DnsEvent) + ".";
                AppendLog(LogLevel.Warn, text);
                string title = L10n.Tr(DnsOffTitle);
                Action<string, string, ToolTipIcon> hook = BalloonHook;
                if (hook != null)
                {
                    hook(title, text, ToolTipIcon.Warning);
                }
                else
                {
                    if (_tray == null) return;
                    _tray.BalloonTipTitle = title;
                    _tray.BalloonTipText = text;
                    _tray.BalloonTipIcon = ToolTipIcon.Warning;
                    _tray.ShowBalloonTip(8000);
                }
                _balloonShowsDns = true;
                _balloonShowsThreat = false;
                _balloonShowsStartup = false;
            }
            catch
            {
            }
        }

        // Con Ajustes a la vista, el estado DNS se mantiene al día (lo cambia el servicio).
        private void RefreshVisibleDnsCard()
        {
            try
            {
                if (!Visible || Opacity < 1 || WindowState == FormWindowState.Minimized || _pages == null) return;
                if (!string.Equals(_pages.CurrentKey, "settings", StringComparison.Ordinal)) return;
                SettingsPage settings = _pages.Current as SettingsPage;
                if (settings != null) settings.RefreshDnsState();
            }
            catch
            {
            }
        }

        /// <summary>
        /// Avisa en la bandeja cuando el servicio residente registra una amenaza.
        /// </summary>
        public void CheckThreatNotification()
        {
            try
            {
                AppState state = StateStore.Load();
                if (string.IsNullOrEmpty(state.LastThreatUtc) ||
                    string.Equals(state.LastThreatUtc, _lastThreatSeen, StringComparison.Ordinal)) return;
                _lastThreatSeen = state.LastThreatUtc;
                // Si el Historial está a la vista, muestra ya la detección nueva.
                HistoryPage history = _pages == null ? null : _pages.Get("history") as HistoryPage;
                if (history != null && string.Equals(_pages.CurrentKey, "history", StringComparison.Ordinal))
                    history.RefreshRecords();
                AppendLog(LogLevel.Threat, "Amenaza detectada: " + state.LastThreatPath + " [" + state.LastThreatName + "]");
                // Una amenaza del arranque ya tiene su propio globo («Amenaza en el inicio
                // de Windows»): no se muestran dos por la misma detección.
                if (IsStartupThreat(state.LastThreatPath, AppState.ParseUtc(state.LastThreatUtc), StartupEventStore.Load()))
                    return;
                IList<ThreatRecord> records = ThreatHistory.Load();
                DateTime? threatUtc = AppState.ParseUtc(state.LastThreatUtc);
                // Análisis al arrancar con un proceso cortado: «Programa malicioso detenido: X».
                string title = L10n.Tr(ProcessStartBalloonTitle(state.LastThreatPath, threatUtc, records)
                    ?? ThreatBalloonTitle(state.LastThreatPath, threatUtc, records));
                string text = (state.LastThreatName ?? "Amenaza") + "\n" + (state.LastThreatPath ?? string.Empty);
                Action<string, string, ToolTipIcon> hook = BalloonHook;
                // Al pulsar el aviso se abre el Historial.
                if (hook != null)
                {
                    hook(title, text, ToolTipIcon.Warning);
                    _balloonShowsThreat = true;
                    _balloonShowsDns = false;
                    _balloonShowsStartup = false;
                    return;
                }
                if (_tray == null) return;
                _tray.BalloonTipTitle = title;
                _tray.BalloonTipText = text;
                _tray.BalloonTipIcon = ToolTipIcon.Warning;
                _balloonShowsThreat = true;
                _balloonShowsDns = false;
                _balloonShowsStartup = false;
                _tray.ShowBalloonTip(8000);
            }
            catch
            {
            }
        }

        public const string ThreatTitle = "ClamGuard: amenaza detectada";
        public const string ThreatStoppedTitle = "ClamGuard: amenaza detectada y se ha detenido el proceso";
        public const string PendingRestartText = "Reinicia el equipo para terminar de poner en cuarentena una amenaza";

        // Un corte del historial cuenta para el globo si está a esta distancia de la amenaza.
        private static readonly TimeSpan StoppedNoteWindow = TimeSpan.FromMinutes(10);

        /// <summary>
        /// Título del globo de amenaza (sin traducir): añade «y se ha detenido el proceso» si
        /// el historial tiene, para ese archivo y cerca de esa hora, la nota del corte.
        /// </summary>
        public static string ThreatBalloonTitle(string path, DateTime? threatUtc, IList<ThreatRecord> history)
        {
            if (string.IsNullOrEmpty(path) || !threatUtc.HasValue || history == null) return ThreatTitle;
            DateTime when = threatUtc.Value.ToUniversalTime();
            string stopped = ProcessTerminator.NoteStopped + " (PID";
            foreach (ThreatRecord r in history)
            {
                if (r == null || r.Action == null || !string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase)) continue;
                if ((r.Utc.ToUniversalTime() - when).Duration() > StoppedNoteWindow) continue;
                if (r.Action.IndexOf(stopped, StringComparison.Ordinal) >= 0) return ThreatStoppedTitle;
            }
            return ThreatTitle;
        }

        /// <summary>
        /// Título del globo (sin traducir) de una detección del análisis al arrancar que cortó un
        /// proceso: «Programa malicioso detenido: X» (X, el nombre del archivo). Null si la
        /// amenaza no es de ese análisis o no se detuvo ningún proceso.
        /// </summary>
        public static string ProcessStartBalloonTitle(string path, DateTime? threatUtc, IList<ThreatRecord> history)
        {
            if (string.IsNullOrEmpty(path) || !threatUtc.HasValue || history == null) return null;
            DateTime when = threatUtc.Value.ToUniversalTime();
            string stopped = ProcessTerminator.NoteStopped + " (PID";
            foreach (ThreatRecord r in history)
            {
                if (r == null || r.Action == null || !string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase)) continue;
                if ((r.Utc.ToUniversalTime() - when).Duration() > StoppedNoteWindow) continue;
                if (r.Action.IndexOf(ThreatActions.NoteProcessStart, StringComparison.Ordinal) >= 0
                    && r.Action.IndexOf(stopped, StringComparison.Ordinal) >= 0)
                {
                    string name;
                    try { name = Path.GetFileName(path); }
                    catch { name = path; }
                    return ProcessStartWatcher.StoppedEventPrefix + name;
                }
            }
            return null;
        }

        /// <summary>Recomendación de reiniciar (traducida) si hay cuarentena pendiente; null si no.</summary>
        public static string PendingQuarantineHint(int pending)
        {
            return pending > 0 ? L10n.Tr(PendingRestartText) : null;
        }

        /// <summary>
        /// Cuarentena pendiente: muestra en el menú de la bandeja la recomendación de
        /// reiniciar y la avisa con un globo cuando aparece un archivo nuevo pendiente.
        /// Devuelve la recomendación, o null si no hay nada pendiente.
        /// </summary>
        public string CheckPendingQuarantine()
        {
            try
            {
                int pending = PendingQuarantine.Load().Count;
                string hint = PendingQuarantineHint(pending);
                if (_trayPendingItem != null)
                {
                    _trayPendingItem.Visible = hint != null;
                    if (hint != null) _trayPendingItem.Text = hint;
                }
                if (pending > _pendingShown)
                {
                    string title = L10n.Tr("ClamGuard");
                    Action<string, string, ToolTipIcon> hook = BalloonHook;
                    if (hook != null)
                    {
                        hook(title, hint, ToolTipIcon.Info);
                    }
                    else if (_tray != null)
                    {
                        _balloonShowsThreat = true;
                        _balloonShowsDns = false;
                        _balloonShowsStartup = false;
                        _tray.BalloonTipTitle = title;
                        _tray.BalloonTipText = hint;
                        _tray.BalloonTipIcon = ToolTipIcon.Info;
                        _tray.ShowBalloonTip(8000);
                    }
                }
                _pendingShown = pending;
                return hint;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Margen entre la amenaza que anota la cuarentena y el evento del arranque
        /// que el servicio escribe justo después (tras retirar la entrada).
        /// </summary>
        public static readonly TimeSpan StartupThreatWindow = TimeSpan.FromMinutes(5);

        /// <summary>
        /// La amenaza registrada (ruta y hora) es la de un evento «Amenaza» del arranque:
        /// el mismo archivo con una diferencia de hora de como mucho
        /// <see cref="StartupThreatWindow"/>.
        /// </summary>
        public static bool IsStartupThreat(string path, DateTime? threatUtc, IList<StartupEvent> events)
        {
            if (string.IsNullOrEmpty(path) || !threatUtc.HasValue || events == null) return false;
            DateTime when = threatUtc.Value.ToUniversalTime();
            foreach (StartupEvent e in events)
            {
                if (e == null || e.Verdict != StartupVerdict.Threat) continue;
                if (!string.Equals(e.Target, path, StringComparison.OrdinalIgnoreCase)) continue;
                TimeSpan diff = e.Utc.ToUniversalTime() - when;
                if (diff.Duration() <= StartupThreatWindow) return true;
            }
            return false;
        }

        /// <summary>
        /// Avisa en la bandeja de las novedades del arranque que ha escrito el servicio
        /// (startup-events.json): un globo por evento nuevo, una sola vez. Los eventos de
        /// más de 24 h no avisan; solo aparecen en la lista del Historial.
        /// </summary>
        public void CheckStartupNotifications()
        {
            try
            {
                IList<StartupEvent> events = StartupEventStore.Load();
                long last = _lastStartupShown;
                long newest = last;
                List<StartupEvent> fresh = new List<StartupEvent>();
                DateTime limit = DateTime.UtcNow.AddHours(-24);
                foreach (StartupEvent e in events)
                {
                    if (e == null || e.Id <= last) continue;
                    if (e.Id > newest) newest = e.Id;
                    if (e.Utc.ToUniversalTime() >= limit) fresh.Add(e);
                }
                if (newest == last) return;
                _lastStartupShown = newest;
                StateStore.Mutate(delegate (AppState s)
                {
                    if (s.LastStartupEventShown < newest) s.LastStartupEventShown = newest;
                });
                fresh.Sort(delegate (StartupEvent a, StartupEvent b) { return a.Id.CompareTo(b.Id); });

                // Si el Historial está a la vista, muestra ya las novedades.
                HistoryPage history = _pages == null ? null : _pages.Get("history") as HistoryPage;
                if (history != null && string.Equals(_pages.CurrentKey, "history", StringComparison.Ordinal))
                    history.RefreshStartupEvents();

                foreach (StartupEvent e in fresh)
                {
                    string title, text;
                    ToolTipIcon icon;
                    if (!StartupBalloon(e, out title, out text, out icon)) continue;
                    if (e.Verdict == StartupVerdict.Threat)
                        AppendLog(LogLevel.Threat, "Amenaza en el inicio de Windows: " + e.Name + " [" + e.Signature + "]");
                    ShowStartupBalloon(title, text, icon);
                }
            }
            catch
            {
            }
        }

        /// <summary>
        /// Título, texto (ya traducidos) e icono del aviso de un evento del arranque;
        /// false si el evento no se avisa.
        /// </summary>
        public static bool StartupBalloon(StartupEvent e, out string title, out string text, out ToolTipIcon icon)
        {
            title = null;
            text = null;
            icon = ToolTipIcon.Info;
            if (e == null) return false;
            string name = string.IsNullOrEmpty(e.Name) ? "-" : e.Name;
            string first;
            switch (e.Verdict)
            {
                case StartupVerdict.Clean:
                    title = L10n.T("ClamGuard");
                    first = L10n.T("{0} se ha añadido al inicio de Windows", name);
                    icon = ToolTipIcon.Info;
                    break;
                case StartupVerdict.NotScanned:
                    title = L10n.T("ClamGuard");
                    first = L10n.T("{0} se ha añadido al inicio de Windows sin analizar", name);
                    icon = ToolTipIcon.Info;
                    break;
                case StartupVerdict.Threat:
                    title = L10n.T("ClamGuard: amenaza detectada");
                    first = L10n.T("Amenaza en el inicio de Windows: {0}", name);
                    icon = ToolTipIcon.Warning;
                    break;
                case StartupVerdict.Suspicious:
                    title = L10n.T("ClamGuard");
                    first = L10n.T("Comando sospechoso en el inicio de Windows: {0}", name);
                    icon = ToolTipIcon.Warning;
                    break;
                default:
                    return false;
            }
            string path = string.IsNullOrEmpty(e.Target) ? e.Command : e.Target;
            text = string.IsNullOrEmpty(path) ? first : first + "\n" + path;
            // El texto de un globo admite como mucho 255 caracteres.
            if (text.Length > 255) text = text.Substring(0, 254) + "…";
            return true;
        }

        private void ShowStartupBalloon(string title, string text, ToolTipIcon icon)
        {
            Action<string, string, ToolTipIcon> hook = BalloonHook;
            if (hook != null)
            {
                hook(title, text, icon);
                _balloonShowsThreat = false;
                _balloonShowsStartup = true;
                _balloonShowsDns = false;
                return;
            }
            try
            {
                if (_tray == null) return;
                _tray.BalloonTipTitle = title;
                _tray.BalloonTipText = text;
                _tray.BalloonTipIcon = icon;
                _balloonShowsThreat = false;
                _balloonShowsStartup = true;
                _balloonShowsDns = false;
                _tray.ShowBalloonTip(8000);
            }
            catch
            {
            }
        }

        private async Task StartScan(List<string> targets)
        {
            CancellationTokenSource cts = new CancellationTokenSource();
            _operation = cts;
            SetBusy(true, "Preparando análisis…", true);
            _progress.Value = 0;
            _progress.IsIndeterminate = true;
            _lblPercent.Text = string.Empty;
            AppendLog(LogLevel.Info, "Análisis solicitado sobre " + targets.Count + " ruta(s).");
            Stopwatch watch = Stopwatch.StartNew();

            Progress<ScanProgress> progress = new Progress<ScanProgress>(UpdateScanProgress);
            ScanResult result = null;
            Dictionary<string, string> stopNotes = null;
            DetectionStopper stopper = CreateDetectionStopper();
            try
            {
                result = await Task.Run(delegate
                {
                    // Cada detección se corta en cuanto el motor la escribe; al terminar (también
                    // si el análisis falla) se espera la cola y se corta lo que faltase.
                    ScanResult found = null;
                    try
                    {
                        found = Scanner.Scan(_settings, targets, cts.Token, progress,
                            new Action<LogLevel, string>(LogFromAnyThread), stopper.AsCallback());
                    }
                    finally
                    {
                        stopNotes = stopper.Finish(found);
                    }
                    return found;
                });
            }
            catch (Exception ex)
            {
                AppendLog(LogLevel.Error, "Error al analizar: " + ex.Message);
            }

            watch.Stop();
            if (IsDisposed) return;
            _progress.IsIndeterminate = false;
            _lblPercent.Text = string.Empty;

            if (result == null)
            {
                EndOperation("El análisis no pudo completarse.");
                return;
            }

            if (result.Canceled)
            {
                EndOperation("Análisis cancelado.");
                return;
            }
            if (result.Failed)
            {
                EndOperation("El análisis falló.");
                Msg.Show(this, result.Error, "Análisis", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            StateStore.Mutate(delegate(AppState state)
            {
                state.LastScanUtc = AppState.ToUtc(DateTime.UtcNow);
                state.LastScanFiles = result.FilesScanned;
                state.LastScanThreats = result.Threats.Count;
            });

            string summary = string.Format("{0:N0} archivo(s) analizados · {1} amenaza(s) · {2:0.0} s",
                result.FilesScanned, result.Threats.Count, watch.Elapsed.TotalSeconds);
            EndOperation(summary);
            _progress.Value = 100;

            if (result.Threats.Count > 0)
            {
                using (ThreatDialog dialog = new ThreatDialog(result, _settings,
                    new Action<LogLevel, string>(LogFromAnyThread)))
                {
                    dialog.DetectionNotes = stopNotes;
                    dialog.ShowDialog(this);
                }
                RefreshStatusAsync();
            }
            else
            {
                AppendLog(LogLevel.Ok, "El equipo está limpio. No se encontraron amenazas.");
            }
        }

        /// <summary>
        /// Corte de las detecciones de un análisis manual mientras el análisis sigue, con
        /// <see cref="StopProcesses"/>; las notas van al registro.
        /// </summary>
        public DetectionStopper CreateDetectionStopper()
        {
            return new DetectionStopper(StopProcesses, new Action<LogLevel, string>(LogFromAnyThread));
        }

        /// <summary>
        /// Corta los procesos de cada detección de un resultado ya terminado (una vez por ruta) y
        /// devuelve la nota de cada ruta. Nunca lanza.
        /// </summary>
        public Dictionary<string, string> StopDetectedProcesses(ScanResult result)
        {
            return CreateDetectionStopper().Finish(result);
        }

        private void UpdateScanProgress(ScanProgress value)
        {
            if (value == null || IsDisposed) return;
            if (value.TotalFiles > 0)
            {
                _progress.IsIndeterminate = false;
                _progress.Value = value.Percent;
                _lblPercent.Text = value.Percent + "%";
                _lblActivity.Text = string.Format("{0} · {1:N0} de {2:N0} archivos",
                    string.IsNullOrEmpty(value.Phase) ? "Analizando" : value.Phase,
                    value.Files, value.TotalFiles);
                if (_busy && _nav != null)
                    _nav.SetActivity(string.IsNullOrEmpty(value.Phase) ? "Analizando" : value.Phase, value.Percent);
            }
            else
            {
                _progress.IsIndeterminate = true;
                _lblPercent.Text = string.Empty;
                _lblActivity.Text = string.IsNullOrEmpty(value.Phase) ? "Preparando…" : value.Phase;
                if (_busy && _nav != null) _nav.SetActivity(_lblActivity.Text, -1);
            }

            if (!string.IsNullOrEmpty(value.CurrentFile))
            {
                using (Graphics g = _lblSummary.CreateGraphics())
                {
                    _lblSummary.Text = Theme.Ellipsize(g, value.CurrentFile, _lblSummary.Font, _lblSummary.Width);
                }
            }
        }

        private async void Signatures_Click(object sender, EventArgs e)
        {
            if (_busy) return;
            string dir = AppPaths.FindClamAvDirectory(_settings.ClamAvDirectory);
            if (dir == null)
            {
                if (!EnsureEngine()) return;
            }
            await RunUpdate(true);
        }

        private async Task<bool> RunUpdate(bool showResult)
        {
            CancellationTokenSource cts = new CancellationTokenSource();
            _operation = cts;
            SetBusy(true, "Comprobando firmas de virus…", true);
            UpdateResult result = null;
            // Mientras se actualiza no se avisa de firmas viejas. El indicador se
            // apaga siempre, aunque algo falle, para que el aviso no quede oculto.
            _updatingSignatures = true;
            try
            {
                RefreshSignatureAge();
                UpdateTray(ResidentService.GetState());
                _progress.IsIndeterminate = true;
                _lblPercent.Text = string.Empty;
                AppendLog(LogLevel.Info, "Comprobando actualizaciones de firmas...");

                result = await Task.Run(delegate
                {
                    return ClamAv.RunFreshclam(_settings, cts.Token, delegate(string line)
                    {
                        LogFromAnyThread(LogLevel.Info, "freshclam: " + line);
                    });
                });
            }
            catch (Exception ex)
            {
                AppendLog(LogLevel.Error, "Error al actualizar: " + ex.Message);
            }
            finally
            {
                _updatingSignatures = false;
            }

            if (IsDisposed) return false;
            _operation = null;
            SetBusy(false, "Listo.", false);
            _progress.IsIndeterminate = false;

            if (result == null)
            {
                _lblSummary.Text = L10n.T("No se pudo comprobar la actualización.");
                return false;
            }

            _progress.Value = result.Success ? 100 : 0;
            _lblSummary.Text = result.Message;
            if (result.Canceled)
            {
                AppendLog(LogLevel.Warn, "Actualización cancelada.");
            }
            else if (result.Success)
            {
                AppendLog(LogLevel.Ok, result.Message);
            }
            else
            {
                AppendLog(LogLevel.Error, result.Message);
                if (showResult)
                    Msg.Show(this, result.Message, "Actualización de firmas",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            RefreshStatusAsync();
            return result.Success;
        }

        private async void Resident_Click(object sender, EventArgs e)
        {
            if (_busy) return;
            if (!RequireElevation()) return;
            ResidentState state = ResidentService.GetState();

            if (state == ResidentState.NotInstalled)
            {
                if (!EnsureEngine()) return;
                DialogResult answer = Msg.Show(this,
                    "Se instalará el servicio «" + AppPaths.ServiceDisplayName + "» y se iniciará automáticamente con Windows.\n\n" +
                    "La protección residente analiza los archivos nuevos o modificados de las carpetas configuradas.",
                    "Instalar protección residente", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (answer != DialogResult.Yes) return;

                SetBusy(true, "Instalando el servicio residente…", false);
                _progress.IsIndeterminate = true;
                AppendLog(LogLevel.Info, "Instalando el servicio residente...");
                string error = string.Empty;
                bool ok = false;
                try
                {
                    ok = await Task.Run(delegate { return ResidentService.Install(out error); });
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }
                if (IsDisposed) return;
                _operation = null;
                SetBusy(false, "Listo.", false);
                _progress.IsIndeterminate = false;
                _progress.Value = ok ? 100 : 0;

                if (ok)
                {
                    AppendLog(LogLevel.Ok, "Protección residente activada.");
                    ShowTrayBalloon("ClamGuard", "El sistema ahora está protegido por ClamGuard.");
                }
                else
                {
                    AppendLog(LogLevel.Error, "No se pudo activar el residente: " + error);
                    Msg.Show(this, error, "Protección residente", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                RefreshStatusAsync();
                return;
            }

            if (state == ResidentState.Running)
            {
                DialogResult answer = Msg.Show(this,
                    "Si detienes la protección residente, los archivos nuevos dejarán de analizarse en segundo plano.\n\n" +
                    "Se volverá a activar automáticamente la próxima vez que se abra ClamGuard o al iniciar sesión.\n\n¿Detenerla?",
                    "Detener protección", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (answer != DialogResult.Yes) return;

                SetBusy(true, "Deteniendo el servicio residente…", false);
                AppendLog(LogLevel.Warn, "Deteniendo el servicio residente...");
                string error = string.Empty;
                bool ok = false;
                try
                {
                    ok = await Task.Run(delegate { return ResidentService.Stop(out error); });
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }
                if (IsDisposed) return;
                _operation = null;
                SetBusy(false, "Listo.", false);
                if (ok) AppendLog(LogLevel.Ok, "Protección residente detenida.");
                else
                {
                    AppendLog(LogLevel.Error, error);
                    Msg.Show(this, error, "Protección residente", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                RefreshStatusAsync();
                return;
            }

            SetBusy(true, "Iniciando el servicio residente…", false);
            AppendLog(LogLevel.Info, "Iniciando el servicio residente...");
            string startError = string.Empty;
            bool started = false;
            try
            {
                started = await Task.Run(delegate { return ResidentService.Start(out startError); });
            }
            catch (Exception ex)
            {
                startError = ex.Message;
            }
            if (IsDisposed) return;
            _operation = null;
            SetBusy(false, "Listo.", false);
            if (started)
            {
                AppendLog(LogLevel.Ok, "Protección residente activa.");
                ShowTrayBalloon("ClamGuard", "El sistema ahora está protegido por ClamGuard.");
            }
            else
            {
                AppendLog(LogLevel.Error, startError);
                Msg.Show(this, startError, "Protección residente", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            RefreshStatusAsync();
        }

        private bool RequireElevation()
        {
            if (Elevation.IsElevated) return true;
            Msg.Show(this,
                "Esta acción necesita permisos de administrador para instalar ClamAV, " +
                "actualizar las firmas o controlar el servicio residente.\n\n" +
                "Cierra ClamGuard y vuelve a abrirlo aceptando el aviso de " +
                "Control de cuentas de usuario (UAC).",
                "Permisos de administrador", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }

        private async void BannerAction()
        {
            if (_busy) return;
            string dir = AppPaths.FindClamAvDirectory(_settings.ClamAvDirectory);
            // Faltan las firmas o están viejas: «Descargar firmas» / «Actualizar ahora».
            if (dir != null && (_bannerAge || !ClamAv.HasDatabase(AppPaths.DatabaseDir)))
            {
                if (!RequireElevation()) return;
                await RunUpdate(true);
                return;
            }
            if (dir != null) return;

            if (!RequireElevation()) return;

            DialogResult answer = Msg.Show(this,
                "ClamGuard descargará el instalador oficial de ClamAV desde GitHub (unos 220 MB) y lo instalará en modo silencioso.\n\n" +
                "Después se descargarán las firmas de virus (unos 300 MB adicionales).\n\n¿Continuar?",
                "Instalar ClamAV", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer != DialogResult.Yes) return;

            SetBusy(true, "Instalando ClamAV…", false);
            _progress.IsIndeterminate = true;
            InstallResult result = null;
            using (InstallDialog dialog = new InstallDialog())
            {
                Task<InstallResult> task = Task.Run(delegate
                {
                    return ClamInstaller.Install(_settings, dialog.Progress, dialog.Token,
                        new Action<LogLevel, string>(LogFromAnyThread));
                });
                Task closing = task.ContinueWith(delegate(Task finished)
                {
                    dialog.MarkCompleted();
                    try
                    {
                        if (!IsDisposed) BeginInvoke(new Action(dialog.Close));
                    }
                    catch
                    {
                    }
                });
                dialog.ShowDialog(this);
                try { await closing; }
                catch { }
                try
                {
                    result = await task;
                }
                catch (Exception ex)
                {
                    AppendLog(LogLevel.Error, "Instalación: " + ex.Message);
                }
            }

            if (IsDisposed) return;
            _operation = null;
            SetBusy(false, "Listo.", false);
            _progress.IsIndeterminate = false;
            _settings = AppSettings.Load();

            if (result == null)
            {
                _lblSummary.Text = L10n.T("La instalación no terminó correctamente.");
                return;
            }

            _lblSummary.Text = result.Message;
            if (result.Success)
            {
                AppendLog(LogLevel.Ok, result.Message);
                _progress.Value = 100;
                RefreshStatusAsync();
                if (result.SignaturesReady)
                {
                    // La protección residente se activa sola, sin preguntar.
                    bool residentOk = true;
                    string residentMessage = null;
                    // Ocupado mientras tanto: el botón del residente no debe lanzar
                    // otra instalación a la vez.
                    SetBusy(true, "Activando la protección residente…", false);
                    _progress.IsIndeterminate = true;
                    try
                    {
                        residentMessage = await Task.Run(delegate { return ResidentService.EnsureActive(out residentOk); });
                    }
                    catch (Exception ex)
                    {
                        residentOk = false;
                        residentMessage = "No se pudo activar la protección residente: " + ex.Message;
                    }
                    if (IsDisposed) return;
                    _operation = null;
                    SetBusy(false, "Listo.", false);
                    _progress.IsIndeterminate = false;
                    if (residentMessage != null) AppendLog(residentOk ? LogLevel.Ok : LogLevel.Warn, residentMessage);
                    RefreshStatusAsync();
                }
            }
            else
            {
                AppendLog(LogLevel.Error, result.Message);
                Msg.Show(this, result.Message, "Instalar ClamAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        /// <summary>Abre la página Ajustes en la sección indicada.</summary>
        private void ShowSettings(SettingsSection section)
        {
            if (!NavigateTo("settings", true)) return;
            SettingsPage page = _pages.Current as SettingsPage;
            if (page != null) page.ShowSection(section);
        }

        /// <summary>
        /// Desinstalación completa: programa, servicio residente, motor ClamAV,
        /// firmas, registros, configuración y cuarentena. Si el usuario confirma
        /// y la operación termina, ClamGuard se cierra para permitir el borrado
        /// de sus propios archivos.
        /// </summary>
        private void ShowUninstall()
        {
            if (_busy) return;
            if (DailyUpdate.IsRunning)
            {
                Msg.Show(this, "ClamGuard se está actualizando en segundo plano. Espera a que termine y vuelve a intentarlo.",
                    "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (!ConfirmPendingSettings()) return;
            bool completed = false;
            // Durante la desinstalación no se actualiza nada.
            if (_dailyTimer != null) _dailyTimer.Stop();
            try
            {
                using (UninstallDialog dialog = new UninstallDialog(_settings))
                {
                    dialog.ShowDialog(this);
                    completed = dialog.Completed;
                }
            }
            finally
            {
                if (!completed && _dailyTimer != null && !IsDisposed) _dailyTimer.Start();
            }
            if (!completed) return;

            _settings = AppSettings.Load();
            if (_trayTimer != null)
            {
                try { _trayTimer.Stop(); } catch { }
            }
            if (_tray != null)
            {
                try { _tray.Visible = false; } catch { }
            }
            _allowClose = true;
            Close();
        }

        /// <summary>
        /// Muestra la página Cuarentena (preguntando antes si Ajustes tiene cambios
        /// sin guardar). Funciona también con una operación en curso.
        /// </summary>
        private void ShowQuarantine()
        {
            NavigateTo("quarantine", true);
        }

        /// <summary>
        /// Muestra la página IOC. Se puede visitar aunque haya una operación en
        /// curso: la página deshabilita entonces sus acciones y lo explica.
        /// </summary>
        private void ShowIoc()
        {
            NavigateTo("ioc", true);
        }

        /// <summary>
        /// Muestra la página Cortafuegos. Se puede visitar aunque haya una operación
        /// en curso: la página deshabilita entonces sus acciones y lo explica.
        /// </summary>
        private void ShowFirewall()
        {
            NavigateTo("firewall", true);
        }

        /// <summary>
        /// Muestra la página Auditoría. Se puede visitar aunque haya una operación
        /// en curso: la página deshabilita entonces sus acciones y lo explica.
        /// </summary>
        private void ShowAudit()
        {
            NavigateTo("audit", true);
        }

        private async void CheckUpdates()
        {
            if (_busy) return;
            SetBusy(true, "Buscando actualizaciones...", false);
            AppendLog(LogLevel.Info, "Comprobando actualizaciones en GitHub...");
            UpdateInfo info = null;
            try
            {
                // En segundo plano: antes la ventana se quedaba congelada esperando a GitHub.
                info = await Task.Run(delegate { return UpdateChecker.Check(); });
            }
            catch { }
            if (IsDisposed) return;
            SetBusy(false, "Listo.", false);
            if (info == null)
            {
                AppendLog(LogLevel.Info, "No hay actualizaciones disponibles.");
                Msg.Show(this, "No hay actualizaciones disponibles o no se pudo consultar GitHub.",
                    "Actualizaciones", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            AppendLog(LogLevel.Ok, "Nueva versión disponible: " + info.Version);
            OfferUpdate(info);
        }

        /// <summary>
        /// Ofrece la nueva versión. Si GitHub publica el SHA-256 del paquete, se
        /// descarga y verifica antes de mostrarlo; si no, solo se abre la página
        /// oficial de la versión en el navegador (sin privilegios).
        /// </summary>
        private async void OfferUpdate(UpdateInfo info)
        {
            if (info == null || IsDisposed) return;
            string notes = string.IsNullOrEmpty(info.Notes) ? string.Empty : info.Notes + "\n\n";
            if (!info.CanVerify)
            {
                DialogResult open = Msg.Show(this,
                    "Hay una nueva versión disponible: " + info.Version + "\n\n" + notes +
                    "GitHub no publica un hash verificable para el paquete, así que ClamGuard no lo descargará " +
                    "automáticamente. ¿Abrir la página oficial de la versión?",
                    "Actualización disponible", MessageBoxButtons.YesNo, MessageBoxIcon.Information);
                if (open == DialogResult.Yes) SafeShell.OpenUrl(info.ReleaseUrl);
                return;
            }

            DialogResult answer = Msg.Show(this,
                "Hay una nueva versión disponible: " + info.Version + "\n\n" + notes +
                "¿Descargarla ahora? Se comprobará su huella SHA-256 antes de mostrártela.",
                "Actualización disponible", MessageBoxButtons.YesNo, MessageBoxIcon.Information);
            if (answer != DialogResult.Yes || _busy) return;

            SetBusy(true, "Descargando la actualización…", false);
            string error = null;
            string path = await Task.Run(delegate { return UpdateChecker.DownloadVerified(info, CancellationToken.None, out error); });
            if (IsDisposed) return;
            SetBusy(false, "Listo.", false);
            if (path == null)
            {
                AppendLog(LogLevel.Error, error);
                Msg.Show(this, error, "Actualizaciones", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            // La descarga está en la carpeta protegida, que el Explorador no puede
            // abrir: se copia (ya verificada) a la carpeta Descargas del usuario.
            string visible = path;
            try
            {
                string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
                Directory.CreateDirectory(downloads);
                visible = Path.Combine(downloads, Path.GetFileName(path));
                File.Copy(path, visible, true);
            }
            catch (Exception ex)
            {
                AppendLog(LogLevel.Warn, "No se pudo copiar la actualización a Descargas: " + ex.Message);
            }
            AppendLog(LogLevel.Ok, "Actualización verificada: " + visible);
            Msg.Show(this,
                "La actualización se descargó y su SHA-256 coincide con el publicado en GitHub.\n\n" +
                "Se abrirá la carpeta Descargas con el paquete. Cierra ClamGuard (Salir desde la bandeja), " +
                "descomprime el paquete y sustituye ClamGuard.exe.",
                "Actualizaciones", MessageBoxButtons.OK, MessageBoxIcon.Information);
            SafeShell.SelectFile(visible);
        }

        private void ShowSignatureDetails()
        {
            string dir = AppPaths.FindClamAvDirectory(_settings.ClamAvDirectory);
            if (dir == null)
            {
                Msg.Show(this, "ClamAV no está instalado.", "Firmas de virus",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            EngineInfo engine = ClamAv.QueryEngine(_settings);
            SignatureInfo sig = ClamAv.GetSignatureInfo(AppPaths.DatabaseDir);
            AppState state = StateStore.Load();
            DateTime? lastUpdate = AppState.ParseUtc(state.LastUpdateUtc);

            string text = "Motor ClamAV: " + (string.IsNullOrEmpty(engine.Version) ? "desconocido" : engine.Version) + Environment.NewLine +
                "Versión de firmas: " + (string.IsNullOrEmpty(engine.SignatureVersion) ? "sin datos" : engine.SignatureVersion) + Environment.NewLine +
                "Fecha de firmas: " + (string.IsNullOrEmpty(engine.SignatureDateText) ? sig.DateText : engine.SignatureDateText) + Environment.NewLine +
                "Tamaño de la base: " + ClamAv.FormatBytes(sig.TotalBytes) + Environment.NewLine +
                "Última comprobación: " + (lastUpdate.HasValue ? lastUpdate.Value.ToLocalTime().ToString("dd/MM/yyyy HH:mm") : "nunca") + Environment.NewLine +
                "Carpeta de ClamAV: " + dir + Environment.NewLine +
                "Base de datos: " + AppPaths.DatabaseDir;

            Msg.Show(this, text, "Detalles de las firmas", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            // Al apagar Windows, la pagina Herramientas no espera a Windows Update al cerrarse.
            if (e.CloseReason == CloseReason.WindowsShutDown) ToolsPage.WindowsShuttingDown = true;
            // Cerrar a mitad de la actualización del motor dejaría el residente
            // detenido: se espera (salvo al apagar Windows).
            if (DailyUpdate.IsRunning && e.CloseReason != CloseReason.WindowsShutDown &&
                e.CloseReason != CloseReason.TaskManagerClosing)
            {
                e.Cancel = true;
                _allowClose = false;
                Msg.Show(this, "ClamGuard se está actualizando en segundo plano. Espera a que termine y vuelve a intentarlo.",
                    "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (_allowClose) return;

            // Al apagar, cerrar sesión o desde el Administrador de tareas no se
            // cancela el cierre: antes ClamGuard bloqueaba el apagado de Windows.
            if (e.CloseReason == CloseReason.WindowsShutDown || e.CloseReason == CloseReason.TaskManagerClosing ||
                e.CloseReason == CloseReason.ApplicationExitCall)
            {
                if (_operation != null) { try { _operation.Cancel(); } catch { } }
                CancelPageActions();
                _allowClose = true;
                return;
            }

            // Una acción de página que no se puede cancelar (cortafuegos, auditoría,
            // servicio) o una restauración de la cuarentena: con el residente activo
            // la ventana solo se oculta (no se pierde nada); si no, hay que esperar.
            if (PageWorkBlocksExit())
            {
                e.Cancel = true;
                if (IsResidentRunning()) HideToTray();
                else AskUser(this, WaitForActionMessage, "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (_busy || PageWorkCancellable())
            {
                // Con el residente activo la ventana solo se oculta: Ajustes conserva sus cambios.
                bool residentRunning = IsResidentRunning();
                if (residentRunning && _operation == null)
                {
                    // Solo hay acciones de página: siguen en marcha y la ventana se oculta.
                    e.Cancel = true;
                    HideToTray();
                    return;
                }
                DialogResult answer = AskUser(this, BusyExitMessage(!residentRunning),
                    "Salir de ClamGuard", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (answer != DialogResult.Yes)
                {
                    e.Cancel = true;
                    return;
                }
                StopOperation();
                // Al ocultarse en la bandeja las acciones de página siguen en marcha.
                if (!residentRunning) CancelPageActions();
                if (residentRunning)
                {
                    e.Cancel = true;
                    HideToTray();
                }
                else
                {
                    _allowClose = true;
                }
                return;
            }

            // Con la protección residente activa, cerrar la ventana oculta
            // ClamGuard en la bandeja para que el icono siga visible.
            if (IsResidentRunning())
            {
                e.Cancel = true;
                HideToTray();
                return;
            }

            // Se cierra de verdad: antes se pregunta por los cambios sin guardar.
            if (!ConfirmPendingSettings()) e.Cancel = true;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                try { _channelCts.Cancel(); } catch { }
            }
            if (disposing)
            {
                if (_trayTimer != null)
                {
                    try { _trayTimer.Stop(); } catch { }
                    _trayTimer.Dispose();
                }
                if (_tray != null)
                {
                    try { _tray.Visible = false; } catch { }
                    _tray.Dispose();
                }
                if (_trayActiveIcon != null) _trayActiveIcon.Dispose();
                if (_trayIdleIcon != null) _trayIdleIcon.Dispose();
                if (_trayAttentionIcon != null) _trayAttentionIcon.Dispose();
                if (_trayDangerIcon != null) _trayDangerIcon.Dispose();

                if (_operation != null)
                {
                    try { _operation.Cancel(); } catch { }
                }
                if (_logFont != null) _logFont.Dispose();
                if (_logFontBold != null) _logFontBold.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
