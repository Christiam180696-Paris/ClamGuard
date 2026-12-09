using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina Herramientas: utilidades de Windows dentro de ClamGuard. Arriba, un
    /// resumen con la ultima limpieza y el estado; debajo, la tarjeta «Liberar
    /// espacio», que analiza en segundo plano cuanto ocupa cada categoria y borra
    /// las marcadas (RunAction: la aplicacion queda ocupada mientras borra).
    /// Despues, «Reparación de Windows» (SFC y DISM), que trabajan con un estado
    /// propio de la pagina (no ocupan la aplicacion y se pueden cancelar). Luego
    /// «Disco» (chkdsk /scan, reparar al reiniciar y defrag /O) y «Red» (vaciar la
    /// caché DNS y restablecer Winsock), por el mismo camino. Solo corre una
    /// herramienta a la vez.
    /// </summary>
    public sealed class ToolsPage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int ListRows = 6;
        private const string Caption = "Liberar espacio";
        /// <summary>SFC y DISM pueden tardar mucho en equipos lentos.</summary>
        public const int RepairTimeoutMs = 2 * 60 * 60 * 1000;
        /// <summary>Optimizar un disco duro grande puede llevar horas.</summary>
        public const int DefragTimeoutMs = 6 * 60 * 60 * 1000;
        /// <summary>ipconfig, netsh y fsutil terminan enseguida.</summary>
        public const int QuickTimeoutMs = 2 * 60 * 1000;

        public const string OfflineRepairScheduled = "La reparación se hará la próxima vez que reinicies el equipo.";
        public const string OfflineRepairFailed = "No se pudo programar la reparación.";
        public const string RestartToComplete = "Reinicia el equipo para completar el cambio.";
        /// <summary>Resumen de una herramienta que supero su tiempo maximo.</summary>
        public const string TimedOutSummary = "Se detuvo porque tardó demasiado.";
        private const string OfflineRepairCaption = "Reparar al reiniciar";

        private readonly IToolRunner _runner;
        private readonly Func<CleanupEngine> _cleanupFactory;

        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly CardPanel _notice;

        // Liberar espacio
        private readonly SectionCard _cleanupCard;
        private readonly LayoutRow _cleanupRow;
        private readonly Label _totalValue;
        private readonly Label _totalCaption;
        private readonly Label _status;
        private readonly ProgressBarEx _bar;
        private readonly StyledListView _list;
        private readonly CardPanel _result;
        private readonly Label _resultIcon;
        private readonly Label _resultText;
        private readonly RoundedButton _analyze;
        private readonly RoundedButton _clean;
        private readonly RoundedButton _cancel;

        private bool _layingOut;
        private bool _noticeShown;
        private bool _analyzed;
        private bool _analyzing;
        private bool _cleaning;
        private bool _cancelRequested;
        private bool _fillingList;
        private bool _cancelShown;
        private bool _resultShown;
        private CancellationTokenSource _cts;
        private Task _cleanTask;
        /// <summary>Motor de la limpieza en marcha (para saber si esta en el paso de Windows Update).</summary>
        private CleanupEngine _cleanEngine;

        // Reparacion de Windows
        private readonly SectionCard _repairCard;
        private readonly LayoutRow _repairRow;
        private readonly Panel _repairSeparator;
        private readonly RepairTool _sfc;
        private readonly RepairTool _dism;
        /// <summary>Herramienta en marcha (SFC, DISM, chkdsk, fsutil, defrag, ipconfig o netsh).</summary>
        private ToolRun _current;
        private int _repairRun;
        private Task _repairTask;

        // Disco
        private readonly SectionCard _diskCard;
        private readonly LayoutRow _diskRow;
        private readonly Label _driveCaption;
        private readonly WheelSafeComboBox _drives;
        private readonly Panel _diskSeparator1;
        private readonly Panel _diskSeparator2;
        private readonly RepairTool _chkdsk;
        private readonly RepairTool _defrag;
        private readonly RoundedButton _offlineRepair;
        /// <summary>Unidad («C:») cuyo ultimo chkdsk pidio reparar sin conexion.</summary>
        private string _offlineRepairDrive;
        private Func<IList<ToolDrive>> _driveSource;
        private int _driveGeneration;
        private bool _fillingDrives;
        private bool _mediaPending;

        // Red
        private readonly SectionCard _networkCard;
        private readonly LayoutRow _networkRow;
        private readonly Panel _networkSeparator;
        private readonly RepairTool _dns;
        private readonly RepairTool _winsock;

        /// <summary>
        /// Tipo de disco (SSD/HDD) por letra; se llama fuera del hilo de la
        /// interfaz. Por defecto, WMI. Las pruebas lo sustituyen (null: no se mira).
        /// </summary>
        public Func<IDictionary<string, string>> MediaTypeSource;

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show; las preguntas
        /// Si/No proponen «No»). Para pruebas: se sustituye para no abrir ventanas.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        /// <summary>
        /// Muestra la salida completa de una herramienta (titulo, texto); por
        /// defecto en TextReportDialog. Las pruebas lo sustituyen.
        /// </summary>
        public Action<string, string> ShowReport;

        public ToolsPage(IToolRunner runner, Func<CleanupEngine> cleanupFactory)
        {
            if (runner == null) throw new ArgumentNullException("runner");
            if (cleanupFactory == null) throw new ArgumentNullException("cleanupFactory");
            _runner = runner;
            _cleanupFactory = cleanupFactory;
            Ask = DefaultAsk;
            ShowReport = DefaultShowReport;
            Title = "Herramientas";
            Subtitle = L10n.T("Utilidades de Windows para liberar espacio y comprobar el sistema.");
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphTools, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "Herramientas de Windows";
            _summary.Dock = DockStyle.None;
            _summary.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _scroll.Controls.Add(_summary);

            _notice = NewNotice("Hay una operación en curso: la limpieza se habilitará cuando termine.");
            _scroll.Controls.Add(_notice);

            // --- Liberar espacio -----------------------------------------------
            _cleanupCard = NewCard("Liberar espacio",
                "Analiza cuánto ocupan los archivos temporales y las cachés de Windows y elige qué borrar. Los archivos en uso y los temporales de las últimas 24 horas se conservan.");
            _cleanupRow = new LayoutRow(ArrangeCleanup);
            _totalValue = NewLabel(string.Empty, 22f, FontStyle.Bold, Theme.TextPrimary);
            _totalValue.AutoEllipsis = false;
            _totalValue.TextAlign = ContentAlignment.BottomLeft;
            _totalCaption = NewLabel(string.Empty, 9.5f, FontStyle.Regular, Theme.TextSecondary);
            _totalCaption.TextAlign = ContentAlignment.BottomLeft;
            _status = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.TextSecondary);
            _status.TextChanged += delegate { if (_cleanupRow != null) _cleanupRow.PerformLayout(); };
            _bar = new ProgressBarEx();
            _bar.BackColor = Theme.Surface;
            _bar.Visible = false;
            _analyze = NewButton("Analizar", ButtonStyle.Secondary, 110);
            _analyze.Click += delegate { StartAnalysis(); };
            _clean = NewButton("Limpiar seleccionado", ButtonStyle.Primary, 170);
            _clean.Click += Clean_Click;
            _cancel = NewButton("Cancelar", ButtonStyle.Secondary, 100);
            _cancel.Visible = false;
            _cancel.Click += delegate { CancelAction(); };

            _list = new StyledListView();
            _list.CheckBoxes = true;
            _list.MultiSelect = false;
            _list.Columns.Add("Categoría", Px(220));
            _list.Columns.Add("Descripción", Px(420));
            _list.Columns.Add("Archivos", Px(90), HorizontalAlignment.Right);
            _list.Columns.Add("Tamaño", Px(100), HorizontalAlignment.Right);
            _list.ItemCheck += delegate(object sender, ItemCheckEventArgs e)
            {
                // Mientras se analiza o se limpia la seleccion no cambia; con SFC,
                // DISM o las demas herramientas en marcha si se puede preparar.
                if (!_fillingList && (CleanupRunning || ActionRunning)) e.NewValue = e.CurrentValue;
            };
            _list.ItemChecked += delegate
            {
                if (_fillingList) return;
                UpdateSelectionText();
                UpdateState();
            };

            _result = new CardPanel();
            _result.CornerRadius = 10;
            _result.BackColor = Theme.Surface;
            _result.Visible = false;
            _resultIcon = new Label();
            _resultIcon.Font = Theme.Icon(12f);
            _resultIcon.AutoSize = false;
            _resultIcon.TextAlign = ContentAlignment.MiddleCenter;
            _resultText = new Label();
            _resultText.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _resultText.ForeColor = Theme.TextPrimary;
            _resultText.AutoSize = false;
            _resultText.AutoEllipsis = true;
            _resultText.TextAlign = ContentAlignment.MiddleLeft;
            _result.Controls.Add(_resultIcon);
            _result.Controls.Add(_resultText);
            _result.Layout += delegate
            {
                int h = _result.ClientSize.Height;
                // Por dentro del borde: las etiquetas no tapan la linea de la tarjeta.
                _resultIcon.SetBounds(Px(12), Px(2), Px(24), Math.Max(1, h - Px(4)));
                _resultText.SetBounds(Px(44), Px(2), Math.Max(40, _result.ClientSize.Width - Px(58)), Math.Max(1, h - Px(4)));
            };

            _cleanupRow.Controls.Add(_totalValue);
            _cleanupRow.Controls.Add(_totalCaption);
            _cleanupRow.Controls.Add(_cancel);
            _cleanupRow.Controls.Add(_analyze);
            _cleanupRow.Controls.Add(_clean);
            _cleanupRow.Controls.Add(_status);
            _cleanupRow.Controls.Add(_bar);
            _cleanupRow.Controls.Add(_list);
            _cleanupRow.Controls.Add(_result);
            _cleanupRow.Ready = true;
            _cleanupCard.AddRow(_cleanupRow);
            _scroll.Controls.Add(_cleanupCard);

            // --- Reparacion de Windows -----------------------------------------
            _repairCard = NewCard("Reparación de Windows",
                "Comprueba y repara los archivos de Windows con las herramientas del propio sistema. Puedes seguir usando ClamGuard mientras trabajan.");
            _repairRow = new LayoutRow(ArrangeRepair);
            _sfc = new RepairTool(this, ToolResultStore.Sfc, "sfc.exe", "/scannow", false, true, RepairTimeoutMs,
                "Comprobar archivos del sistema",
                "Busca archivos de Windows dañados o modificados y los sustituye por la copia correcta (sfc /scannow). Suele tardar entre 10 y 30 minutos.",
                "Comprobar", "Comprobando los archivos del sistema…", "Comprobando los archivos del sistema… {0} %",
                ToolParsers.Sfc);
            _dism = new RepairTool(this, ToolResultStore.Dism, "DISM.exe", "/Online /Cleanup-Image /RestoreHealth", false, true, RepairTimeoutMs,
                "Reparar la imagen de Windows",
                "Repara la copia de Windows de la que SFC toma los archivos buenos; puede descargar lo necesario de Windows Update (DISM /RestoreHealth). Puede tardar bastante.",
                "Reparar", "Reparando la imagen de Windows…", "Reparando la imagen de Windows… {0} %",
                ToolParsers.Dism);
            _repairSeparator = new Panel();
            _repairSeparator.BackColor = Theme.Border;
            _repairSeparator.Height = 1;
            _sfc.AddTo(_repairRow);
            _repairRow.Controls.Add(_repairSeparator);
            _dism.AddTo(_repairRow);
            _repairRow.Ready = true;
            _repairCard.AddRow(_repairRow);
            _scroll.Controls.Add(_repairCard);

            // --- Disco ---------------------------------------------------------
            _diskCard = NewCard("Disco",
                "Comprueba el sistema de archivos y optimiza las unidades del equipo. Puedes seguir usando ClamGuard mientras trabajan.");
            _diskRow = new LayoutRow(ArrangeDisk);
            _driveCaption = NewLabel("Unidad", 9f, FontStyle.Bold, Theme.TextPrimary);
            _drives = new WheelSafeComboBox();
            _drives.DropDownStyle = ComboBoxStyle.DropDownList;
            _drives.Font = Theme.Ui(9f, FontStyle.Regular);
            _drives.SelectedIndexChanged += delegate
            {
                if (_fillingDrives) return;
                UpdateState();
                SyncDriveResults();
                RelayoutTools();
            };
            _chkdsk = new RepairTool(this, ToolResultStore.Chkdsk, "chkdsk.exe", "{0} /scan", true, true, RepairTimeoutMs,
                "Comprobar el disco",
                "Busca errores en el sistema de archivos de la unidad sin dejar de usarla (chkdsk /scan). Si hay algo que reparar sin conexión, te propone hacerlo al reiniciar.",
                "Comprobar errores", "Comprobando la unidad {0}…", "Comprobando la unidad {1}… {0} %",
                ToolParsers.ChkdskScan);
            _offlineRepair = NewButton(OfflineRepairCaption, ButtonStyle.Primary, 150);
            _offlineRepair.Visible = false;
            _offlineRepair.Click += delegate { ScheduleOfflineRepair(); };
            _chkdsk.Extra = _offlineRepair;
            _chkdsk.NotRunOnDrive = "Aún no se ha comprobado esta unidad.";
            _defrag = new RepairTool(this, ToolResultStore.Defrag, "defrag.exe", "{0} /O", true, true, DefragTimeoutMs,
                "Optimizar la unidad",
                "Desfragmenta los discos duros y envía TRIM a los SSD, según el tipo de unidad (defrag /O). En discos grandes puede tardar bastante.",
                "Optimizar unidad", "Optimizando la unidad {0}…", "Optimizando la unidad {1}… {0} %",
                ToolParsers.Generic);
            _defrag.NotRunOnDrive = "Aún no se ha optimizado esta unidad.";
            _diskSeparator1 = NewSeparator();
            _diskSeparator2 = NewSeparator();
            _diskRow.Controls.Add(_driveCaption);
            _diskRow.Controls.Add(_drives);
            _diskRow.Controls.Add(_diskSeparator1);
            _chkdsk.AddTo(_diskRow);
            _diskRow.Controls.Add(_diskSeparator2);
            _defrag.AddTo(_diskRow);
            _diskRow.Ready = true;
            _diskCard.AddRow(_diskRow);
            _scroll.Controls.Add(_diskCard);

            // --- Red -----------------------------------------------------------
            _networkCard = NewCard("Red",
                "Arregla problemas de conexión habituales con las herramientas de red de Windows.");
            _networkRow = new LayoutRow(ArrangeNetwork);
            _dns = new RepairTool(this, ToolResultStore.Dns, "ipconfig.exe", "/flushdns", false, false, QuickTimeoutMs,
                "Caché DNS",
                "Borra las direcciones de sitios web que Windows tiene guardadas. Útil si una página no carga o se abre una versión antigua (ipconfig /flushdns).",
                "Vaciar caché DNS", "Vaciando la caché DNS…", "Vaciando la caché DNS…",
                ToolParsers.Generic);
            _winsock = new RepairTool(this, ToolResultStore.Winsock, "netsh.exe", "winsock reset", false, false, QuickTimeoutMs,
                "Winsock",
                "Devuelve la configuración de red de Windows a su estado inicial; arregla conexiones estropeadas por programas que la modifican (netsh winsock reset). Después hay que reiniciar el equipo.",
                "Restablecer Winsock", "Restableciendo Winsock…", "Restableciendo Winsock…",
                ToolParsers.Generic);
            _winsock.SuccessHint = RestartToComplete;
            _networkSeparator = NewSeparator();
            _dns.AddTo(_networkRow);
            _networkRow.Controls.Add(_networkSeparator);
            _winsock.AddTo(_networkRow);
            _networkRow.Ready = true;
            _networkCard.AddRow(_networkRow);
            _scroll.Controls.Add(_networkCard);

            MediaTypeSource = ToolDrives.DetectMediaTypes;
            _driveSource = ToolDrives.FromSystem;
            ReloadDrives();

            ShowNotAnalyzed();
            UpdateSummary();
            UpdateRepairLast();
            ResumeLayout(true);
            UpdateState();
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas y para la ventana principal
        // ------------------------------------------------------------------

        /// <summary>Ejecutor de las herramientas de Windows (las pruebas pasan uno falso).</summary>
        public IToolRunner Runner { get { return _runner; } }

        public SummaryCard Summary { get { return _summary; } }
        public StyledListView CleanupList { get { return _list; } }
        public RoundedButton AnalyzeButton { get { return _analyze; } }
        public RoundedButton CleanButton { get { return _clean; } }
        public RoundedButton CancelButton { get { return _cancel; } }

        /// <summary>Linea de estado de la limpieza (seleccion, progreso o cancelacion).</summary>
        public string CleanupStatus { get { return _status.Text; } }

        /// <summary>Resultado de la ultima limpieza en esta sesion (vacio si no hay).</summary>
        public string CleanupResult { get { return _resultShown ? _resultText.Text : string.Empty; } }

        public bool IsAnalyzing { get { return _analyzing; } }
        public bool IsCleaning { get { return _cleaning; } }

        /// <summary>Tarjeta «Reparación de Windows».</summary>
        public SectionCard RepairCard { get { return _repairCard; } }

        /// <summary>Fila «Comprobar archivos del sistema» (sfc /scannow).</summary>
        public RepairTool Sfc { get { return _sfc; } }

        /// <summary>Fila «Reparar la imagen de Windows» (DISM /RestoreHealth).</summary>
        public RepairTool Dism { get { return _dism; } }

        /// <summary>Tarjeta «Disco».</summary>
        public SectionCard DiskCard { get { return _diskCard; } }

        /// <summary>Tarjeta «Red».</summary>
        public SectionCard NetworkCard { get { return _networkCard; } }

        /// <summary>Selector de unidad de la tarjeta «Disco».</summary>
        public ComboBox DriveList { get { return _drives; } }

        /// <summary>Unidad elegida (null si no hay ninguna).</summary>
        public ToolDrive SelectedDrive { get { return _drives.SelectedItem as ToolDrive; } }

        /// <summary>Fila «Comprobar el disco» (chkdsk X: /scan).</summary>
        public RepairTool Chkdsk { get { return _chkdsk; } }

        /// <summary>«Reparar al reiniciar» (fsutil dirty set X:), solo tras un chkdsk que lo pide.</summary>
        public RoundedButton OfflineRepairButton { get { return _offlineRepair; } }

        /// <summary>Fila «Optimizar la unidad» (defrag X: /O).</summary>
        public RepairTool Defrag { get { return _defrag; } }

        /// <summary>Fila «Caché DNS» (ipconfig /flushdns).</summary>
        public RepairTool Dns { get { return _dns; } }

        /// <summary>Fila «Winsock» (netsh winsock reset).</summary>
        public RepairTool Winsock { get { return _winsock; } }

        /// <summary>
        /// Unidades fijas que ofrece el selector (por defecto, DriveInfo). Al
        /// cambiarla se vuelve a cargar la lista; las pruebas pasan una propia.
        /// </summary>
        public Func<IList<ToolDrive>> DriveSource
        {
            get { return _driveSource; }
            set
            {
                _driveSource = value;
                ReloadDrives();
            }
        }

        /// <summary>Elige la unidad con esa letra («C:»); false si no esta en la lista.</summary>
        public bool SelectDrive(string letter)
        {
            for (int i = 0; i < _drives.Items.Count; i++)
            {
                ToolDrive drive = _drives.Items[i] as ToolDrive;
                if (drive != null && string.Equals(drive.Letter, letter, StringComparison.OrdinalIgnoreCase))
                {
                    _drives.SelectedIndex = i;
                    return true;
                }
            }
            return false;
        }

        /// <summary>Hay una herramienta de la pagina en marcha (solo una a la vez).</summary>
        public bool ToolRunning { get { return CleanupRunning || _current != null; } }

        /// <summary>El analisis o la limpieza estan en marcha.</summary>
        private bool CleanupRunning { get { return _analyzing || _cleaning; } }

        /// <summary>El aviso «Hay una operación en curso» esta a la vista.</summary>
        public bool BusyNoticeShown { get { return AppBusy && _noticeShown; } }

        public override bool HostScrolls { get { return false; } }

        /// <summary>No se reinicia para actualizar con una herramienta en marcha.</summary>
        public override bool SafeToRestart { get { return base.SafeToRestart && !ToolRunning; } }

        /// <summary>
        /// El analisis y la limpieza se detienen entre un archivo y el siguiente;
        /// SFC, DISM, chkdsk y defrag terminan su proceso. ipconfig, netsh y fsutil
        /// terminan enseguida y no se cancelan.
        /// </summary>
        public override bool CanCancelAction
        {
            get { return (_current != null && _current.Cancellable) || (CleanupRunning && _cts != null); }
        }

        /// <summary>Con ipconfig, netsh o fsutil en marcha se espera a que terminen (unos segundos).</summary>
        public override bool BlocksExit
        {
            get { return base.BlocksExit || (_current != null && !_current.Cancellable); }
        }

        public override bool CancelAction()
        {
            if (!CanCancelAction) return false;
            ToolRun run = _current;
            if (run != null)
            {
                try { run.Cts.Cancel(); }
                catch (ObjectDisposedException) { }
                run.Tool.ShowCanceling();
                UpdateState();
                return true;
            }
            try { _cts.Cancel(); }
            catch (ObjectDisposedException) { }
            _cancelRequested = true;
            _status.Text = L10n.T("Cancelando…");
            UpdateState();
            return true;
        }

        /// <summary>
        /// Escape: SFC, DISM, chkdsk y defrag tardan mucho, asi que antes de
        /// cancelarlos se pregunta (por defecto «No»). El analisis y la limpieza se
        /// cancelan sin mas.
        /// </summary>
        public override bool CancelActionByUser()
        {
            ToolRun run = _current;
            if (run != null)
            {
                if (!run.Cancellable) return false;
                DialogResult answer = AskUser(L10n.T("¿Cancelar «{0}»? Tendrás que volver a empezar desde el principio.", run.Tool.Title),
                    run.Tool.Title, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (answer != DialogResult.Yes) return false;
                // Mientras se preguntaba pudo terminar.
                if (_current != run) return false;
            }
            return CancelAction();
        }

        public override void OnPageShown()
        {
            base.OnPageShown();
            FinishPendingRun();
            UpdateSummary();
            UpdateRepairLast();
        }

        public override void SetAppBusy(bool busy)
        {
            base.SetAppBusy(busy);
            UpdateState();
        }

        /// <summary>
        /// Muestra el resultado de un analisis (lo usa el propio analisis; tambien
        /// las pruebas y las capturas). Todo queda marcado salvo la papelera, que
        /// decide el usuario.
        /// </summary>
        public void ShowCategories(List<CleanupCategory> categories)
        {
            if (categories == null) categories = new List<CleanupCategory>();
            _fillingList = true;
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                foreach (CleanupCategory cat in categories)
                {
                    if (cat == null) continue;
                    ListViewItem item = new ListViewItem(L10n.T(cat.Title ?? CleanupEngine.TitleFor(cat.Kind)));
                    item.SubItems.Add(DescriptionFor(cat.Kind));
                    item.SubItems.Add(cat.Kind == CleanupKind.RecycleBin ? "—" : cat.Files.ToString());
                    item.SubItems.Add(ClamAv.FormatBytes(cat.Bytes));
                    item.Tag = cat;
                    item.Checked = cat.Kind != CleanupKind.RecycleBin;
                    _list.Items.Add(item);
                }
            }
            finally
            {
                _list.EndUpdate();
                _fillingList = false;
            }
            _analyzed = true;
            long total = 0;
            foreach (CleanupCategory cat in categories) if (cat != null) total += Math.Max(0, cat.Bytes);
            _totalValue.Text = ClamAv.FormatBytes(total);
            _totalCaption.Text = L10n.T("se pueden liberar");
            SetEmpty(L10n.T("No hay nada que liberar."), Theme.GlyphCheck, Theme.Success, Theme.SuccessSoft);
            UpdateSelectionText();
            UpdateState();
            _cleanupRow.PerformLayout();
        }

        /// <summary>
        /// Muestra bajo la lista el resultado de una limpieza (lo usa la propia
        /// limpieza al terminar; tambien las capturas).
        /// </summary>
        public void ShowCleanupResult(CleanupSummary summary)
        {
            if (summary == null) return;
            ShowResult(CleanupResultText(summary), !summary.Canceled);
        }

        /// <summary>Texto del resultado de una limpieza («Se liberaron X. …»).</summary>
        public static string CleanupResultText(CleanupSummary summary)
        {
            if (summary == null) return string.Empty;
            string freed = ClamAv.FormatBytes(summary.BytesFreed);
            string text = summary.Canceled
                ? L10n.T("Limpieza cancelada. Se liberaron {0}.", freed)
                : L10n.T("Se liberaron {0}.", freed);
            if (summary.FilesSkipped == 1)
                text += " " + L10n.T("1 archivo estaba en uso y se saltó.");
            else if (summary.FilesSkipped > 1)
                text += " " + L10n.T("{0} archivos estaban en uso y se saltaron.", summary.FilesSkipped);
            if (summary.FilesRecent > 0)
                text += " " + L10n.T("Se conservaron los archivos de las últimas 24 horas.");
            if (summary.RootsSkipped > 0)
                text += " " + L10n.T("Algunas carpetas no se pudieron comprobar y se saltaron.");
            return text;
        }

        /// <summary>
        /// Fecha cercana en palabras («hoy a las 10:30», «ayer a las 9:05», «hace 3
        /// días»); si es antigua, la fecha corta.
        /// </summary>
        public static string FriendlyDate(DateTime whenUtc, DateTime nowLocal)
        {
            DateTime local = whenUtc.Kind == DateTimeKind.Local ? whenUtc : DateTime.SpecifyKind(whenUtc, DateTimeKind.Utc).ToLocalTime();
            int days = (nowLocal.Date - local.Date).Days;
            string time = local.ToString("t");
            if (days <= 0) return L10n.T("hoy a las {0}", time);
            if (days == 1) return L10n.T("ayer a las {0}", time);
            if (days < 7) return L10n.T("hace {0} días", days);
            // La misma fecha completa que el resto de la aplicacion, en los dos idiomas.
            return local.ToString("dd/MM/yyyy", System.Globalization.CultureInfo.InvariantCulture);
        }

        /// <summary>Explicacion corta de cada categoria para la lista.</summary>
        public static string DescriptionFor(CleanupKind kind)
        {
            switch (kind)
            {
                case CleanupKind.WindowsTemp: return L10n.T("Archivos que Windows y los instaladores dejan en la carpeta Temp del sistema.");
                case CleanupKind.UserTemp: return L10n.T("Archivos temporales de los programas en cada perfil de usuario.");
                case CleanupKind.RecycleBin: return L10n.T("Lo que has borrado. Revísala antes: no se podrá recuperar.");
                case CleanupKind.UpdateCache: return L10n.T("Descargas de actualizaciones de Windows que ya no hacen falta.");
                case CleanupKind.Thumbnails: return L10n.T("Vistas previas de imágenes y vídeos; Windows las vuelve a crear.");
                default: return L10n.T("Informes de errores de programas guardados por Windows.");
            }
        }

        /// <summary>
        /// Windows se esta apagando o cerrando la sesion (lo marca la ventana
        /// principal): al salir no se espera mas de lo imprescindible.
        /// </summary>
        public static volatile bool WindowsShuttingDown;

        /// <summary>
        /// Cuanto se espera, al cerrar la pagina, a que una limpieza cancelada
        /// termine: en el paso de Windows Update lo que puede tardar el servicio
        /// (para dejarlo arrancado); si no, unos segundos; al apagar, casi nada.
        /// </summary>
        public static TimeSpan CleanupExitWait(bool updateServiceStep, bool shuttingDown)
        {
            if (shuttingDown) return TimeSpan.FromSeconds(2);
            if (updateServiceStep) return CleanupEngine.UpdateServiceWorstCase;
            return TimeSpan.FromSeconds(5);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                CancellationTokenSource cts = _cts;
                if (cts != null)
                {
                    try { cts.Cancel(); }
                    catch (ObjectDisposedException) { }
                }
                // SFC, DISM, chkdsk o defrag: el ejecutor termina su proceso al cancelar.
                ToolRun run = _current;
                if (run != null && run.Cancellable)
                {
                    try { run.Cts.Cancel(); }
                    catch (ObjectDisposedException) { }
                }
                // Se espera a que el ejecutor termine el proceso (Kill espera hasta 5 s)
                // para no dejar sfc.exe o DISM.exe huerfanos al salir; ipconfig, netsh
                // y fsutil terminan solos en ese tiempo.
                Task repairTask = _repairTask;
                if (repairTask != null && !repairTask.IsCompleted)
                {
                    try { repairTask.Wait(TimeSpan.FromSeconds(6)); }
                    catch (Exception) { }
                }
                // Una limpieza se detiene en el siguiente archivo. Si esta en el paso
                // de Windows Update se espera lo que puede tardar el servicio, para
                // dejarlo arrancado; si no, poco. Al apagar Windows, casi nada.
                Task clean = _cleanTask;
                CleanupEngine engine = _cleanEngine;
                if (clean != null && !clean.IsCompleted)
                {
                    System.Diagnostics.Stopwatch waited = System.Diagnostics.Stopwatch.StartNew();
                    while (!clean.IsCompleted)
                    {
                        bool updateStep = engine != null && engine.InUpdateServiceStep;
                        TimeSpan left = CleanupExitWait(updateStep, WindowsShuttingDown) - waited.Elapsed;
                        if (left <= TimeSpan.Zero) break;
                        try { clean.Wait(left < TimeSpan.FromMilliseconds(200) ? left : TimeSpan.FromMilliseconds(200)); }
                        catch (Exception) { break; }
                    }
                }
            }
            base.Dispose(disposing);
        }

        // ------------------------------------------------------------------
        // Construccion
        // ------------------------------------------------------------------

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private SectionCard NewCard(string title, string description)
        {
            SectionCard card = new SectionCard(title, description);
            // Sin AutoSize: la pagina le da el ancho de la columna y la tarjeta calcula su alto.
            card.AutoSize = false;
            card.Dock = DockStyle.None;
            card.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            return card;
        }

        private static Panel NewSeparator()
        {
            Panel separator = new Panel();
            separator.BackColor = Theme.Border;
            separator.Height = 1;
            return separator;
        }

        private static CardPanel NewNotice(string text)
        {
            CardPanel notice = new CardPanel();
            notice.FillColor = Theme.WarningSoft;
            notice.BorderColor = Theme.WarningBorder;
            notice.BackColor = Theme.Background;
            notice.Visible = false;
            Label icon = new Label();
            icon.Font = Theme.Icon(12f);
            icon.Text = Theme.GlyphInfo;
            icon.ForeColor = Theme.Warning;
            icon.BackColor = Theme.WarningSoft;
            icon.AutoSize = false;
            icon.TextAlign = ContentAlignment.MiddleCenter;
            Label label = new Label();
            label.Text = text;
            label.Font = Theme.Ui(9f, FontStyle.Regular);
            label.ForeColor = Theme.Warning;
            label.BackColor = Theme.WarningSoft;
            label.AutoSize = false;
            label.AutoEllipsis = true;
            label.TextAlign = ContentAlignment.MiddleLeft;
            notice.Controls.Add(icon);
            notice.Controls.Add(label);
            notice.Layout += delegate
            {
                int h = notice.ClientSize.Height;
                icon.SetBounds(Px(14), Px(2), Px(24), Math.Max(1, h - Px(4)));
                label.SetBounds(Px(44), Px(2), Math.Max(40, notice.ClientSize.Width - Px(58)), Math.Max(1, h - Px(4)));
            };
            return notice;
        }

        private static RoundedButton NewButton(string text, ButtonStyle style, int minWidth)
        {
            RoundedButton button = new RoundedButton();
            button.Text = text;
            button.Style = style;
            button.BackColor = Theme.Surface;
            button.Font = Theme.Ui(9f, FontStyle.Bold);
            button.Size = new Size(minWidth, 34);
            button.Tag = minWidth;
            return button;
        }

        /// <summary>Ancho segun el texto (ya traducido) y alto fijo, en pixeles reales.</summary>
        private static void FitButton(RoundedButton button)
        {
            int min = button.Tag is int ? (int)button.Tag : 100;
            int width = Math.Max(Px(min), TextRenderer.MeasureText(button.Text, button.Font).Width + Px(32));
            int height = Px(34);
            if (button.Width != width || button.Height != height) button.Size = new Size(width, height);
        }

        private static Label NewLabel(string text, float size, FontStyle style, Color color)
        {
            Label label = new Label();
            label.Text = text;
            label.Font = Theme.Ui(size, style);
            label.ForeColor = color;
            label.BackColor = Theme.Surface;
            label.AutoSize = false;
            label.AutoEllipsis = true;
            label.TextAlign = ContentAlignment.MiddleLeft;
            return label;
        }

        // ------------------------------------------------------------------
        // Distribucion
        // ------------------------------------------------------------------

        private void LayoutColumn()
        {
            // Durante la construccion las tarjetas aun no existen.
            if (_layingOut || _cleanupCard == null || _cleanupRow == null || _repairCard == null || _repairRow == null ||
                _diskCard == null || _diskRow == null || _networkCard == null || _networkRow == null) return;
            _layingOut = true;
            try
            {
                int available = Math.Max(1, _scroll.ClientSize.Width);
                int width = Math.Min(Px(MaxColumnWidth), available);
                int x = Math.Max(0, (available - width) / 2);
                int y = _scroll.AutoScrollPosition.Y;

                if (_summary.Left != x || _summary.Top != y || _summary.Width != width)
                    _summary.SetBounds(x, y, width, _summary.Height);
                _summary.PerformLayout();
                y += _summary.Height + Px(CardGap);

                if (_noticeShown)
                {
                    _notice.SetBounds(x, y, width, Px(44));
                    _notice.PerformLayout();
                    y += Px(44) + Px(12);
                }

                PlaceCard(_cleanupCard, _cleanupRow, x, y, width);
                y += _cleanupCard.Height + Px(CardGap);

                PlaceCard(_repairCard, _repairRow, x, y, width);
                y += _repairCard.Height + Px(CardGap);

                PlaceCard(_diskCard, _diskRow, x, y, width);
                y += _diskCard.Height + Px(CardGap);

                PlaceCard(_networkCard, _networkRow, x, y, width);
                y += _networkCard.Height + Px(CardGap);
            }
            finally
            {
                _layingOut = false;
            }
        }

        private static void PlaceCard(SectionCard card, LayoutRow row, int x, int y, int width)
        {
            if (card.Left != x || card.Top != y || card.Width != width)
                card.SetBounds(x, y, width, card.Height);
            row.PerformLayout();
            card.PerformLayout();
            if (card.Body != null) card.Body.PerformLayout();
            card.PerformLayout();
        }

        private int ArrangeCleanup(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            int gap = Px(8);
            FitButton(_analyze);
            FitButton(_clean);
            FitButton(_cancel);
            int buttonsWidth = _analyze.Width + gap + _clean.Width + (_cancelShown ? _cancel.Width + gap : 0);

            int y = Px(2);
            int headHeight = Px(40);
            int valueWidth = _totalValue.Text.Length == 0 ? 0 :
                TextRenderer.MeasureText(_totalValue.Text, _totalValue.Font).Width + Px(4);
            int captionWidth = TextRenderer.MeasureText(_totalCaption.Text, _totalCaption.Font).Width + Px(8);
            int headText = valueWidth + (valueWidth > 0 ? Px(4) : 0) + captionWidth;
            // Si no caben junto a la cifra, los botones bajan a su propia linea.
            bool buttonsBelow = headText + Px(16) + buttonsWidth > inner;
            int buttonsTop = buttonsBelow ? y + headHeight + Px(10) : y + (headHeight - _analyze.Height) / 2 + Px(3);
            int statusTop = (buttonsBelow ? buttonsTop + _analyze.Height : y + headHeight) + Px(10);
            int barTop = statusTop + Px(22);
            // Sin nada que contar (antes del primer analisis) la linea de estado no ocupa sitio.
            int listTop = _status.Text.Length > 0 ? barTop + Px(6) + Px(12) : statusTop + Px(4);
            int listHeight = Px(32) * (ListRows + 1) + Px(4);
            int bottom = listTop + listHeight;
            int resultTop = bottom + Px(12);
            if (_resultShown) bottom = resultTop + Px(44);
            int height = bottom + Px(18);

            if (apply)
            {
                int textWidth = buttonsBelow ? inner : Math.Max(0, inner - buttonsWidth - Px(16));
                _totalValue.SetBounds(pad, y, Math.Min(valueWidth, textWidth), headHeight);
                int captionLeft = pad + valueWidth + (valueWidth > 0 ? Px(4) : 0);
                // Sin cifra, el texto se centra en la linea; con ella, se apoya en su base.
                int captionHeight = valueWidth > 0 ? headHeight - Px(6) : headHeight;
                _totalCaption.TextAlign = valueWidth > 0 ? ContentAlignment.BottomLeft : ContentAlignment.MiddleLeft;
                _totalCaption.SetBounds(captionLeft, y, Math.Max(0, pad + textWidth - captionLeft), captionHeight);

                int right = pad + inner;
                int left = buttonsBelow ? pad : right - buttonsWidth;
                if (_cancelShown)
                {
                    _cancel.Location = new Point(left, buttonsTop);
                    left += _cancel.Width + gap;
                }
                _analyze.Location = new Point(left, buttonsTop);
                _clean.Location = new Point(left + _analyze.Width + gap, buttonsTop);

                _status.SetBounds(pad, statusTop, inner, Px(20));
                _bar.SetBounds(pad, barTop, inner, Px(6));
                _list.SetBounds(pad, listTop, inner, listHeight);
                FitColumns(inner);
                if (_resultShown) _result.SetBounds(pad, resultTop, inner, Px(44));
            }
            return height;
        }

        /// <summary>Categoria, Archivos y Tamaño fijos; la descripcion ocupa el resto.</summary>
        private void FitColumns(int width)
        {
            if (_list.Columns.Count < 4) return;
            int available = Math.Max(Px(400), width - Px(2));
            int category = Px(240);
            int files = Px(90);
            int size = Px(100);
            int description = Math.Max(Px(80), available - category - files - size);
            SetColumnWidth(0, category);
            SetColumnWidth(1, description);
            SetColumnWidth(2, files);
            SetColumnWidth(3, size);
        }

        private void SetColumnWidth(int index, int width)
        {
            if (_list.Columns[index].Width != width) _list.Columns[index].Width = width;
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        private void SetEmpty(string text, string glyph, Color glyphColor, Color glyphBack)
        {
            _list.EmptyText = text;
            _list.EmptyGlyph = glyph;
            _list.EmptyGlyphColor = glyphColor;
            _list.EmptyGlyphBack = glyphBack;
        }

        private void ShowNotAnalyzed()
        {
            _totalValue.Text = string.Empty;
            _totalCaption.Text = L10n.T("Aún no se ha analizado este equipo.");
            _status.Text = string.Empty;
            SetEmpty(L10n.T("Pulsa «Analizar» para ver cuánto espacio puedes liberar."),
                Theme.GlyphTools, Theme.Accent, Theme.AccentSoft);
            if (_cleanupRow != null) _cleanupRow.PerformLayout();
        }

        private void UpdateSummary()
        {
            DateTime when;
            long bytes;
            string first = ToolResultStore.TryGetCleanup(out when, out bytes)
                ? L10n.T("Última limpieza: {0} · {1} liberados", FriendlyDate(when, DateTime.Now), ClamAv.FormatBytes(bytes))
                : L10n.T("Aún no se ha hecho ninguna limpieza");
            _summary.Detail = first + "\n" + L10n.T("Libera espacio y comprueba Windows sin salir de ClamGuard.");
        }

        private List<ListViewItem> CheckedItems()
        {
            List<ListViewItem> items = new List<ListViewItem>();
            foreach (ListViewItem item in _list.Items)
            {
                if (item.Checked && item.Tag is CleanupCategory) items.Add(item);
            }
            return items;
        }

        private void UpdateSelectionText()
        {
            if (!_analyzed || CleanupRunning) return;
            List<ListViewItem> items = CheckedItems();
            long bytes = 0;
            foreach (ListViewItem item in items) bytes += Math.Max(0, ((CleanupCategory)item.Tag).Bytes);
            if (items.Count == 0) _status.Text = L10n.T("Marca las categorías que quieras limpiar.");
            else if (items.Count == 1) _status.Text = L10n.T("Seleccionado: {0} en 1 categoría.", ClamAv.FormatBytes(bytes));
            else _status.Text = L10n.T("Seleccionado: {0} en {1} categorías.", ClamAv.FormatBytes(bytes), items.Count);
        }

        private bool CanClean
        {
            get { return _analyzed && !ToolRunning && !ActionRunning && !AppBusy && CheckedItems().Count > 0; }
        }

        private void UpdateState()
        {
            if (_cancel == null || _sfc == null || _dism == null || _chkdsk == null || _defrag == null ||
                _dns == null || _winsock == null) return;
            bool running = CleanupRunning;
            bool any = ToolRunning;
            _analyze.Enabled = !any && !ActionRunning;
            _clean.Enabled = CanClean;
            bool layout = _cancelShown != running;
            _cancelShown = running;
            _cancel.Visible = running;
            _cancel.Enabled = running && !_cancelRequested && _cts != null;
            if (!running && _bar.Visible)
            {
                _bar.IsIndeterminate = false;
                _bar.Visible = false;
            }
            // Las herramientas de Windows no dependen de AppBusy: solo de que no corra
            // otra herramienta.
            bool canStart = !any && !ActionRunning;
            _sfc.UpdateButtons(canStart);
            _dism.UpdateButtons(canStart);
            if (UpdateDiskState(canStart)) layout = true;
            _dns.UpdateButtons(canStart);
            _winsock.UpdateButtons(canStart);

            if (any)
            {
                _summary.Pill.SetState(L10n.T("Trabajando…"), Theme.AccentSoft, Theme.Accent, Theme.AccentBorder);
            }
            else
            {
                _summary.Pill.SetState(L10n.T("Listo"), Theme.Background, Theme.TextSecondary, Theme.Border);
            }

            // Las acciones de la propia pagina tambien ocupan la ventana: el aviso
            // es solo para las operaciones de otros.
            bool show = AppBusy && !ActionRunning;
            if (_noticeShown != show)
            {
                _noticeShown = show;
                _notice.Visible = show;
                layout = true;
            }
            if (layout)
            {
                _cleanupRow.PerformLayout();
                _diskRow.PerformLayout();
                _scroll.PerformLayout();
            }
        }

        private void ShowResult(string text, bool ok)
        {
            _resultText.Text = text;
            Color fill = ok ? Theme.SuccessSoft : Theme.WarningSoft;
            _result.FillColor = fill;
            _result.BorderColor = ok ? Theme.SuccessBorder : Theme.WarningBorder;
            _resultIcon.Text = ok ? Theme.GlyphCheck : Theme.GlyphInfo;
            _resultIcon.ForeColor = ok ? Theme.Success : Theme.Warning;
            _resultIcon.BackColor = fill;
            _resultText.BackColor = fill;
            bool layout = !_resultShown;
            _resultShown = true;
            _result.Visible = true;
            _result.Invalidate();
            if (layout)
            {
                _cleanupRow.PerformLayout();
                _scroll.PerformLayout();
            }
        }

        /// <summary>
        /// La pagina sigue habilitada durante su propia accion: «Cancelar» tiene
        /// que poder pulsarse.
        /// </summary>
        protected override void OnActionRunningChanged(bool running)
        {
            UpdateState();
        }

        protected override void OnActionFailed(Exception ex)
        {
            base.OnActionFailed(ex);
            if (_cleaning)
            {
                // La limpieza no llego a FinishClean: su token se libera aqui.
                CancellationTokenSource cts = _cts;
                _cts = null;
                if (cts != null) cts.Dispose();
            }
            _cleaning = false;
            _cancelRequested = false;
            _cleanTask = null;
            _cleanEngine = null;
            UpdateState();
        }

        // ------------------------------------------------------------------
        // Acciones
        // ------------------------------------------------------------------

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            IWin32Window owner = FindForm();
            if (buttons == MessageBoxButtons.YesNo)
                return Msg.Show(owner, text, caption, buttons, icon, MessageBoxDefaultButton.Button2);
            return Msg.Show(owner, text, caption, buttons, icon);
        }

        private DialogResult AskUser(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> ask = Ask;
            if (ask == null) ask = DefaultAsk;
            return ask(text, caption, buttons, icon);
        }

        private CleanupEngine CreateEngine()
        {
            try
            {
                return _cleanupFactory();
            }
            catch (Exception ex)
            {
                AppLog.Error("Herramientas: no se pudieron preparar las carpetas de limpieza: " + ex.Message);
                return null;
            }
        }

        /// <summary>
        /// Analiza en segundo plano sin ocupar la aplicacion (solo lee tamaños).
        /// El motor se crea en este hilo y trabaja en otro.
        /// </summary>
        private async void StartAnalysis()
        {
            if (ToolRunning || ActionRunning || IsDisposed) return;
            CleanupEngine engine = CreateEngine();
            if (engine == null)
            {
                _status.Text = L10n.T("No se pudo completar el análisis.");
                return;
            }
            CancellationTokenSource cts = new CancellationTokenSource();
            _cts = cts;
            _analyzing = true;
            _cancelRequested = false;
            _status.Text = L10n.T("Analizando…");
            if (!_analyzed) _totalCaption.Text = L10n.T("Calculando el espacio que se puede liberar…");
            SetEmpty(L10n.T("Analizando…"), Theme.GlyphSearch, Theme.Accent, Theme.AccentSoft);
            _bar.IsIndeterminate = true;
            _bar.Visible = true;
            UpdateState();
            _cleanupRow.PerformLayout();

            CancellationToken token = cts.Token;
            List<CleanupCategory> categories = null;
            Exception error = null;
            try
            {
                categories = await Task.Run(delegate { return engine.Analyze(token); });
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { error = ex; }

            bool canceled = cts.IsCancellationRequested;
            _analyzing = false;
            _cancelRequested = false;
            if (_cts == cts) _cts = null;
            cts.Dispose();
            if (IsDisposed) return;

            if (canceled || error != null)
            {
                if (error != null) AppLog.Error("Herramientas: análisis de limpieza: " + error.Message);
                if (_analyzed)
                {
                    SetEmpty(L10n.T("No hay nada que liberar."), Theme.GlyphCheck, Theme.Success, Theme.SuccessSoft);
                }
                else
                {
                    ShowNotAnalyzed();
                }
                _status.Text = canceled ? L10n.T("Análisis cancelado.") : L10n.T("No se pudo completar el análisis.");
                UpdateState();
                _cleanupRow.PerformLayout();
                return;
            }
            ShowCategories(categories);
            _cleanupRow.PerformLayout();
        }

        private void Clean_Click(object sender, EventArgs e)
        {
            if (!CanClean) return;
            List<CleanupKind> kinds = new List<CleanupKind>();
            long bytes = 0;
            foreach (ListViewItem item in CheckedItems())
            {
                CleanupCategory cat = (CleanupCategory)item.Tag;
                kinds.Add(cat.Kind);
                bytes += Math.Max(0, cat.Bytes);
            }
            string question = L10n.T("Se borrarán unos {0} de las categorías marcadas. Los archivos borrados no se pueden recuperar.",
                ClamAv.FormatBytes(bytes));
            if (kinds.Contains(CleanupKind.RecycleBin)) question += "\n\n" + L10n.T("La papelera de reciclaje se vaciará.");
            if (kinds.Contains(CleanupKind.UpdateCache))
                question += "\n\n" + L10n.T("Windows Update se detendrá mientras se borra su caché y después volverá a arrancar.");
            question += "\n\n" + L10n.T("¿Continuar?");
            if (AskUser(question, Caption, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            // Mientras se preguntaba pudo empezar otra operacion.
            if (!CanClean) return;

            CleanupEngine engine = CreateEngine();
            if (engine == null)
            {
                AskUser("No se pudieron preparar las carpetas de limpieza.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            CancellationTokenSource cts = new CancellationTokenSource();
            CancellationToken token = cts.Token;
            _cts = cts;
            _cleaning = true;
            _cleanEngine = engine;
            _cancelRequested = false;
            _status.Text = L10n.T("Liberando espacio…");
            _bar.IsIndeterminate = true;
            _bar.Visible = true;
            CleanupSummary summary = null;
            Exception error = null;
            IProgress<string> progress = new Progress<string>(OnCleanProgress);
            RunAction(L10n.T("Liberando espacio…"), delegate
            {
                Task work = Task.Run(delegate
                {
                    try
                    {
                        summary = engine.Clean(kinds, token, delegate(string title) { progress.Report(title); });
                    }
                    catch (Exception ex)
                    {
                        error = ex;
                    }
                });
                _cleanTask = work;
                return work;
            }, delegate
            {
                FinishClean(cts, summary, error);
            });
            if (!ActionRunning && _cleaning)
            {
                // No se pudo empezar (otra operacion se adelanto).
                _cleaning = false;
                _cleanEngine = null;
                if (_cts == cts) _cts = null;
                cts.Dispose();
                UpdateSelectionText();
                UpdateState();
            }
        }

        private void OnCleanProgress(string title)
        {
            if (!_cleaning || _cancelRequested || IsDisposed || string.IsNullOrEmpty(title)) return;
            _status.Text = L10n.T("Limpiando: {0}…", L10n.T(title));
        }

        private void FinishClean(CancellationTokenSource cts, CleanupSummary summary, Exception error)
        {
            _cleaning = false;
            _cancelRequested = false;
            _cleanTask = null;
            _cleanEngine = null;
            if (_cts == cts) _cts = null;
            cts.Dispose();
            UpdateState();
            if (error != null || summary == null)
            {
                // El detalle tecnico va al registro; al usuario, un mensaje claro.
                AppLog.Error("Herramientas: limpieza: " + (error != null ? error.ToString() : "sin resultado"));
                ShowResult(L10n.T("No se pudo completar la limpieza."), false);
                AskUser("No se pudo completar la limpieza.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            else
            {
                if (!summary.Canceled || summary.BytesFreed > 0)
                    ToolResultStore.SaveCleanup(DateTime.UtcNow, summary.BytesFreed);
                AppLog.Info("Herramientas: limpieza terminada: " + ClamAv.FormatBytes(summary.BytesFreed) +
                    " liberados, " + summary.FilesDeleted + " archivos borrados, " + summary.FilesSkipped + " en uso.");
                ShowCleanupResult(summary);
            }
            UpdateSummary();
            // Se vuelve a analizar para que la lista muestre lo que queda.
            StartAnalysis();
        }

        // ------------------------------------------------------------------
        // Reparacion de Windows (SFC y DISM)
        // ------------------------------------------------------------------

        private int ArrangeRepair(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            // Algo de aire entre la descripcion de la tarjeta y la primera herramienta.
            int y = Px(10);
            y = _sfc.Arrange(pad, y, inner, apply);
            y += Px(16);
            if (apply) _repairSeparator.SetBounds(pad, y, inner, 1);
            y += 1 + Px(16);
            y = _dism.Arrange(pad, y, inner, apply);
            return y + Px(18);
        }

        private void RelayoutRepair()
        {
            RelayoutTools();
        }

        private void RelayoutTools()
        {
            if (_repairRow == null || _diskRow == null || _networkRow == null || _layingOut) return;
            _repairRow.PerformLayout();
            _diskRow.PerformLayout();
            _networkRow.PerformLayout();
            _scroll.PerformLayout();
        }

        private void UpdateRepairLast()
        {
            if (_sfc == null || _dism == null || _chkdsk == null || _defrag == null || _dns == null || _winsock == null) return;
            _sfc.UpdateLast();
            _dism.UpdateLast();
            _chkdsk.UpdateLast();
            _defrag.UpdateLast();
            _dns.UpdateLast();
            _winsock.UpdateLast();
            RelayoutTools();
        }

        // ------------------------------------------------------------------
        // Disco y Red
        // ------------------------------------------------------------------

        private int ArrangeDisk(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            int y = Px(10);
            int captionWidth = TextRenderer.MeasureText(_driveCaption.Text, _driveCaption.Font).Width + Px(8);
            int comboHeight = _drives.Height;
            bool comboBelow = captionWidth + Px(12) + Px(200) > inner;
            int comboLeft = comboBelow ? pad : pad + captionWidth + Px(12);
            int comboWidth = Math.Max(Px(120), Math.Min(Px(460), pad + inner - comboLeft));
            if (apply)
            {
                _driveCaption.SetBounds(pad, y, captionWidth, comboBelow ? Px(22) : comboHeight);
                _drives.SetBounds(comboLeft, comboBelow ? y + Px(24) : y, comboWidth, comboHeight);
            }
            y += (comboBelow ? Px(24) : 0) + comboHeight + Px(16);
            if (apply) _diskSeparator1.SetBounds(pad, y, inner, 1);
            y += 1 + Px(16);
            y = _chkdsk.Arrange(pad, y, inner, apply);
            y += Px(16);
            if (apply) _diskSeparator2.SetBounds(pad, y, inner, 1);
            y += 1 + Px(16);
            y = _defrag.Arrange(pad, y, inner, apply);
            return y + Px(18);
        }

        private int ArrangeNetwork(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            int y = Px(10);
            y = _dns.Arrange(pad, y, inner, apply);
            y += Px(16);
            if (apply) _networkSeparator.SetBounds(pad, y, inner, 1);
            y += 1 + Px(16);
            y = _winsock.Arrange(pad, y, inner, apply);
            return y + Px(18);
        }

        /// <summary>
        /// Botones de la tarjeta Disco segun la unidad elegida. Devuelve true si
        /// cambio algo que mueve la distribucion.
        /// </summary>
        private bool UpdateDiskState(bool canStart)
        {
            ToolDrive drive = SelectedDrive;
            bool ntfs = drive != null && drive.IsNtfs;
            string text = drive != null && !ntfs ? L10n.T("Solo unidades NTFS") : L10n.T("Comprobar errores");
            bool layout = false;
            if (_chkdsk.Button.Text != text)
            {
                _chkdsk.Button.Text = text;
                layout = true;
            }
            _chkdsk.UpdateButtons(canStart && ntfs);
            _defrag.UpdateButtons(canStart && drive != null);
            _drives.Enabled = !ToolRunning && _drives.Items.Count > 0;
            bool offline = !_chkdsk.Running && drive != null && _offlineRepairDrive != null &&
                string.Equals(_offlineRepairDrive, drive.Letter, StringComparison.OrdinalIgnoreCase);
            if (_chkdsk.ExtraShown != offline)
            {
                _chkdsk.ExtraShown = offline;
                layout = true;
            }
            _offlineRepair.Enabled = offline && canStart;
            return layout;
        }

        /// <summary>Letra sin los dos puntos para los textos («la unidad C»); vacio si no hay.</summary>
        public static string DriveName(string letter)
        {
            return string.IsNullOrEmpty(letter) ? string.Empty : letter.TrimEnd(':');
        }

        /// <summary>Letra de la unidad elegida («C:») o null (tambien si no es una letra valida).</summary>
        private string SelectedLetter()
        {
            ToolDrive drive = SelectedDrive;
            return drive != null && IsDriveLetter(drive.Letter) ? drive.Letter : null;
        }

        /// <summary>
        /// Solo «X:» (una letra y dos puntos) llega a los argumentos de chkdsk,
        /// fsutil y defrag; cualquier otra cosa se rechaza y no se ejecuta nada.
        /// </summary>
        public static bool IsDriveLetter(string letter)
        {
            if (letter == null || letter.Length != 2 || letter[1] != ':') return false;
            char c = letter[0];
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        }

        /// <summary>Vuelve a leer las unidades (DriveSource) conservando la elegida.</summary>
        public void ReloadDrives()
        {
            if (_drives == null) return;
            int generation = ++_driveGeneration;
            IList<ToolDrive> drives = null;
            Func<IList<ToolDrive>> source = _driveSource;
            if (source != null)
            {
                try { drives = source(); }
                catch (Exception ex) { AppLog.Warn("Herramientas: no se pudieron leer las unidades: " + ex.Message); }
            }
            string previous = SelectedLetter();
            FillDrives(drives, previous);
            _mediaPending = false;
            bool unknown = false;
            if (drives != null)
            {
                foreach (ToolDrive drive in drives)
                    if (drive != null && string.IsNullOrEmpty(drive.MediaType)) unknown = true;
            }
            if (unknown && MediaTypeSource != null)
            {
                if (IsHandleCreated) StartMediaDetection(generation);
                else _mediaPending = true;
            }
            UpdateState();
            SyncDriveResults();
            RelayoutTools();
        }

        /// <summary>
        /// chkdsk y defrag muestran el resultado de la unidad elegida: el de esta
        /// sesion si lo hay; si no, el ultimo guardado de esa unidad.
        /// </summary>
        private void SyncDriveResults()
        {
            if (_chkdsk == null || _defrag == null) return;
            string letter = SelectedLetter();
            _chkdsk.ShowDrive(letter);
            _defrag.ShowDrive(letter);
        }

        private void FillDrives(IList<ToolDrive> drives, string select)
        {
            _fillingDrives = true;
            try
            {
                _drives.BeginUpdate();
                _drives.Items.Clear();
                int index = -1;
                if (drives != null)
                {
                    foreach (ToolDrive drive in drives)
                    {
                        if (drive == null || string.IsNullOrEmpty(drive.Letter)) continue;
                        int added = _drives.Items.Add(drive);
                        if (index < 0 && select != null && string.Equals(drive.Letter, select, StringComparison.OrdinalIgnoreCase))
                            index = added;
                    }
                }
                if (index < 0 && _drives.Items.Count > 0) index = 0;
                _drives.SelectedIndex = index;
            }
            finally
            {
                _drives.EndUpdate();
                _fillingDrives = false;
            }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            // Una herramienta que termino sin ventana se cierra en cuanto la hay.
            ToolRun pending = _current;
            if (pending != null && pending.Done)
            {
                try { BeginInvoke((MethodInvoker)FinishPendingRun); }
                catch (InvalidOperationException) { }
            }
            if (_mediaPending)
            {
                _mediaPending = false;
                StartMediaDetection(_driveGeneration);
            }
        }

        /// <summary>El tipo de disco se pregunta a WMI en otro hilo y vuelve con BeginInvoke.</summary>
        private void StartMediaDetection(int generation)
        {
            Func<IDictionary<string, string>> source = MediaTypeSource;
            if (source == null) return;
            Task.Run(delegate
            {
                IDictionary<string, string> types = null;
                try { types = source(); }
                catch (Exception ex) { AppLog.Warn("Herramientas: tipo de disco: " + ex.Message); }
                if (types == null || types.Count == 0 || IsDisposed || !IsHandleCreated) return;
                try
                {
                    BeginInvoke((MethodInvoker)delegate { ApplyMediaTypes(generation, types); });
                }
                // Tambien ObjectDisposedException: la pagina se cerro mientras tanto.
                catch (InvalidOperationException) { }
            });
        }

        private void ApplyMediaTypes(int generation, IDictionary<string, string> types)
        {
            if (IsDisposed || generation != _driveGeneration) return;
            List<ToolDrive> drives = new List<ToolDrive>();
            bool changed = false;
            foreach (object item in _drives.Items)
            {
                ToolDrive drive = item as ToolDrive;
                if (drive == null) continue;
                string type;
                if (string.IsNullOrEmpty(drive.MediaType) && types.TryGetValue(drive.Letter, out type) && !string.IsNullOrEmpty(type))
                {
                    drive.MediaType = type;
                    changed = true;
                }
                drives.Add(drive);
            }
            // El texto de cada elemento se toma al añadirlo: se vuelve a llenar.
            if (changed) FillDrives(drives, SelectedLetter());
        }

        /// <summary>
        /// «Reparar al reiniciar»: solo tras un chkdsk de esta unidad que pidio
        /// reparar sin conexion. Pregunta (por defecto «No») y marca el volumen
        /// para que Windows lo repare al arrancar (fsutil dirty set X:).
        /// </summary>
        private void ScheduleOfflineRepair()
        {
            string letter = SelectedLetter();
            if (letter == null || ToolRunning || ActionRunning || IsDisposed ||
                !string.Equals(letter, _offlineRepairDrive, StringComparison.OrdinalIgnoreCase)) return;
            string question = L10n.T("Windows reparará la unidad {0} la próxima vez que reinicies el equipo. La reparación puede tardar y mientras tanto no podrás usar el equipo.", DriveName(letter)) +
                "\n\n" + L10n.T("¿Continuar?");
            if (AskUser(question, L10n.T(OfflineRepairCaption), MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            // Mientras se preguntaba pudo empezar otra herramienta o cambiar la unidad.
            if (ToolRunning || ActionRunning || !string.Equals(letter, SelectedLetter(), StringComparison.OrdinalIgnoreCase)) return;
            ToolRun run = new ToolRun();
            run.Tool = _chkdsk;
            run.Exe = "fsutil.exe";
            run.Arguments = "dirty set " + letter;
            run.Target = letter;
            run.Parser = ToolParsers.Generic;
            run.TimeoutMs = QuickTimeoutMs;
            run.Cancellable = false;
            run.ScheduleRepair = true;
            run.StatusText = L10n.T("Programando la reparación de la unidad {0}…", DriveName(letter));
            StartRun(run);
        }

        // ------------------------------------------------------------------
        // Ejecucion de las herramientas de Windows
        // ------------------------------------------------------------------

        /// <summary>
        /// Boton de una herramienta: Winsock pregunta antes (por defecto «No»)
        /// porque hay que reiniciar; chkdsk y defrag usan la unidad elegida.
        /// </summary>
        private void OnToolClick(RepairTool tool)
        {
            if (tool == null || ToolRunning || ActionRunning || IsDisposed) return;
            string target = null;
            if (tool.NeedsDrive)
            {
                target = SelectedLetter();
                if (target == null) return;
                if (tool == _chkdsk && !SelectedDrive.IsNtfs) return;
                if (!IsDriveLetter(target)) return;
            }
            if (tool == _winsock)
            {
                string question = L10n.T("Restablecer Winsock devuelve la configuración de red de Windows a su estado inicial. Algunos programas de red (VPN, cortafuegos de otros fabricantes) pueden dejar de funcionar hasta que los reinstales, y hay que reiniciar el equipo para completar el cambio.") +
                    "\n\n" + L10n.T("¿Continuar?");
                if (AskUser(question, L10n.T("Restablecer Winsock"), MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
                if (ToolRunning || ActionRunning || IsDisposed) return;
            }
            ToolRun run = new ToolRun();
            run.Tool = tool;
            run.Exe = tool.Exe;
            run.Arguments = tool.ArgumentsFor(target);
            run.Target = target;
            run.Parser = tool.Parse;
            run.TimeoutMs = tool.TimeoutMs;
            run.Cancellable = tool.Cancellable;
            run.SaveKey = tool.Key;
            StartRun(run);
        }

        /// <summary>
        /// Una herramienta en segundo plano sin ocupar la aplicacion (como la
        /// busqueda de IOC): SFC, DISM, chkdsk y defrag se pueden cancelar y el
        /// antivirus sigue disponible. Las lineas y el final vuelven a la interfaz
        /// con BeginInvoke, sin depender del contexto de sincronizacion del hilo.
        /// </summary>
        private void StartRun(ToolRun run)
        {
            if (run == null || ToolRunning || ActionRunning || IsDisposed || !IsHandleCreated) return;
            // Una unidad que no es «X:» nunca llega a la linea de comandos.
            if ((run.Target != null || run.Tool.NeedsDrive) && !IsDriveLetter(run.Target))
            {
                AppLog.Warn("Herramientas: unidad no valida, no se ejecuta " + run.Exe + ".");
                return;
            }
            run.Cts = new CancellationTokenSource();
            CancellationToken token = run.Cts.Token;
            run.Id = ++_repairRun;
            _current = run;
            run.Tool.Begin(run.Target, run.StatusText, run.Cancellable);
            UpdateState();
            RelayoutTools();
            AppLog.Info("Herramientas: " + run.Exe + " " + run.Arguments + " iniciado.");

            IToolRunner runner = _runner;
            int id = run.Id;
            // El porcentaje se lee en el hilo del ejecutor y solo se avisa a la
            // interfaz cuando cambia (DISM repite su linea de progreso muchas veces).
            int[] lastPercent = new int[] { -1 };
            Action<string> onLine = delegate(string line)
            {
                int percent = ToolParsers.ParsePercent(line);
                if (percent < 0 || Interlocked.Exchange(ref lastPercent[0], percent) == percent) return;
                PostRepairPercent(id, percent);
            };
            _repairTask = Task.Run(delegate
            {
                ProcessResult result = null;
                Exception error = null;
                try
                {
                    result = runner.Run(run.Exe, run.Arguments, RealToolRunner.EncodingFor(run.Exe), run.TimeoutMs, token, onLine);
                }
                catch (Exception ex)
                {
                    error = ex;
                }
                run.Result = result;
                run.Error = error;
                run.Done = true;
                PostRepairDone(run, result, error);
            });
        }

        private void PostRepairDone(ToolRun run, ProcessResult result, Exception error)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate { FinishRepair(run, result, error); });
            }
            // Tambien ObjectDisposedException: la pagina se cerro mientras tanto.
            catch (InvalidOperationException) { }
        }

        /// <summary>
        /// Si la herramienta termino cuando la pagina no tenia ventana, el aviso
        /// del final no llego: se cierra ahora (al volver a la pagina o al
        /// recrearse la ventana) para que la fila no se quede «en marcha».
        /// </summary>
        private void FinishPendingRun()
        {
            ToolRun run = _current;
            if (run != null && run.Done && !IsDisposed) FinishRepair(run, run.Result, run.Error);
        }

        private void FinishRepair(ToolRun run, ProcessResult result, Exception error)
        {
            // Puede llegar dos veces (BeginInvoke y FinishPendingRun): solo cuenta la primera.
            if (run.Finished) return;
            run.Finished = true;
            RepairTool tool = run.Tool;
            string exe = run.Exe;
            // Si el proceso ya habia terminado, un Cancelar tardio no descarta su resultado.
            bool canceled = result != null ? result.Canceled : run.Cts.IsCancellationRequested;
            _repairTask = null;
            if (_current == run) _current = null;
            run.Cts.Dispose();
            if (IsDisposed) return;

            ToolReport report;
            if (error != null || result == null)
            {
                string message = error != null ? error.Message : ToolParsers.GenericFailed;
                AppLog.Error("Herramientas: " + exe + ": " + message);
                report = run.Parser(-1, message, canceled);
            }
            else
            {
                string output = result.Output ?? string.Empty;
                if (!string.IsNullOrEmpty(result.Error)) output += Environment.NewLine + result.Error;
                report = run.Parser(result.ExitCode, output, canceled);
                if (result.TimedOut && !canceled)
                {
                    AppLog.Warn("Herramientas: " + exe + " superó el tiempo máximo y se detuvo.");
                    report.Outcome = ToolOutcome.Failed;
                    report.Summary = TimedOutSummary;
                }
            }

            if (run.ScheduleRepair)
            {
                // fsutil dirty set: no es una comprobacion, no sustituye el resultado de chkdsk.
                bool ok = report.Outcome == ToolOutcome.Ok;
                report.Summary = ok ? OfflineRepairScheduled : OfflineRepairFailed;
                if (!ok && report.Outcome != ToolOutcome.Canceled) report.Outcome = ToolOutcome.Failed;
                if (ok && string.Equals(_offlineRepairDrive, run.Target, StringComparison.OrdinalIgnoreCase)) _offlineRepairDrive = null;
            }
            else if (tool == _chkdsk && report.Outcome != ToolOutcome.Canceled)
            {
                if (report.Outcome == ToolOutcome.NeedsOfflineRepair) _offlineRepairDrive = run.Target;
                else if (string.Equals(_offlineRepairDrive, run.Target, StringComparison.OrdinalIgnoreCase)) _offlineRepairDrive = null;
            }
            // Una cancelacion no dice nada del sistema: se conserva el ultimo resultado.
            if (run.SaveKey != null && report.Outcome != ToolOutcome.Canceled)
            {
                ToolResultStore.Save(run.SaveKey, DateTime.UtcNow, report.Summary);
                // chkdsk y defrag tambien por unidad («chkdsk:C:»).
                if (run.Target != null) ToolResultStore.Save(RepairTool.DriveKey(run.SaveKey, run.Target), DateTime.UtcNow, report.Summary);
            }
            AppLog.Info("Herramientas: " + exe + " " + run.Arguments + " terminó (" + report.Outcome + ", código " + report.ExitCode + "): " + report.Summary);
            tool.Finish(report, run.Target);
            tool.UpdateLast();
            UpdateState();
            RelayoutTools();
        }

        /// <summary>
        /// Llega desde el hilo del ejecutor: se pasa a la interfaz sin esperar
        /// (BeginInvoke) para no frenar la lectura de la salida.
        /// </summary>
        private void PostRepairPercent(int run, int percent)
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke((MethodInvoker)delegate { OnRepairPercent(run, percent); });
            }
            // Tambien ObjectDisposedException: la pagina se cerro mientras tanto.
            catch (InvalidOperationException) { }
        }

        private void OnRepairPercent(int run, int percent)
        {
            ToolRun current = _current;
            if (IsDisposed || current == null || run != current.Id) return;
            current.Tool.ShowPercent(percent);
        }

        /// <summary>Una ejecucion de herramienta: el comando, como se interpreta y si se cancela.</summary>
        private sealed class ToolRun
        {
            public RepairTool Tool;
            public string Exe;
            public string Arguments;
            /// <summary>Unidad («C:») de chkdsk, fsutil y defrag; null en las demas.</summary>
            public string Target;
            public Func<int, string, bool, ToolReport> Parser;
            public int TimeoutMs;
            public bool Cancellable;
            /// <summary>Clave en ToolResultStore (null: no se guarda).</summary>
            public string SaveKey;
            /// <summary>fsutil dirty set (reparar al reiniciar).</summary>
            public bool ScheduleRepair;
            /// <summary>Texto mientras corre (null: el de la herramienta).</summary>
            public string StatusText;
            public CancellationTokenSource Cts;
            public int Id;
            /// <summary>El ejecutor termino (Result/Error ya estan puestos).</summary>
            public volatile bool Done;
            public ProcessResult Result;
            public Exception Error;
            /// <summary>FinishRepair ya la cerro.</summary>
            public bool Finished;
        }

        private void DefaultShowReport(string title, string text)
        {
            using (TextReportDialog dialog = new TextReportDialog(title, text))
            {
                IWin32Window owner = FindForm();
                if (owner != null) dialog.ShowDialog(owner);
                else dialog.ShowDialog();
            }
        }

        private void ShowToolReport(string title, string text)
        {
            Action<string, string> show = ShowReport;
            if (show == null) show = DefaultShowReport;
            show(title, text);
        }

        /// <summary>
        /// Una herramienta de Windows dentro de su tarjeta (SFC, DISM, chkdsk,
        /// defrag, ipconfig o netsh): titulo, descripcion, ultimo resultado
        /// guardado, boton (y uno extra opcional), «Cancelar», progreso y resultado
        /// con «Ver detalles».
        /// </summary>
        public sealed class RepairTool
        {
            private readonly ToolsPage _page;
            private readonly Func<int, string, bool, ToolReport> _parser;
            private readonly string _runningText;
            private readonly string _percentText;
            private readonly string _argumentsFormat;

            private readonly Label _title;
            private readonly Label _description;
            private readonly Label _last;
            private readonly Label _status;
            private readonly ProgressBarEx _bar;
            private readonly RoundedButton _button;
            private readonly RoundedButton _cancel;
            private readonly CardPanel _result;
            private readonly Label _resultIcon;
            private readonly Label _resultText;
            private readonly LinkLabel _details;
            private readonly Label _hint;

            private bool _running;
            private bool _cancelRequested;
            private bool _resultShown;
            private bool _hintShown;
            private bool _runCancellable;
            private string _target;
            private ToolReport _report;
            /// <summary>Resultado de esta sesion por unidad (chkdsk y defrag).</summary>
            private readonly Dictionary<string, ToolReport> _driveReports =
                new Dictionary<string, ToolReport>(StringComparer.OrdinalIgnoreCase);

            /// <param name="arguments">Argumentos; con una unidad, «{0}» es su letra («C:»).</param>
            internal RepairTool(ToolsPage page, string key, string exe, string arguments, bool needsDrive,
                bool cancellable, int timeoutMs, string title, string description, string buttonText,
                string runningText, string percentText, Func<int, string, bool, ToolReport> parser)
            {
                _page = page;
                Key = key;
                Exe = exe;
                _argumentsFormat = arguments;
                NeedsDrive = needsDrive;
                Cancellable = cancellable;
                TimeoutMs = timeoutMs;
                _parser = parser;
                _runningText = runningText;
                _percentText = percentText;

                _title = NewLabel(title, 10f, FontStyle.Bold, Theme.TextPrimary);
                _title.AutoEllipsis = true;
                _description = NewLabel(description, 9f, FontStyle.Regular, Theme.TextSecondary);
                _description.AutoEllipsis = false;
                _description.TextAlign = ContentAlignment.TopLeft;
                _last = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.TextSecondary);
                _last.AutoEllipsis = false;
                _last.TextAlign = ContentAlignment.TopLeft;
                _status = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.TextSecondary);
                _status.Visible = false;
                _bar = new ProgressBarEx();
                _bar.BackColor = Theme.Surface;
                _bar.Visible = false;
                _button = NewButton(buttonText, ButtonStyle.Secondary, 110);
                _button.Click += delegate { _page.OnToolClick(this); };
                _cancel = NewButton("Cancelar", ButtonStyle.Secondary, 100);
                _cancel.Visible = false;
                _cancel.Click += delegate { _page.CancelAction(); };

                _result = new CardPanel();
                _result.CornerRadius = 10;
                _result.BackColor = Theme.Surface;
                _result.Visible = false;
                _resultIcon = new Label();
                _resultIcon.Font = Theme.Icon(12f);
                _resultIcon.AutoSize = false;
                _resultIcon.TextAlign = ContentAlignment.MiddleCenter;
                _resultText = new Label();
                _resultText.Font = Theme.Ui(9.5f, FontStyle.Regular);
                _resultText.ForeColor = Theme.TextPrimary;
                _resultText.AutoSize = false;
                _resultText.TextAlign = ContentAlignment.MiddleLeft;
                _details = Links.Create("Ver detalles", delegate { ShowDetails(); });
                _details.AutoSize = false;
                _details.TextAlign = ContentAlignment.MiddleRight;
                _details.Visible = false;
                _result.Controls.Add(_resultIcon);
                _result.Controls.Add(_resultText);
                _result.Controls.Add(_details);
                _result.Layout += delegate { ArrangeResult(); };

                _hint = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.Warning);
                _hint.AutoEllipsis = false;
                _hint.TextAlign = ContentAlignment.TopLeft;
                _hint.Visible = false;
            }

            /// <summary>Clave en ToolResultStore («sfc» o «dism»).</summary>
            public string Key { get; private set; }
            public string Exe { get; private set; }

            /// <summary>Argumentos con la unidad elegida (chkdsk y defrag) o los fijos.</summary>
            public string Arguments { get { return ArgumentsFor(NeedsDrive ? _page.SelectedLetter() : null); } }

            /// <summary>chkdsk y defrag trabajan sobre la unidad elegida.</summary>
            public bool NeedsDrive { get; private set; }

            /// <summary>SFC, DISM, chkdsk y defrag se cancelan; ipconfig y netsh no hace falta.</summary>
            public bool Cancellable { get; private set; }

            public int TimeoutMs { get; private set; }

            /// <summary>Aviso bajo un resultado correcto (Winsock: reiniciar).</summary>
            public string SuccessHint { get; set; }

            /// <summary>chkdsk y defrag: texto si la unidad elegida no tiene resultado guardado.</summary>
            public string NotRunOnDrive { get; set; }

            /// <summary>Clave en ToolResultStore del resultado de una unidad («chkdsk:C:»).</summary>
            public static string DriveKey(string key, string letter)
            {
                return key + ":" + (letter ?? string.Empty).ToUpperInvariant();
            }

            /// <summary>Boton extra junto al principal (chkdsk: «Reparar al reiniciar»).</summary>
            internal RoundedButton Extra { get; set; }

            /// <summary>El boton extra esta a la vista (nunca mientras corre).</summary>
            internal bool ExtraShown
            {
                get { return _extraShown; }
                set
                {
                    _extraShown = value;
                    if (Extra != null) Extra.Visible = value && !_running;
                }
            }
            private bool _extraShown;

            internal string ArgumentsFor(string target)
            {
                if (!NeedsDrive) return _argumentsFormat;
                return string.Format(_argumentsFormat, target ?? string.Empty);
            }

            public string Title { get { return _title.Text; } }
            public RoundedButton Button { get { return _button; } }
            public RoundedButton CancelButton { get { return _cancel; } }
            public ProgressBarEx Bar { get { return _bar; } }
            public LinkLabel DetailsLink { get { return _details; } }
            public Label HintLabel { get { return _hint; } }
            public bool Running { get { return _running; } }

            /// <summary>Ultimo porcentaje leido de la salida (se conserva al terminar).</summary>
            public int Percent { get { return _bar.Value; } }

            /// <summary>Linea de estado mientras corre.</summary>
            public string StatusText { get { return _running ? _status.Text : string.Empty; } }

            /// <summary>Resumen del resultado de esta sesion (vacio si no hay).</summary>
            public string ResultText { get { return _resultShown ? _resultText.Text : string.Empty; } }

            /// <summary>Sugerencia bajo el resultado (vacia si no hay).</summary>
            public string HintText { get { return _hintShown ? _hint.Text : string.Empty; } }

            /// <summary>Ultimo resultado guardado («Última vez: …»).</summary>
            public string LastText { get { return _last.Text; } }

            /// <summary>Salida completa de la ultima ejecucion (vacia si no hay).</summary>
            public string Detail { get { return _report != null ? (_report.Detail ?? string.Empty) : string.Empty; } }

            internal void AddTo(Control parent)
            {
                parent.Controls.Add(_title);
                parent.Controls.Add(_description);
                parent.Controls.Add(_cancel);
                if (Extra != null) parent.Controls.Add(Extra);
                parent.Controls.Add(_button);
                parent.Controls.Add(_last);
                parent.Controls.Add(_status);
                parent.Controls.Add(_bar);
                parent.Controls.Add(_result);
                parent.Controls.Add(_hint);
            }

            internal ToolReport Parse(int exitCode, string output, bool canceled)
            {
                return _parser(exitCode, output, canceled);
            }

            internal void UpdateButtons(bool canStart)
            {
                _button.Enabled = canStart;
                _cancel.Visible = _running && _runCancellable;
                _cancel.Enabled = _running && _runCancellable && !_cancelRequested;
                if (Extra != null) Extra.Visible = _extraShown && !_running;
            }

            internal void UpdateLast()
            {
                DateTime when;
                string summary;
                string key = Key;
                string none = "Aún no se ha ejecutado en este equipo.";
                if (NeedsDrive)
                {
                    // El ultimo resultado es el de la unidad elegida.
                    string letter = _page.SelectedLetter();
                    if (letter != null)
                    {
                        key = DriveKey(Key, letter);
                        if (!string.IsNullOrEmpty(NotRunOnDrive)) none = NotRunOnDrive;
                    }
                }
                _last.Text = ToolResultStore.TryGet(key, out when, out summary)
                    ? L10n.T("Última vez: {0} · {1}", FriendlyDate(when, DateTime.Now), L10n.Tr(summary))
                    : L10n.T(none);
            }

            /// <summary>
            /// Unidad elegida (chkdsk y defrag): su resultado de esta sesion o, si
            /// no hay, su ultimo resultado guardado. Mientras corre no cambia nada.
            /// </summary>
            internal void ShowDrive(string letter)
            {
                if (!NeedsDrive || _running) return;
                ToolReport report;
                if (letter != null && _driveReports.TryGetValue(letter, out report))
                {
                    if (!_resultShown || !string.Equals(_target, letter, StringComparison.OrdinalIgnoreCase))
                        Display(report, letter);
                }
                else if (_resultShown)
                {
                    _report = null;
                    _target = null;
                    _resultShown = false;
                    _result.Visible = false;
                    _details.Visible = false;
                    _hintShown = false;
                    _hint.Visible = false;
                    _last.Visible = true;
                }
                UpdateLast();
            }

            /// <param name="target">Unidad («C:») o null.</param>
            /// <param name="statusText">Texto mientras corre (null: el de la herramienta).</param>
            internal void Begin(string target, string statusText, bool cancellable)
            {
                _running = true;
                _runCancellable = cancellable;
                _target = target;
                _cancelRequested = false;
                _report = null;
                _bar.Value = 0;
                _bar.IsIndeterminate = true;
                _bar.Visible = true;
                if (Extra != null) Extra.Visible = false;
                _status.Text = statusText ?? L10n.T(_runningText, DriveName(target));
                _status.Visible = true;
                _last.Visible = false;
                _resultShown = false;
                _result.Visible = false;
                _hintShown = false;
                _hint.Visible = false;
            }

            internal void ShowPercent(int percent)
            {
                if (!_running) return;
                _bar.IsIndeterminate = false;
                _bar.Value = percent;
                if (!_cancelRequested) _status.Text = L10n.T(_percentText, percent, DriveName(_target));
            }

            internal void ShowCanceling()
            {
                _cancelRequested = true;
                _status.Text = L10n.T("Cancelando…");
            }

            /// <param name="target">Unidad («C:») que precede al resumen, o null.</param>
            internal void Finish(ToolReport report, string target)
            {
                _running = false;
                _cancelRequested = false;
                _bar.IsIndeterminate = false;
                _bar.Visible = false;
                _status.Visible = false;
                if (NeedsDrive && !string.IsNullOrEmpty(target)) _driveReports[target] = report;
                Display(report, target);
            }

            /// <summary>Muestra un resultado (de esta ejecucion o de otra unidad ya comprobada).</summary>
            private void Display(ToolReport report, string target)
            {
                _report = report;
                _target = target;

                // Siempre el resumen del interprete: «reparacion pendiente» comparte
                // resultado con «ya hay otra en marcha» pero no el texto.
                string summary = L10n.Tr(report.Summary ?? string.Empty);
                _resultText.Text = string.IsNullOrEmpty(target) ? summary : L10n.T("Unidad {0}", DriveName(target)) + " · " + summary;
                Color fill, border, glyphColor;
                string glyph;
                if (report.Outcome == ToolOutcome.Ok || report.Outcome == ToolOutcome.FixedProblems)
                {
                    fill = Theme.SuccessSoft; border = Theme.SuccessBorder; glyph = Theme.GlyphCheck; glyphColor = Theme.Success;
                }
                else if (report.Outcome == ToolOutcome.Canceled)
                {
                    fill = Theme.Background; border = Theme.Border; glyph = Theme.GlyphInfo; glyphColor = Theme.TextSecondary;
                }
                else
                {
                    fill = Theme.WarningSoft; border = Theme.WarningBorder; glyph = Theme.GlyphWarning; glyphColor = Theme.Warning;
                }
                _result.FillColor = fill;
                _result.BorderColor = border;
                _resultIcon.Text = glyph;
                _resultIcon.ForeColor = glyphColor;
                _resultIcon.BackColor = fill;
                _resultText.BackColor = fill;
                _details.BackColor = fill;
                _details.Visible = !string.IsNullOrEmpty(report.Detail);
                _resultShown = true;
                _result.Visible = true;
                _result.Invalidate();

                // SFC que no pudo reparar: primero DISM y luego otra vez SFC.
                // Winsock correcto: hay que reiniciar.
                string hint = null;
                if (Key == ToolResultStore.Sfc && report.Outcome == ToolOutcome.ProblemsNotFixed)
                    hint = L10n.T("Ejecuta «Reparar la imagen de Windows» y vuelve a comprobar.");
                else if (!string.IsNullOrEmpty(SuccessHint) && report.Outcome == ToolOutcome.Ok)
                    hint = L10n.T(SuccessHint);
                _hintShown = hint != null;
                _hint.Text = hint ?? string.Empty;
                _hint.Visible = _hintShown;
                _last.Visible = !_resultShown;
            }

            private void ShowDetails()
            {
                if (_report == null) return;
                _page.ShowToolReport(Title, _report.Detail ?? string.Empty);
            }

            private static int TextHeight(Label label, int width)
            {
                if (string.IsNullOrEmpty(label.Text)) return 0;
                return TextRenderer.MeasureText(label.Text, label.Font, new Size(Math.Max(40, width), int.MaxValue),
                    TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
            }

            private int DetailsWidth()
            {
                if (_report == null || string.IsNullOrEmpty(_report.Detail)) return 0;
                return TextRenderer.MeasureText(_details.Text, _details.Font).Width + Px(8);
            }

            private int ResultTextWidth(int width)
            {
                int link = DetailsWidth();
                return Math.Max(Px(60), width - Px(44) - Px(14) - (link > 0 ? link + Px(12) : 0));
            }

            private int ResultHeight(int width)
            {
                return Math.Max(Px(44), TextHeight(_resultText, ResultTextWidth(width)) + Px(22));
            }

            private void ArrangeResult()
            {
                int w = _result.ClientSize.Width;
                int h = _result.ClientSize.Height;
                int link = DetailsWidth();
                // Por dentro del borde: las etiquetas no tapan la linea de la tarjeta.
                _resultIcon.SetBounds(Px(12), Px(2), Px(24), Math.Max(1, h - Px(4)));
                _resultText.SetBounds(Px(44), Px(2), ResultTextWidth(w), Math.Max(1, h - Px(4)));
                if (link > 0) _details.SetBounds(w - Px(14) - link, Px(2), link, Math.Max(1, h - Px(4)));
            }

            /// <summary>Coloca la herramienta desde y; devuelve donde termina.</summary>
            internal int Arrange(int left, int y, int width, bool apply)
            {
                int gap = Px(8);
                FitButton(_button);
                FitButton(_cancel);
                bool cancelShown = _running && _runCancellable;
                bool extraShown = Extra != null && _extraShown && !_running;
                if (Extra != null) FitButton(Extra);
                int buttonsWidth = _button.Width + (cancelShown ? _cancel.Width + gap : 0) +
                    (extraShown ? Extra.Width + gap : 0);
                // Si el titulo no cabe junto a los botones (ventana estrecha), los botones bajan.
                int titleNeed = TextRenderer.MeasureText(_title.Text, _title.Font).Width + Px(8);
                bool buttonsBelow = titleNeed + Px(16) + buttonsWidth > width;
                int textWidth = buttonsBelow ? width : width - buttonsWidth - Px(16);
                int titleHeight = Px(24);
                int descHeight = TextHeight(_description, textWidth);
                int textBottom = y + titleHeight + Px(2) + descHeight;
                int buttonsTop = buttonsBelow ? textBottom + Px(10) : y + Px(2);
                int bottom = buttonsBelow ? buttonsTop + _button.Height : Math.Max(textBottom, buttonsTop + _button.Height);
                bottom += Px(12);

                if (apply)
                {
                    _title.SetBounds(left, y, textWidth, titleHeight);
                    _description.SetBounds(left, y + titleHeight + Px(2), textWidth, descHeight);
                    int x = buttonsBelow ? left : left + width - buttonsWidth;
                    if (cancelShown)
                    {
                        _cancel.Location = new Point(x, buttonsTop);
                        x += _cancel.Width + gap;
                    }
                    if (extraShown)
                    {
                        Extra.Location = new Point(x, buttonsTop);
                        x += Extra.Width + gap;
                    }
                    _button.Location = new Point(x, buttonsTop);
                }

                if (_running)
                {
                    if (apply)
                    {
                        _status.SetBounds(left, bottom, width, Px(20));
                        _bar.SetBounds(left, bottom + Px(24), width, Px(6));
                    }
                    bottom += Px(24) + Px(6);
                }
                else if (_resultShown)
                {
                    int resultHeight = ResultHeight(width);
                    if (apply)
                    {
                        _result.SetBounds(left, bottom, width, resultHeight);
                        ArrangeResult();
                    }
                    bottom += resultHeight;
                    if (_hintShown)
                    {
                        int hintHeight = TextHeight(_hint, width);
                        if (apply) _hint.SetBounds(left, bottom + Px(8), width, hintHeight);
                        bottom += Px(8) + hintHeight;
                    }
                }
                else
                {
                    int lastHeight = TextHeight(_last, width);
                    if (apply) _last.SetBounds(left, bottom, width, lastHeight);
                    bottom += lastHeight;
                }
                return bottom;
            }
        }

        /// <summary>
        /// Fila de tarjeta que coloca sus controles con una funcion (ancho, aplicar)
        /// que devuelve la altura necesaria.
        /// </summary>
        private sealed class LayoutRow : Panel
        {
            private readonly Func<int, bool, int> _arrange;
            private bool _arranging;

            public LayoutRow(Func<int, bool, int> arrange)
            {
                _arrange = arrange;
                // Transparente: la tarjeta pinta su fondo y su borde redondeado bajo la fila.
                SetStyle(ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor |
                    ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
                BackColor = Color.Transparent;
                Height = 100;
            }

            public bool Ready { get; set; }

            public override Size GetPreferredSize(Size proposedSize)
            {
                if (!Ready) return new Size(proposedSize.Width, Height);
                int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
                return new Size(width, _arrange(width, false));
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                if (_arranging || !Ready) return;
                _arranging = true;
                try
                {
                    int height = _arrange(Width, true);
                    if (Height != height) Height = height;
                }
                finally
                {
                    _arranging = false;
                }
                Invalidate();
            }
        }
    }
}
