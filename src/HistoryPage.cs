using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina Historial: resumen de las amenazas detectadas y una tarjeta con la
    /// lista, que ocupa el alto disponible, con exportacion a CSV o HTML y
    /// consulta de la huella en VirusTotal. Sustituye al antiguo dialogo con la
    /// misma logica y los mismos avisos. Funciona tambien con una operacion en
    /// curso y, al terminar esta, vuelve a leer el historial si esta a la vista.
    /// Debajo, la tarjeta «Inicio de Windows» con las novedades del arranque que
    /// avisa el servicio y la accion «Quitar del inicio».
    /// </summary>
    public sealed class HistoryPage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int MinListHeight = 230;
        private const int StartupListHeight = 200;
        private const string Caption = "Historial";

        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly SectionCard _card;
        private readonly LayoutRow _row;
        private readonly StyledListView _list;
        private readonly Label _selection;
        private readonly Label _hashIcon;
        private readonly Label _hash;
        private readonly RoundedButton _refresh;
        private readonly RoundedButton _exportCsv;
        private readonly RoundedButton _exportHtml;
        private readonly RoundedButton _virusTotal;
        private readonly Font _selectedFont = Theme.Ui(9.5f, FontStyle.Bold);
        private readonly Font _hintFont = Theme.Ui(9f, FontStyle.Regular);
        private readonly SectionCard _startupCard;
        private readonly LayoutRow _startupRow;
        private readonly StyledListView _startupList;
        private readonly Label _startupSelection;
        private readonly Label _startupDetailIcon;
        private readonly Label _startupDetail;
        private readonly RoundedButton _removeStartup;
        private List<ThreatRecord> _records = new List<ThreatRecord>();
        private bool _askDefaultNo;
        private int _rowHeight;
        private bool _layingOut;
        private bool _shown;

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show). Tambien para
        /// pruebas: se sustituye para no abrir ventanas modales.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        /// <summary>
        /// Elige el archivo de destino de la exportacion (html, nombre propuesto);
        /// null si se cancela. Por defecto, el dialogo Guardar como.
        /// </summary>
        public Func<bool, string, string> PickExportFile;

        /// <summary>Muestra el archivo exportado (por defecto, en el Explorador).</summary>
        public Action<string> RevealFile;

        /// <summary>Abre una direccion web (por defecto, en el navegador).</summary>
        public Action<string> OpenUrl;

        /// <summary>
        /// Retira una entrada del arranque: null si se ha quitado o el motivo por el que
        /// no. Si es null (por defecto), StartupRemover.RemoveByUser, con el mismo juicio
        /// que el servicio; las pruebas lo sustituyen para no tocar el sistema.
        /// </summary>
        public Func<StartupEntry, string> RemoveStartupEntry;

        public HistoryPage()
        {
            Ask = DefaultAsk;
            PickExportFile = DefaultPickExportFile;
            RevealFile = delegate(string file) { SafeShell.SelectFile(file); };
            OpenUrl = delegate(string url) { SafeShell.OpenUrl(url); };
            Title = "Historial";
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphHistory, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "Historial de amenazas";
            _summary.Dock = DockStyle.None;
            _refresh = NewButton("Actualizar", ButtonStyle.Secondary, 110);
            _refresh.Click += delegate { LoadRecords(); };
            _exportCsv = NewButton("Exportar CSV", ButtonStyle.Secondary, 120);
            _exportCsv.Click += delegate { Export(false); };
            _exportHtml = NewButton("Exportar HTML", ButtonStyle.Primary, 130);
            _exportHtml.Click += delegate { Export(true); };
            foreach (RoundedButton button in new RoundedButton[] { _refresh, _exportCsv, _exportHtml })
            {
                button.Margin = new Padding(Px(8), 0, 0, 0);
                FitButton(button);
                _summary.Actions.Controls.Add(button);
            }
            _refresh.Margin = Padding.Empty;
            _summary.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _scroll.Controls.Add(_summary);

            _card = new SectionCard("Detecciones",
                "Amenazas que encontraron los análisis y la protección residente, de la más reciente a la más antigua.");
            _card.AutoSize = false;
            _card.Dock = DockStyle.None;
            _card.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };

            _row = new LayoutRow(Arrange);
            _selection = NewLabel(string.Empty, 9.5f, FontStyle.Bold, Theme.TextPrimary);
            _virusTotal = NewButton("Ver en VirusTotal", ButtonStyle.Secondary, 150);
            _virusTotal.Click += delegate { OpenVirusTotal(); };

            _list = new StyledListView();
            _list.MultiSelect = false;
            _list.EmptyGlyph = Theme.GlyphCheck;
            _list.EmptyGlyphColor = Theme.Success;
            _list.EmptyGlyphBack = Theme.SuccessSoft;
            _list.Columns.Add("Fecha", Px(150));
            _list.Columns.Add("Amenaza", Px(220));
            _list.Columns.Add("Acción", Px(180));
            _list.Columns.Add("Ruta", Px(420));
            _list.SelectedIndexChanged += delegate { UpdateSelection(); };
            _list.DoubleClick += delegate { if (_virusTotal.Enabled) OpenVirusTotal(); };

            _hashIcon = new Label();
            _hashIcon.Font = Theme.Icon(10f);
            _hashIcon.Text = Theme.GlyphInfo;
            _hashIcon.ForeColor = Theme.TextMuted;
            _hashIcon.BackColor = Theme.Surface;
            _hashIcon.AutoSize = false;
            _hashIcon.TextAlign = ContentAlignment.MiddleCenter;
            _hash = NewLabel(string.Empty, 8.75f, FontStyle.Regular, Theme.TextSecondary);

            _row.Controls.Add(_selection);
            _row.Controls.Add(_virusTotal);
            _row.Controls.Add(_list);
            _row.Controls.Add(_hashIcon);
            _row.Controls.Add(_hash);
            _row.Ready = true;
            _card.AddRow(_row);
            _scroll.Controls.Add(_card);

            _startupCard = new SectionCard("Inicio de Windows",
                "Programas que se han añadido al arranque de Windows, del más reciente al más antiguo.");
            _startupCard.AutoSize = false;
            _startupCard.Dock = DockStyle.None;
            _startupCard.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };

            _startupRow = new LayoutRow(ArrangeStartup);
            _startupSelection = NewLabel(string.Empty, 9.5f, FontStyle.Bold, Theme.TextPrimary);
            _removeStartup = NewButton("Quitar del inicio", ButtonStyle.Secondary, 150);
            _removeStartup.Click += delegate { RemoveSelectedStartup(); };

            _startupList = new StyledListView();
            _startupList.MultiSelect = false;
            _startupList.EmptyGlyph = Theme.GlyphCheck;
            _startupList.EmptyGlyphColor = Theme.Success;
            _startupList.EmptyGlyphBack = Theme.SuccessSoft;
            _startupList.Columns.Add("Fecha", Px(150));
            _startupList.Columns.Add("Nombre", Px(200));
            _startupList.Columns.Add("Ruta", Px(380));
            _startupList.Columns.Add("Estado", Px(130));
            _startupList.SelectedIndexChanged += delegate { UpdateStartupSelection(); };

            _startupDetailIcon = new Label();
            _startupDetailIcon.Font = Theme.Icon(10f);
            _startupDetailIcon.Text = Theme.GlyphInfo;
            _startupDetailIcon.ForeColor = Theme.TextMuted;
            _startupDetailIcon.BackColor = Theme.Surface;
            _startupDetailIcon.AutoSize = false;
            _startupDetailIcon.TextAlign = ContentAlignment.MiddleCenter;
            _startupDetail = NewLabel(string.Empty, 8.75f, FontStyle.Regular, Theme.TextSecondary);

            _startupRow.Controls.Add(_startupSelection);
            _startupRow.Controls.Add(_removeStartup);
            _startupRow.Controls.Add(_startupList);
            _startupRow.Controls.Add(_startupDetailIcon);
            _startupRow.Controls.Add(_startupDetail);
            _startupRow.Ready = true;
            _startupCard.AddRow(_startupRow);
            _scroll.Controls.Add(_startupCard);

            ShowRecords(new List<ThreatRecord>());
            ShowStartupList(new List<StartupEvent>());
            ResumeLayout(true);
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas y para la ventana principal
        // ------------------------------------------------------------------

        public SummaryCard Summary { get { return _summary; } }
        public StyledListView List { get { return _list; } }
        public SectionCard ListCard { get { return _card; } }
        public RoundedButton RefreshButton { get { return _refresh; } }
        public RoundedButton ExportCsvButton { get { return _exportCsv; } }
        public RoundedButton ExportHtmlButton { get { return _exportHtml; } }
        public RoundedButton VirusTotalButton { get { return _virusTotal; } }
        public SectionCard StartupCard { get { return _startupCard; } }
        public StyledListView StartupList { get { return _startupList; } }
        public RoundedButton RemoveStartupButton { get { return _removeStartup; } }
        /// <summary>Linea bajo la lista del inicio: nota o comando de la entrada seleccionada.</summary>
        public Label StartupDetail { get { return _startupDetail; } }

        /// <summary>Registros que muestra la lista.</summary>
        public int RecordCount { get { return _records.Count; } }

        public override bool HostScrolls { get { return false; } }

        /// <summary>Se vuelve a leer el historial cada vez que se muestra la pagina.</summary>
        public override void OnPageShown()
        {
            base.OnPageShown();
            _shown = true;
            LoadRecords();
        }

        public override void OnPageHidden()
        {
            _shown = false;
            base.OnPageHidden();
        }

        /// <summary>
        /// El historial no depende de la operacion en curso: no se deshabilita
        /// nada. Al terminar (por ejemplo, un analisis), si la pagina esta a la
        /// vista se vuelve a leer para mostrar las detecciones nuevas.
        /// </summary>
        public override void SetAppBusy(bool busy)
        {
            bool finished = AppBusy && !busy;
            base.SetAppBusy(busy);
            if (finished && _shown && !IsDisposed) LoadRecords();
        }

        /// <summary>Vuelve a leer el historial (conserva la seleccion si el registro sigue).</summary>
        public void RefreshRecords()
        {
            LoadRecords();
        }

        /// <summary>Vuelve a leer las novedades del arranque (conserva la seleccion).</summary>
        public void RefreshStartupEvents()
        {
            if (IsDisposed) return;
            ShowStartupList(StartupEventStore.Load());
        }

        /// <summary>Al pulsar un aviso del arranque: relee la lista y la pone a la vista.</summary>
        public void ShowStartupEvents()
        {
            RefreshStartupEvents();
            if (IsDisposed) return;
            _scroll.PerformLayout();
            _scroll.ScrollControlIntoView(_startupCard);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _selectedFont.Dispose();
                _hintFont.Dispose();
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

        private static RoundedButton NewButton(string text, ButtonStyle style, int minWidth)
        {
            RoundedButton button = new RoundedButton();
            button.Text = text;
            button.Style = style;
            button.BackColor = Theme.Surface;
            button.Font = Theme.Ui(9f, FontStyle.Bold);
            button.Size = new Size(minWidth, 34);
            button.Tag = minWidth;
            button.TextChanged += delegate { FitButton(button); };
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
            // Durante la construccion la tarjeta aun no existe.
            if (_layingOut || _card == null || _row == null || _startupCard == null || _startupRow == null) return;
            _layingOut = true;
            try
            {
                int available = Math.Max(1, _scroll.ClientSize.Width);
                int width = Math.Min(Px(MaxColumnWidth), available);
                int x = Math.Max(0, (available - width) / 2);
                int y = _scroll.AutoScrollPosition.Y;
                foreach (Control button in _summary.Actions.Controls) FitButton((RoundedButton)button);
                if (_summary.Left != x || _summary.Top != y || _summary.Width != width)
                    _summary.SetBounds(x, y, width, _summary.Height);
                _summary.PerformLayout();
                y += _summary.Height + Px(CardGap);

                // La tarjeta del inicio de Windows tiene alto fijo y va al final.
                if (_startupCard.Width != width) _startupCard.SetBounds(_startupCard.Left, _startupCard.Top, width, _startupCard.Height);
                _startupCard.PerformLayout();

                // La tarjeta de la lista llega hasta la del inicio; si no cabe, la pagina se desplaza.
                if (_card.Left != x || _card.Top != y || _card.Width != width)
                    _card.SetBounds(x, y, width, _card.Height);
                _card.PerformLayout();
                int visibleTop = y - _scroll.AutoScrollPosition.Y;
                int cardTarget = _scroll.ClientSize.Height - visibleTop - 1 - Px(CardGap) - _startupCard.Height;
                int rowTarget = Math.Max(MinRowHeight(), cardTarget - _card.Padding.Top - _card.Padding.Bottom);
                if (rowTarget != _rowHeight)
                {
                    _rowHeight = rowTarget;
                    _row.PerformLayout();
                    _card.PerformLayout();
                }
                int startupTop = _card.Top + _card.Height + Px(CardGap);
                if (_startupCard.Left != x || _startupCard.Top != startupTop || _startupCard.Width != width)
                    _startupCard.SetBounds(x, startupTop, width, _startupCard.Height);
            }
            finally
            {
                _layingOut = false;
            }
        }

        private int MinRowHeight()
        {
            return Px(2) + Px(34) + Px(10) + Px(MinListHeight) + Px(8) + Px(24) + Px(14);
        }

        private int Arrange(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_virusTotal);
            int y = Px(2);
            int lineHeight = _virusTotal.Height;
            int height = Math.Max(_rowHeight, MinRowHeight());
            int detailsHeight = Px(24);
            int listTop = y + lineHeight + Px(10);
            int listHeight = Math.Max(Px(MinListHeight), height - listTop - Px(8) - detailsHeight - Px(14));
            if (apply)
            {
                _virusTotal.Location = new Point(pad + inner - _virusTotal.Width, y);
                _selection.SetBounds(pad, y, Math.Max(0, inner - _virusTotal.Width - Px(16)), lineHeight);
                bool changed = FitColumns(inner, listHeight);
                changed |= SetListBounds(_list, new Rectangle(pad, listTop, inner, listHeight));
                if (changed) RefreshScrollBars(_list);
                int detailsTop = listTop + listHeight + Px(8);
                _hashIcon.SetBounds(pad, detailsTop, Px(20), detailsHeight);
                _hash.SetBounds(pad + Px(24), detailsTop, Math.Max(0, inner - Px(24)), detailsHeight);
            }
            return listTop + listHeight + Px(8) + detailsHeight + Px(14);
        }

        /// <summary>Fecha fija; Amenaza, Accion y Ruta se reparten el resto.</summary>
        private bool FitColumns(int width, int height)
        {
            if (_list.Columns.Count < 4) return false;
            // Se reserva la barra de desplazamiento solo si las filas no caben.
            bool scrolls = (_list.Items.Count + 1) * Px(32) > height;
            int available = Math.Max(Px(320), width - (scrolls ? SystemInformation.VerticalScrollBarWidth : 0) - Px(2));
            int date = Px(150);
            int rest = Math.Max(Px(240), available - date);
            int threat = Math.Max(Px(110), rest * 27 / 100);
            int action = Math.Max(Px(100), rest * 22 / 100);
            int path = Math.Max(Px(80), rest - threat - action);
            bool changed = SetColumnWidth(_list, 0, date);
            changed |= SetColumnWidth(_list, 1, threat);
            changed |= SetColumnWidth(_list, 2, action);
            changed |= SetColumnWidth(_list, 3, path);
            return changed;
        }

        private static bool SetColumnWidth(ListView list, int index, int width)
        {
            if (list.Columns[index].Width == width) return false;
            list.Columns[index].Width = width;
            return true;
        }

        private static bool SetListBounds(ListView list, Rectangle bounds)
        {
            if (list.Bounds == bounds) return false;
            list.Bounds = bounds;
            return true;
        }

        /// <summary>
        /// Tras cambiar el tamano o las columnas, el ListView puede quedarse con una barra
        /// horizontal que ya no hace falta (la calcula con las columnas de antes): un
        /// cambio de ancho de ida y vuelta la recalcula.
        /// </summary>
        private static void RefreshScrollBars(ListView list)
        {
            if (!list.IsHandleCreated) return;
            int width = list.Width;
            list.Width = width + 1;
            list.Width = width;
        }

        private int ArrangeStartup(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_removeStartup);
            int y = Px(2);
            int lineHeight = _removeStartup.Height;
            int detailsHeight = Px(24);
            int listTop = y + lineHeight + Px(10);
            int listHeight = Px(StartupListHeight);
            int detailsTop = listTop + listHeight + Px(8);
            if (apply)
            {
                _removeStartup.Location = new Point(pad + inner - _removeStartup.Width, y);
                _startupSelection.SetBounds(pad, y, Math.Max(0, inner - _removeStartup.Width - Px(16)), lineHeight);
                bool changed = FitStartupColumns(inner, listHeight);
                changed |= SetListBounds(_startupList, new Rectangle(pad, listTop, inner, listHeight));
                if (changed) RefreshScrollBars(_startupList);
                _startupDetailIcon.SetBounds(pad, detailsTop, Px(20), detailsHeight);
                _startupDetail.SetBounds(pad + Px(24), detailsTop, Math.Max(0, inner - Px(24)), detailsHeight);
            }
            return detailsTop + detailsHeight + Px(14);
        }

        /// <summary>Fecha fija; Nombre, Ruta y Estado se reparten el resto.</summary>
        private bool FitStartupColumns(int width, int height)
        {
            if (_startupList.Columns.Count < 4) return false;
            bool scrolls = (_startupList.Items.Count + 1) * Px(32) > height;
            int available = Math.Max(Px(320), width - (scrolls ? SystemInformation.VerticalScrollBarWidth : 0) - Px(2));
            int date = Px(150);
            int rest = Math.Max(Px(240), available - date);
            int name = Math.Max(Px(110), rest * 26 / 100);
            int state = Math.Max(Px(100), rest * 16 / 100);
            int path = Math.Max(Px(80), rest - name - state);
            bool changed = SetColumnWidth(_startupList, 0, date);
            changed |= SetColumnWidth(_startupList, 1, name);
            changed |= SetColumnWidth(_startupList, 2, path);
            changed |= SetColumnWidth(_startupList, 3, state);
            return changed;
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        private void LoadRecords()
        {
            if (IsDisposed) return;
            ShowRecords(ThreatHistory.Load());
            ShowStartupList(StartupEventStore.Load());
        }

        private static string RecordKey(ThreatRecord r)
        {
            return r.Utc.Ticks + "|" + r.Path + "|" + r.Threat + "|" + r.Action;
        }

        /// <summary>
        /// Si un registro es una deteccion (cuarentena, eliminado, cortado, aviso,
        /// gestionado por Defender...). Restaurar, borrar de la cuarentena e ignorar
        /// (excluida, permitida, archivo de Defender) tambien se registran, pero no
        /// son amenazas nuevas. Las acciones desconocidas (versiones antiguas) cuentan.
        /// </summary>
        public static bool IsDetection(ThreatRecord r)
        {
            if (r == null) return false;
            string action = r.Action ?? string.Empty;
            if (string.Equals(action, "restaurado", StringComparison.OrdinalIgnoreCase)) return false;
            if (action.StartsWith("eliminada de la cuarentena", StringComparison.OrdinalIgnoreCase)) return false;
            if (action.StartsWith("ignorada", StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        private void ShowRecords(List<ThreatRecord> records)
        {
            ThreatRecord previous = SelectedRecord();
            string selectedKey = previous == null ? null : RecordKey(previous);
            _records = records ?? new List<ThreatRecord>();
            int detections = 0;
            DateTime last = DateTime.MinValue;
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                bool selected = false;
                for (int i = 0; i < _records.Count; i++)
                {
                    ThreatRecord r = _records[i];
                    if (IsDetection(r))
                    {
                        detections++;
                        if (r.Utc > last) last = r.Utc;
                    }
                    ListViewItem item = new ListViewItem(r.LocalText);
                    item.SubItems.Add(string.IsNullOrEmpty(r.Threat) ? "-" : L10n.Tr(r.Threat));
                    item.SubItems.Add(string.IsNullOrEmpty(r.Action) ? "-" : ThreatHistory.TranslateAction(r.Action));
                    item.SubItems.Add(r.Path);
                    item.Tag = r;
                    _list.Items.Add(item);
                    if (!selected && selectedKey != null && string.Equals(RecordKey(r), selectedKey, StringComparison.Ordinal))
                    {
                        item.Selected = true;
                        item.Focused = true;
                        selected = true;
                    }
                }
            }
            finally
            {
                _list.EndUpdate();
            }
            _list.EmptyText = L10n.T("No se ha detectado ninguna amenaza.") + "\n" +
                L10n.T("Las amenazas que encuentre ClamGuard aparecerán aquí.");

            int count = _records.Count;
            Subtitle = count == 0
                ? L10n.T("Todavía no se ha registrado ninguna amenaza.")
                : count + L10n.T(" registro(s). Se guardan en ") + AppPaths.ThreatHistoryFile;
            if (detections == 0)
            {
                _summary.Pill.SetState(L10n.T("Sin amenazas"), Theme.SuccessSoft, Theme.Success, Theme.SuccessBorder);
                _summary.Badge.BadgeColor = Theme.SuccessSoft;
                _summary.Badge.GlyphColor = Theme.Success;
                _summary.Detail = L10n.T("ClamGuard no ha detectado ninguna amenaza en este equipo.") + "\n" +
                    L10n.T("Cada detección del análisis y de la protección residente queda registrada aquí.");
            }
            else
            {
                string pill = detections == 1 ? L10n.T("1 detección") : L10n.T("{0} detecciones", detections);
                _summary.Pill.SetState(pill, Theme.DangerSoft, Theme.Danger, Theme.DangerBorder);
                _summary.Badge.BadgeColor = Theme.DangerSoft;
                _summary.Badge.GlyphColor = Theme.Danger;
                string when = last == DateTime.MinValue ? "-" : last.ToLocalTime().ToString("dd/MM/yyyy HH:mm");
                string first = detections == 1
                    ? L10n.T("1 amenaza detectada · última el {0}", when)
                    : L10n.T("{0} amenazas detectadas · última el {1}", detections, when);
                _summary.Detail = first + "\n" + L10n.T("Puedes exportar el historial a CSV o HTML o consultar una huella en VirusTotal.");
            }
            _summary.Badge.Invalidate();
            UpdateSelection();
            _row.PerformLayout();
            RefreshScrollBars(_list);
        }

        private ThreatRecord SelectedRecord()
        {
            if (_list.SelectedItems.Count == 0) return null;
            return _list.SelectedItems[0].Tag as ThreatRecord;
        }

        private void UpdateSelection()
        {
            ThreatRecord r = SelectedRecord();
            if (r == null)
            {
                _selection.Text = _list.Items.Count == 0 ? string.Empty : L10n.T("Ningún registro seleccionado");
                _selection.ForeColor = Theme.TextSecondary;
                _selection.Font = _hintFont;
                _hash.Text = _list.Items.Count == 0 ? string.Empty : L10n.T("Selecciona un registro para ver su huella SHA-256.");
            }
            else
            {
                string name = r.Path ?? string.Empty;
                try { name = System.IO.Path.GetFileName(name); }
                catch (ArgumentException) { }
                _selection.Text = string.IsNullOrEmpty(name) ? (string.IsNullOrEmpty(r.Threat) ? "-" : L10n.Tr(r.Threat)) : name;
                _selection.ForeColor = Theme.TextPrimary;
                _selection.Font = _selectedFont;
                _hash.Text = string.IsNullOrEmpty(r.Sha256)
                    ? L10n.T("Sin huella SHA-256 (solo se guarda al poner el archivo en cuarentena).")
                    : "SHA-256: " + r.Sha256.ToLowerInvariant();
            }
            _hashIcon.Visible = _hash.Text.Length > 0;
            // Como en el dialogo: con un registro seleccionado se puede pulsar; sin
            // huella se explica por que no se puede consultar.
            _virusTotal.Enabled = r != null;
        }

        // ------------------------------------------------------------------
        // Acciones (la misma logica que el antiguo dialogo)
        // ------------------------------------------------------------------

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            // «Quitar del inicio» propone «No» por defecto; VirusTotal, «Sí» (como el dialogo).
            if (_askDefaultNo && buttons == MessageBoxButtons.YesNo)
                return Msg.Show(FindForm(), text, caption, buttons, icon, MessageBoxDefaultButton.Button2);
            return Msg.Show(FindForm(), text, caption, buttons, icon);
        }

        private DialogResult AskUser(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> ask = Ask;
            if (ask == null) ask = DefaultAsk;
            return ask(text, caption, buttons, icon);
        }

        private string DefaultPickExportFile(bool html, string suggestedName)
        {
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Filter = L10n.Tr(html ? "Página web (*.html)|*.html" : "CSV (*.csv)|*.csv");
                dialog.FileName = suggestedName;
                return dialog.ShowDialog(FindForm()) == DialogResult.OK ? dialog.FileName : null;
            }
        }

        private void Export(bool html)
        {
            if (_records.Count == 0)
            {
                AskUser("No hay registros que exportar.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string suggested = "ClamGuard-informe-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + (html ? ".html" : ".csv");
            Func<bool, string, string> pick = PickExportFile;
            if (pick == null) pick = DefaultPickExportFile;
            string target = pick(html, suggested);
            if (string.IsNullOrEmpty(target)) return;
            try
            {
                if (html) ThreatHistory.ExportHtml(_records, target);
                else ThreatHistory.ExportCsv(_records, target);
            }
            catch (Exception ex)
            {
                AskUser("No se pudo exportar: " + ex.Message, Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            Action<string> reveal = RevealFile;
            if (reveal != null) reveal(target);
        }

        private void OpenVirusTotal()
        {
            ThreatRecord r = SelectedRecord();
            if (r == null) return;
            string url = ThreatHistory.VirusTotalUrl(r.Sha256);
            if (url == null)
            {
                AskUser("Este registro no tiene huella SHA-256 (solo se guarda al poner el archivo en cuarentena).",
                    "VirusTotal", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (AskUser("Se abrirá VirusTotal en el navegador para consultar la huella:\n\n" + r.Sha256 +
                "\n\nSolo se envía la huella, no el archivo. ¿Continuar?", "VirusTotal",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
            {
                Action<string> open = OpenUrl;
                if (open != null) open(url);
            }
        }

        // ------------------------------------------------------------------
        // Inicio de Windows
        // ------------------------------------------------------------------

        /// <summary>Nota que se guarda al quitar una entrada desde esta lista.</summary>
        public const string NoteRemovedByUser = "Quitado del inicio por el usuario";

        /// <summary>Estado de un evento del arranque en la lista (ya traducido).</summary>
        public static string StartupStatus(StartupEvent e)
        {
            if (e == null) return "-";
            if (e.Removed) return L10n.T("Quitado");
            if (IsNotScanned(e)) return L10n.T("No analizado");
            switch (e.Verdict)
            {
                case StartupVerdict.Threat: return L10n.T("Amenaza");
                case StartupVerdict.Suspicious: return L10n.T("Sospechoso");
                case StartupVerdict.Trusted: return L10n.T("De confianza");
                default: return L10n.T("Limpio");
            }
        }

        /// <summary>
        /// Entrada que no se pudo analizar. Las versiones anteriores la guardaban como
        /// «Limpio» con una nota «Sin analizar: …».
        /// </summary>
        public static bool IsNotScanned(StartupEvent e)
        {
            if (e == null) return false;
            if (e.Verdict == StartupVerdict.NotScanned) return true;
            return e.Verdict == StartupVerdict.Clean && e.Note != null &&
                e.Note.StartsWith("Sin analizar", StringComparison.Ordinal);
        }

        private static Color StartupStatusColor(StartupEvent e)
        {
            if (e.Removed) return Theme.TextSecondary;
            if (IsNotScanned(e)) return Theme.Warning;
            switch (e.Verdict)
            {
                case StartupVerdict.Threat: return Theme.Danger;
                case StartupVerdict.Suspicious: return Theme.Warning;
                default: return Theme.Success;
            }
        }

        private static string StartupPath(StartupEvent e)
        {
            if (!string.IsNullOrEmpty(e.Target)) return e.Target;
            return string.IsNullOrEmpty(e.Command) ? "-" : e.Command;
        }

        private void ShowStartupList(IList<StartupEvent> events)
        {
            StartupEvent previous = SelectedStartupEvent();
            long selectedId = previous == null ? -1 : previous.Id;
            List<StartupEvent> list = new List<StartupEvent>();
            if (events != null) foreach (StartupEvent e in events) if (e != null) list.Add(e);
            // Del mas reciente al mas antiguo.
            list.Sort(delegate (StartupEvent a, StartupEvent b)
            {
                int byId = b.Id.CompareTo(a.Id);
                return byId != 0 ? byId : b.Utc.CompareTo(a.Utc);
            });
            _startupList.BeginUpdate();
            try
            {
                _startupList.Items.Clear();
                foreach (StartupEvent e in list)
                {
                    ListViewItem item = new ListViewItem(e.Utc.ToLocalTime().ToString("dd/MM/yyyy HH:mm"));
                    item.UseItemStyleForSubItems = false;
                    item.SubItems.Add(string.IsNullOrEmpty(e.Name) ? "-" : e.Name);
                    item.SubItems.Add(StartupPath(e));
                    ListViewItem.ListViewSubItem status = item.SubItems.Add(StartupStatus(e));
                    status.ForeColor = StartupStatusColor(e);
                    item.Tag = e;
                    _startupList.Items.Add(item);
                    if (e.Id == selectedId)
                    {
                        item.Selected = true;
                        item.Focused = true;
                    }
                }
            }
            finally
            {
                _startupList.EndUpdate();
            }
            _startupList.EmptyText = L10n.T("No hay programas nuevos en el inicio de Windows.") + "\n" +
                L10n.T("Los programas que se añadan al arranque aparecerán aquí.");
            UpdateStartupSelection();
            _startupRow.PerformLayout();
            RefreshScrollBars(_startupList);
        }

        private StartupEvent SelectedStartupEvent()
        {
            if (_startupList == null || _startupList.SelectedItems.Count == 0) return null;
            return _startupList.SelectedItems[0].Tag as StartupEvent;
        }

        private void UpdateStartupSelection()
        {
            StartupEvent e = SelectedStartupEvent();
            bool empty = _startupList.Items.Count == 0;
            if (e == null)
            {
                _startupSelection.Text = empty ? string.Empty : L10n.T("Ninguna entrada seleccionada");
                _startupSelection.ForeColor = Theme.TextSecondary;
                _startupSelection.Font = _hintFont;
                _startupDetail.Text = empty ? string.Empty : L10n.T("Selecciona una entrada para ver su comando.");
            }
            else
            {
                _startupSelection.Text = string.IsNullOrEmpty(e.Name) ? "-" : e.Name;
                _startupSelection.ForeColor = Theme.TextPrimary;
                _startupSelection.Font = _selectedFont;
                List<string> parts = new List<string>();
                if (!string.IsNullOrEmpty(e.Signature)) parts.Add(e.Signature);
                if (!string.IsNullOrEmpty(e.Note)) parts.Add(L10n.Tr(e.Note));
                if (parts.Count == 0 && !string.IsNullOrEmpty(e.Command)) parts.Add(L10n.T("Comando: {0}", e.Command));
                _startupDetail.Text = parts.Count == 0 ? "-" : string.Join(" · ", parts.ToArray());
            }
            _startupDetailIcon.Visible = _startupDetail.Text.Length > 0;
            // Lo ya quitado no tiene accion.
            _removeStartup.Enabled = e != null && !e.Removed;
        }

        /// <summary>
        /// Retirada a petición del usuario: nunca algo de Microsoft en Windows o en Windows
        /// Defender, ni una tarea de \Microsoft\ salvo que el motor la haya detectado.
        /// </summary>
        private static string DefaultRemoveStartupEntry(StartupEntry entry, bool engineDetected)
        {
            string error;
            if (StartupRemover.RemoveByUser(entry, engineDetected, out error)) return null;
            return string.IsNullOrEmpty(error) ? StartupRemover.ErrorInvalid : error;
        }

        private void RemoveSelectedStartup()
        {
            StartupEvent e = SelectedStartupEvent();
            if (e == null || e.Removed) return;
            string caption = L10n.T("Inicio de Windows");
            string name = string.IsNullOrEmpty(e.Name) ? "-" : e.Name;
            string command = string.IsNullOrEmpty(e.Command) ? StartupPath(e) : e.Command;
            DialogResult answer;
            _askDefaultNo = true;
            try
            {
                answer = AskUser(L10n.T("¿Quitar «{0}» del inicio de Windows?\n\n{1}\n\nEl archivo no se borra: solo deja de iniciarse con Windows.", name, command),
                    caption, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            }
            finally
            {
                _askDefaultNo = false;
            }
            if (answer != DialogResult.Yes) return;

            // La entrada del evento, en su propia colmena (HKEY_USERS\<SID> o HKLM), no en la de quien abre la interfaz.
            string error;
            try
            {
                Func<StartupEntry, string> remove = RemoveStartupEntry;
                bool detected = e.Verdict == StartupVerdict.Threat;
                error = remove != null ? remove(e.ToEntry()) : DefaultRemoveStartupEntry(e.ToEntry(), detected);
            }
            catch (Exception ex)
            {
                error = ex.Message;
            }
            if (!string.IsNullOrEmpty(error))
            {
                AppLog.Warn("Arranque: no se pudo quitar " + e.Name + " del inicio desde la interfaz: " + error);
                AskUser(L10n.T("No se pudo quitar del inicio: {0}", L10n.Tr(error)), caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            AppLog.Info("Arranque: " + e.Name + " quitado del inicio por el usuario.");
            StartupEventStore.MarkRemoved(e.Id, NoteRemovedByUser);
            RefreshStartupEvents();
        }

        /// <summary>
        /// Fila de la tarjeta que coloca sus controles con una funcion (ancho,
        /// aplicar) que devuelve la altura necesaria.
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
