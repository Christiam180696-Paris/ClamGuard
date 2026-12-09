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
    /// las marcadas (RunAction: la aplicacion queda ocupada mientras borra). Las
    /// tarjetas de reparacion, disco y red van debajo.
    /// </summary>
    public sealed class ToolsPage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int ListRows = 6;
        private const string Caption = "Liberar espacio";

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

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show; las preguntas
        /// Si/No proponen «No»). Para pruebas: se sustituye para no abrir ventanas.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        public ToolsPage(IToolRunner runner, Func<CleanupEngine> cleanupFactory)
        {
            if (runner == null) throw new ArgumentNullException("runner");
            if (cleanupFactory == null) throw new ArgumentNullException("cleanupFactory");
            _runner = runner;
            _cleanupFactory = cleanupFactory;
            Ask = DefaultAsk;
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
                "Analiza cuánto ocupan los archivos temporales y las cachés de Windows y elige qué borrar. Los archivos que estén en uso se saltan.");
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
                // Mientras trabaja una herramienta la seleccion no cambia.
                if (!_fillingList && ToolRunning) e.NewValue = e.CurrentValue;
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

            ShowNotAnalyzed();
            UpdateSummary();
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

        /// <summary>Hay una herramienta de la pagina en marcha (solo una a la vez).</summary>
        public bool ToolRunning { get { return _analyzing || _cleaning; } }

        /// <summary>El aviso «Hay una operación en curso» esta a la vista.</summary>
        public bool BusyNoticeShown { get { return AppBusy && _noticeShown; } }

        public override bool HostScrolls { get { return false; } }

        /// <summary>No se reinicia para actualizar con una herramienta en marcha.</summary>
        public override bool SafeToRestart { get { return base.SafeToRestart && !ToolRunning; } }

        /// <summary>El analisis y la limpieza se detienen entre un archivo y el siguiente.</summary>
        public override bool CanCancelAction { get { return ToolRunning && _cts != null; } }

        public override bool CancelAction()
        {
            if (!CanCancelAction) return false;
            try { _cts.Cancel(); }
            catch (ObjectDisposedException) { }
            _cancelRequested = true;
            _status.Text = L10n.T("Cancelando…");
            UpdateState();
            return true;
        }

        public override void OnPageShown()
        {
            base.OnPageShown();
            UpdateSummary();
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
            return local.ToShortDateString();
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
                // Una limpieza se detiene en el siguiente archivo y vuelve a arrancar
                // Windows Update si lo paro: se espera un poco para no dejarlo a medias
                // al salir de ClamGuard.
                Task clean = _cleanTask;
                if (clean != null && !clean.IsCompleted)
                {
                    try { clean.Wait(TimeSpan.FromSeconds(15)); }
                    catch (Exception) { }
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
            if (_layingOut || _cleanupCard == null || _cleanupRow == null) return;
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
            if (!_analyzed || ToolRunning) return;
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
            if (_cancel == null) return;
            bool running = ToolRunning;
            _analyze.Enabled = !running && !ActionRunning;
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

            if (running)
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
            _cleaning = false;
            _cleanTask = null;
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
            string question = L10n.T("Se borrarán {0} de las categorías marcadas. Los archivos borrados no se pueden recuperar.",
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
            if (_cts == cts) _cts = null;
            cts.Dispose();
            UpdateState();
            if (error != null || summary == null)
            {
                string message = error != null ? error.Message : L10n.T("La operación no se pudo completar.");
                AppLog.Error("Herramientas: limpieza: " + message);
                ShowResult(L10n.T("No se pudo completar la limpieza."), false);
                AskUser(message, Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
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
