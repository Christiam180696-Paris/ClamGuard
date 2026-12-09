using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina IOC: resumen de los indicadores de compromiso (STIX2) disponibles y
    /// de la ultima busqueda, una tarjeta para descargar la base publica, otra para
    /// buscar en el equipo (cancelable) y la lista de resultados, que ocupa el alto
    /// disponible. Sustituye al antiguo dialogo con la misma logica y los mismos
    /// avisos. Con otra operacion en curso, sus acciones se deshabilitan y lo explica.
    /// </summary>
    public sealed class IocPage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int MinListHeight = 150;
        private const int SideBySideWidth = 820;

        private enum SearchState { None, Hits, Clean, Cancelled }

        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly CardPanel _notice;
        private readonly Label _noticeText;

        // Indicadores
        private readonly SectionCard _indicatorsCard;
        private readonly LayoutRow _indicatorsRow;
        private readonly Label _countValue;
        private readonly Label _countCaption;
        private readonly Label _source;
        private readonly Label _updateStatus;
        private readonly ProgressBarEx _updateBar;
        private readonly RoundedButton _update;

        // Buscar
        private readonly SectionCard _searchCard;
        private readonly LayoutRow _searchRow;
        private readonly List<CardPanel> _scopes = new List<CardPanel>();
        private readonly Label _searchStatus;
        private readonly ProgressBarEx _searchBar;
        private readonly RoundedButton _search;
        private readonly RoundedButton _cancel;

        // Resultados
        private readonly SectionCard _resultsCard;
        private readonly LayoutRow _resultsRow;
        private readonly StyledListView _list;
        private readonly Label _detailIcon;
        private readonly Label _detail;

        private bool _layingOut;
        private bool _noticeShown;
        private bool _updating;
        private bool _searching;
        private bool _cancelRequested;
        private CancellationTokenSource _cts;
        private int _indicators;
        private int _hits;
        private SearchState _state = SearchState.None;
        private bool _lastCancelled;
        private int _indicatorsMin;
        private int _searchMin;
        private int _resultsHeight;

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show). Tambien para
        /// pruebas: se sustituye para no abrir ventanas modales.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        /// <summary>
        /// Cuenta los indicadores disponibles (por defecto, IocStore.LocalIndicatorCount).
        /// Para pruebas: se sustituye para simular que no hay ninguno.
        /// </summary>
        public Func<int> IndicatorCount;

        /// <summary>Se llama tras descargar indicadores (la ventana principal actualiza su tarjeta).</summary>
        public Action IndicatorsChanged;

        public IocPage()
        {
            Ask = DefaultAsk;
            Title = "Indicadores de compromiso (IOC)";
            Subtitle = L10n.T("Descarga la base pública de IOCs (STIX2) y busca coincidencias en procesos, archivos, dominios y registro.");
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphSearch, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "Indicadores de compromiso (IOC)";
            _summary.Dock = DockStyle.None;
            _summary.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _scroll.Controls.Add(_summary);

            _notice = new CardPanel();
            _notice.FillColor = Theme.WarningSoft;
            _notice.BorderColor = Theme.WarningBorder;
            _notice.BackColor = Theme.Background;
            _notice.Visible = false;
            Label noticeIcon = new Label();
            noticeIcon.Font = Theme.Icon(12f);
            noticeIcon.Text = Theme.GlyphInfo;
            noticeIcon.ForeColor = Theme.Warning;
            noticeIcon.BackColor = Theme.WarningSoft;
            noticeIcon.AutoSize = false;
            noticeIcon.TextAlign = ContentAlignment.MiddleCenter;
            _noticeText = new Label();
            _noticeText.Text = "Hay una operación en curso: estas acciones se habilitarán cuando termine.";
            _noticeText.Font = Theme.Ui(9f, FontStyle.Regular);
            _noticeText.ForeColor = Theme.Warning;
            _noticeText.BackColor = Theme.WarningSoft;
            _noticeText.AutoSize = false;
            _noticeText.AutoEllipsis = true;
            _noticeText.TextAlign = ContentAlignment.MiddleLeft;
            _notice.Controls.Add(noticeIcon);
            _notice.Controls.Add(_noticeText);
            _notice.Layout += delegate
            {
                int h = _notice.ClientSize.Height;
                noticeIcon.SetBounds(Px(14), 0, Px(24), h);
                _noticeText.SetBounds(Px(44), 0, Math.Max(40, _notice.ClientSize.Width - Px(58)), h);
            };
            _scroll.Controls.Add(_notice);

            // --- Indicadores ---------------------------------------------------
            _indicatorsCard = NewCard("Indicadores",
                L10n.T("Los Indicadores de Compromiso (IOC) son patrones (hashes, nombres de archivo, dominios, procesos) asociados a malware o spyware conocido. ") +
                L10n.T("ClamGuard descarga listas públicas (STIX2), las actualiza y las compara con tu equipo para detectar posibles infecciones que un antivirus tradicional puede pasar por alto."));
            _indicatorsRow = new LayoutRow(ArrangeIndicators);
            _countValue = NewLabel("0", 22f, FontStyle.Bold, Theme.TextPrimary);
            _countValue.AutoEllipsis = false;
            _countValue.TextAlign = ContentAlignment.BottomLeft;
            _countCaption = NewLabel("indicadores disponibles", 9.5f, FontStyle.Regular, Theme.TextSecondary);
            _countCaption.TextAlign = ContentAlignment.BottomLeft;
            _source = NewLabel("Base pública: mvt-project/mvt-indicators (STIX2)", 8.75f, FontStyle.Regular, Theme.TextMuted);
            _updateStatus = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.TextSecondary);
            _updateBar = NewBar();
            _update = NewButton("Actualizar IOCs", ButtonStyle.Primary, 150);
            _update.Click += Update_Click;
            _indicatorsRow.Controls.Add(_countValue);
            _indicatorsRow.Controls.Add(_countCaption);
            _indicatorsRow.Controls.Add(_source);
            _indicatorsRow.Controls.Add(_updateStatus);
            _indicatorsRow.Controls.Add(_updateBar);
            _indicatorsRow.Controls.Add(_update);
            _indicatorsRow.Ready = true;
            _indicatorsCard.AddRow(_indicatorsRow);
            _scroll.Controls.Add(_indicatorsCard);

            // --- Buscar --------------------------------------------------------
            _searchCard = NewCard("Buscar",
                "La búsqueda revisa los procesos en ejecución, los archivos del Escritorio, Documentos, Temp e Inicio, la caché DNS y las claves de inicio del registro.");
            _searchRow = new LayoutRow(ArrangeSearch);
            _scopes.Add(NewScope(Theme.GlyphProcess, "Procesos"));
            _scopes.Add(NewScope(Theme.GlyphFolder, "Archivos"));
            _scopes.Add(NewScope(Theme.GlyphGlobe, "Dominios"));
            _scopes.Add(NewScope(Theme.GlyphKey, "Registro"));
            _searchStatus = NewLabel("Listo.", 9f, FontStyle.Regular, Theme.TextSecondary);
            _searchBar = NewBar();
            _search = NewButton("Buscar en el equipo", ButtonStyle.Primary, 170);
            _search.Click += Search_Click;
            _cancel = NewButton("Detener búsqueda", ButtonStyle.Secondary, 150);
            _cancel.Click += Cancel_Click;
            foreach (CardPanel scope in _scopes) _searchRow.Controls.Add(scope);
            _searchRow.Controls.Add(_searchStatus);
            _searchRow.Controls.Add(_searchBar);
            _searchRow.Controls.Add(_search);
            _searchRow.Controls.Add(_cancel);
            _searchRow.Ready = true;
            _searchCard.AddRow(_searchRow);
            _scroll.Controls.Add(_searchCard);

            // --- Resultados ----------------------------------------------------
            _resultsCard = NewCard("Resultados",
                "Coincidencias entre los indicadores descargados y tu equipo.");
            _resultsRow = new LayoutRow(ArrangeResults);
            _list = new StyledListView();
            _list.MultiSelect = false;
            _list.Columns.Add("Tipo", Px(150));
            _list.Columns.Add("Indicador", Px(260));
            _list.Columns.Add("Ubicación", Px(420));
            _list.Columns.Add("Fuente", Px(160));
            _list.SelectedIndexChanged += delegate { UpdateDetail(); };
            _detailIcon = new Label();
            _detailIcon.Font = Theme.Icon(10f);
            _detailIcon.Text = Theme.GlyphInfo;
            _detailIcon.ForeColor = Theme.TextMuted;
            _detailIcon.BackColor = Theme.Surface;
            _detailIcon.AutoSize = false;
            _detailIcon.TextAlign = ContentAlignment.MiddleCenter;
            _detail = NewLabel(string.Empty, 8.75f, FontStyle.Regular, Theme.TextSecondary);
            _resultsRow.Controls.Add(_list);
            _resultsRow.Controls.Add(_detailIcon);
            _resultsRow.Controls.Add(_detail);
            _resultsRow.Ready = true;
            _resultsCard.AddRow(_resultsRow);
            _scroll.Controls.Add(_resultsCard);

            _indicators = CountIndicators();
            _updateStatus.Text = LastDownloadText();
            ShowIdleList();
            UpdateSummary();
            ResumeLayout(true);
            UpdateButtons();
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas y para la ventana principal
        // ------------------------------------------------------------------

        public SummaryCard Summary { get { return _summary; } }
        public StyledListView ResultsList { get { return _list; } }
        public RoundedButton UpdateButton { get { return _update; } }
        public RoundedButton SearchButton { get { return _search; } }
        public RoundedButton CancelButton { get { return _cancel; } }

        /// <summary>Texto de estado de la busqueda (progreso o resultado).</summary>
        public string SearchStatus { get { return _searchStatus.Text; } }

        /// <summary>Texto bajo la lista: ubicacion completa de la coincidencia seleccionada.</summary>
        public string DetailText { get { return _detail.Text; } }

        /// <summary>
        /// Ubicacion de una coincidencia en el idioma de la interfaz. Los prefijos
        /// «Proceso: » y «Registro: » que pone la busqueda se traducen aparte: el resto
        /// (nombres, rutas, claves) no se toca.
        /// </summary>
        public static string LocalizeLocation(string location)
        {
            if (string.IsNullOrEmpty(location)) return string.Empty;
            string[] prefixes = { "Proceso: ", "Registro: " };
            for (int i = 0; i < prefixes.Length; i++)
            {
                if (location.StartsWith(prefixes[i], StringComparison.Ordinal))
                    return L10n.T(prefixes[i]) + location.Substring(prefixes[i].Length);
            }
            return L10n.Tr(location);
        }

        /// <summary>Hay una busqueda en marcha.</summary>
        public bool IsSearching { get { return _searching; } }

        /// <summary>El aviso «Hay una operación en curso» esta a la vista.</summary>
        public bool BusyNoticeShown { get { return AppBusy && _noticeShown; } }

        public override bool HostScrolls { get { return false; } }

        /// <summary>Se vuelven a contar los indicadores cada vez que se muestra la pagina.</summary>
        public override void OnPageShown()
        {
            base.OnPageShown();
            if (ActionRunning) return;
            _indicators = CountIndicators();
            _updateStatus.Text = LastDownloadText();
            UpdateSummary();
        }

        public override void SetAppBusy(bool busy)
        {
            base.SetAppBusy(busy);
            UpdateButtons();
            // La busqueda o descarga de la propia pagina tambien ocupa la ventana: el
            // aviso es solo para las operaciones de otros.
            bool show = busy && !ActionRunning;
            if (_noticeShown != show)
            {
                _noticeShown = show;
                _notice.Visible = show;
                _scroll.PerformLayout();
            }
        }

        /// <summary>
        /// Muestra el resultado de una busqueda (lo usa la propia busqueda al
        /// terminar; tambien las pruebas y las capturas).
        /// </summary>
        public void ShowResults(List<IocMatch> matches, bool cancelled)
        {
            if (matches == null) matches = new List<IocMatch>();
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                for (int i = 0; i < matches.Count; i++)
                {
                    IocMatch m = matches[i];
                    if (m == null) continue;
                    ListViewItem item = new ListViewItem(FriendlyType(m.Type));
                    item.SubItems.Add(m.Indicator ?? string.Empty);
                    item.SubItems.Add(LocalizeLocation(m.Location));
                    item.SubItems.Add(m.Source ?? string.Empty);
                    item.Tag = m;
                    _list.Items.Add(item);
                }
            }
            finally
            {
                _list.EndUpdate();
            }
            _hits = _list.Items.Count;
            _lastCancelled = cancelled;
            if (cancelled)
            {
                _state = _hits > 0 ? SearchState.Hits : SearchState.Cancelled;
                _searchStatus.Text = L10n.T("Búsqueda cancelada por el usuario.");
                SetEmpty(L10n.T("Búsqueda cancelada."), Theme.GlyphInfo, Theme.TextSecondary, Theme.Background);
            }
            else
            {
                _state = _hits > 0 ? SearchState.Hits : SearchState.Clean;
                _searchStatus.Text = L10n.T("Búsqueda completada: ") + _hits + L10n.T(" coincidencia(s).");
                SetEmpty(L10n.T("No se encontraron indicadores de compromiso.") + "\n" +
                    L10n.T("Tu equipo no coincide con ninguno de los indicadores cargados."),
                    Theme.GlyphCheck, Theme.Success, Theme.SuccessSoft);
            }
            _searchBar.IsIndeterminate = false;
            _searchBar.Visible = false;
            UpdateSummary();
            UpdateDetail();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _cts != null)
            {
                try { _cts.Cancel(); }
                catch (ObjectDisposedException) { }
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

        private static ProgressBarEx NewBar()
        {
            ProgressBarEx bar = new ProgressBarEx();
            bar.BackColor = Theme.Surface;
            bar.Visible = false;
            return bar;
        }

        /// <summary>Recuadro con icono y nombre de un lugar que revisa la busqueda.</summary>
        private static CardPanel NewScope(string glyph, string text)
        {
            CardPanel scope = new CardPanel();
            scope.FillColor = Theme.Background;
            scope.BorderColor = Theme.Border;
            scope.BackColor = Theme.Surface;
            scope.CornerRadius = 10;
            Label icon = new Label();
            icon.Font = Theme.Icon(14f);
            icon.Text = glyph;
            icon.ForeColor = Theme.Accent;
            icon.BackColor = Theme.Background;
            icon.AutoSize = false;
            icon.TextAlign = ContentAlignment.MiddleCenter;
            Label caption = new Label();
            caption.Text = text;
            caption.Font = Theme.Ui(8.75f, FontStyle.Bold);
            caption.ForeColor = Theme.TextPrimary;
            caption.BackColor = Theme.Background;
            caption.AutoSize = false;
            caption.AutoEllipsis = true;
            caption.TextAlign = ContentAlignment.MiddleCenter;
            scope.Controls.Add(icon);
            scope.Controls.Add(caption);
            scope.Layout += delegate
            {
                int w = scope.ClientSize.Width;
                icon.SetBounds(Px(4), Px(8), Math.Max(1, w - Px(8)), Px(24));
                caption.SetBounds(Px(4), Px(34), Math.Max(1, w - Px(8)), Px(20));
            };
            return scope;
        }

        // ------------------------------------------------------------------
        // Distribucion
        // ------------------------------------------------------------------

        private void LayoutColumn()
        {
            // Durante la construccion las tarjetas aun no existen.
            if (_layingOut || _resultsCard == null || _resultsRow == null) return;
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

                // Indicadores y Buscar, una al lado de la otra si caben, con la misma altura.
                bool sideBySide = width >= Px(SideBySideWidth);
                int gap = Px(CardGap);
                int cardWidth = sideBySide ? (width - gap) / 2 : width;
                _indicatorsMin = 0;
                _searchMin = 0;
                PlaceCard(_indicatorsCard, _indicatorsRow, x, y, cardWidth);
                if (sideBySide)
                {
                    PlaceCard(_searchCard, _searchRow, x + cardWidth + gap, y, width - gap - cardWidth);
                    // Segunda pasada: la fila de la tarjeta mas baja crece hasta igualar
                    // la otra (los botones de las dos quedan a la misma altura).
                    int target = Math.Max(_indicatorsCard.Height, _searchCard.Height);
                    if (_indicatorsCard.Height < target)
                    {
                        _indicatorsMin = _indicatorsRow.Height + target - _indicatorsCard.Height;
                        PlaceCard(_indicatorsCard, _indicatorsRow, x, y, cardWidth);
                    }
                    if (_searchCard.Height < target)
                    {
                        _searchMin = _searchRow.Height + target - _searchCard.Height;
                        PlaceCard(_searchCard, _searchRow, x + cardWidth + gap, y, width - gap - cardWidth);
                    }
                    y += Math.Max(_indicatorsCard.Height, _searchCard.Height) + gap;
                }
                else
                {
                    y += _indicatorsCard.Height + gap;
                    PlaceCard(_searchCard, _searchRow, x, y, width);
                    y += _searchCard.Height + gap;
                }

                // Resultados llega hasta abajo; si no cabe, la pagina se desplaza.
                PlaceCard(_resultsCard, _resultsRow, x, y, width);
                int visibleTop = y - _scroll.AutoScrollPosition.Y;
                int rowTarget = Math.Max(MinResultsHeight(),
                    _scroll.ClientSize.Height - visibleTop - 1 - _resultsCard.Padding.Top - _resultsCard.Padding.Bottom);
                if (rowTarget != _resultsHeight)
                {
                    _resultsHeight = rowTarget;
                    PlaceCard(_resultsCard, _resultsRow, x, y, width);
                }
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

        private int ArrangeIndicators(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_update);
            int y = Px(2);
            int valueHeight = Px(40);
            int valueWidth = TextRenderer.MeasureText(_countValue.Text, _countValue.Font).Width + Px(4);
            int sourceTop = y + valueHeight + Px(2);
            int statusTop = sourceTop + Px(20) + Px(8);
            int barTop = statusTop + Px(22);
            int natural = barTop + Px(6) + Px(16) + _update.Height + Px(18);
            int height = Math.Max(natural, _indicatorsMin);
            if (apply)
            {
                _countValue.SetBounds(pad, y, valueWidth, valueHeight);
                _countCaption.SetBounds(pad + valueWidth + Px(4), y, Math.Max(0, inner - valueWidth - Px(4)), valueHeight - Px(6));
                _source.SetBounds(pad, sourceTop, inner, Px(20));
                _updateStatus.SetBounds(pad, statusTop, inner, Px(20));
                _updateBar.SetBounds(pad, barTop, inner, Px(6));
                _update.Location = new Point(pad, height - Px(18) - _update.Height);
            }
            return height;
        }

        private int ArrangeSearch(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_search);
            FitButton(_cancel);
            int gap = Px(8);
            int y = Px(2);
            int scopeHeight = Px(62);
            // Cuatro recuadros en fila; si no caben, dos filas de dos.
            int perRow = inner >= Px(400) ? 4 : 2;
            int scopeWidth = (inner - gap * (perRow - 1)) / perRow;
            int rows = (_scopes.Count + perRow - 1) / perRow;
            int statusTop = y + rows * scopeHeight + (rows - 1) * gap + Px(14);
            int barTop = statusTop + Px(22);
            bool stacked = _search.Width + gap + _cancel.Width > inner;
            int buttonsHeight = stacked ? _search.Height * 2 + gap : _search.Height;
            int natural = barTop + Px(6) + Px(16) + buttonsHeight + Px(18);
            int height = Math.Max(natural, _searchMin);
            if (apply)
            {
                for (int i = 0; i < _scopes.Count; i++)
                {
                    int col = i % perRow;
                    int row = i / perRow;
                    _scopes[i].SetBounds(pad + col * (scopeWidth + gap), y + row * (scopeHeight + gap), scopeWidth, scopeHeight);
                }
                _searchStatus.SetBounds(pad, statusTop, inner, Px(20));
                _searchBar.SetBounds(pad, barTop, inner, Px(6));
                int buttonsTop = height - Px(18) - buttonsHeight;
                _search.Location = new Point(pad, buttonsTop);
                if (stacked) _cancel.Location = new Point(pad, buttonsTop + _search.Height + gap);
                else _cancel.Location = new Point(pad + _search.Width + gap, buttonsTop);
            }
            return height;
        }

        private int MinResultsHeight()
        {
            return Px(2) + Px(MinListHeight) + Px(8) + Px(24) + Px(14);
        }

        private int ArrangeResults(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            int height = Math.Max(_resultsHeight, MinResultsHeight());
            int listTop = Px(2);
            int detailHeight = Px(24);
            int listHeight = Math.Max(Px(MinListHeight), height - listTop - Px(8) - detailHeight - Px(14));
            if (apply)
            {
                _list.SetBounds(pad, listTop, inner, listHeight);
                FitColumns(inner);
                int detailTop = listTop + listHeight + Px(8);
                _detailIcon.SetBounds(pad, detailTop, Px(20), detailHeight);
                _detail.SetBounds(pad + Px(24), detailTop, Math.Max(0, inner - Px(24)), detailHeight);
            }
            return listTop + listHeight + Px(8) + detailHeight + Px(14);
        }

        /// <summary>Tipo y Fuente fijos; Indicador y Ubicacion se reparten el resto.</summary>
        private void FitColumns(int width)
        {
            if (_list.Columns.Count < 4) return;
            bool scrolls = (_list.Items.Count + 1) * Px(32) > _list.Height;
            int available = Math.Max(Px(300), width - (scrolls ? SystemInformation.VerticalScrollBarWidth : 0) - Px(2));
            int type = Px(150);
            int source = Px(170);
            int rest = Math.Max(Px(200), available - type - source);
            int indicator = Math.Max(Px(120), rest * 38 / 100);
            int location = Math.Max(Px(80), rest - indicator);
            SetColumnWidth(0, type);
            SetColumnWidth(1, indicator);
            SetColumnWidth(2, location);
            SetColumnWidth(3, source);
        }

        private void SetColumnWidth(int index, int width)
        {
            if (_list.Columns[index].Width != width) _list.Columns[index].Width = width;
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        private int CountIndicators()
        {
            Func<int> count = IndicatorCount;
            try { return count != null ? count() : IocStore.LocalIndicatorCount(); }
            catch (Exception ex)
            {
                AppLog.Error("IOC: no se pudieron contar los indicadores: " + ex.Message);
                return 0;
            }
        }

        private static string LastDownloadText()
        {
            DateTime newest = DateTime.MinValue;
            try
            {
                if (Directory.Exists(IocStore.IocDir))
                {
                    foreach (string file in Directory.GetFiles(IocStore.IocDir))
                    {
                        DateTime time = File.GetLastWriteTime(file);
                        if (time > newest) newest = time;
                    }
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            if (newest == DateTime.MinValue) return L10n.T("Aún no se ha descargado ningún indicador.");
            return L10n.T("Última descarga: {0}", newest.ToString("g"));
        }

        private static string FriendlyType(string type)
        {
            switch ((type ?? string.Empty).ToLowerInvariant())
            {
                case "file:hashes.sha256": return L10n.T("Hash SHA-256");
                case "file:hashes.sha1": return L10n.T("Hash SHA-1");
                case "file:hashes.md5": return L10n.T("Hash MD5");
                case "file:name": return L10n.T("Nombre de archivo");
                case "file:path": return L10n.T("Ruta de archivo");
                case "process:name": return L10n.T("Proceso");
                case "domain-name:value": return L10n.T("Dominio");
                case "url:value": return "URL";
                default: return type ?? string.Empty;
            }
        }

        private void SetEmpty(string text, string glyph, Color glyphColor, Color glyphBack)
        {
            _list.EmptyText = text;
            _list.EmptyGlyph = glyph;
            _list.EmptyGlyphColor = glyphColor;
            _list.EmptyGlyphBack = glyphBack;
        }

        /// <summary>Lista vacia antes de buscar (o tras descargar indicadores nuevos).</summary>
        private void ShowIdleList()
        {
            _list.Items.Clear();
            _hits = 0;
            _state = SearchState.None;
            _lastCancelled = false;
            SetEmpty(L10n.T("Aún no hay resultados.") + "\n" +
                L10n.T("Pulsa «Buscar en el equipo» para comparar los indicadores con tu equipo."),
                Theme.GlyphSearch, Theme.Accent, Theme.AccentSoft);
            UpdateDetail();
        }

        private void UpdateSummary()
        {
            string pill;
            Color fill, text, border, badge, glyph;
            if (_state == SearchState.Hits)
            {
                pill = _hits == 1 ? L10n.T("1 coincidencia") : L10n.T("{0} coincidencias", _hits);
                fill = Theme.DangerSoft; text = Theme.Danger; border = Theme.DangerBorder;
                badge = Theme.DangerSoft; glyph = Theme.Danger;
            }
            else if (_indicators == 0)
            {
                pill = L10n.T("Sin indicadores");
                fill = Theme.Background; text = Theme.TextSecondary; border = Theme.Border;
                badge = Theme.Background; glyph = Theme.TextSecondary;
            }
            else if (_state == SearchState.Clean)
            {
                pill = L10n.T("Sin coincidencias");
                fill = Theme.SuccessSoft; text = Theme.Success; border = Theme.SuccessBorder;
                badge = Theme.SuccessSoft; glyph = Theme.Success;
            }
            else
            {
                pill = _indicators == 1 ? L10n.T("1 indicador") : L10n.T("{0} indicadores", _indicators);
                fill = Theme.AccentSoft; text = Theme.Accent; border = Theme.AccentBorder;
                badge = Theme.AccentSoft; glyph = Theme.Accent;
            }
            _summary.Pill.SetState(pill, fill, text, border);
            _summary.Badge.BadgeColor = badge;
            _summary.Badge.GlyphColor = glyph;
            _summary.Badge.Invalidate();

            string first = _indicators == 0
                ? L10n.T("No hay IOCs descargados. Pulsa «Actualizar IOCs» primero.")
                : L10n.T("IOCs disponibles localmente: ") + _indicators;
            string second;
            switch (_state)
            {
                case SearchState.Hits:
                    second = _lastCancelled
                        ? L10n.T("Última búsqueda (cancelada): {0} coincidencia(s). Revisa los resultados.", _hits)
                        : L10n.T("Última búsqueda: {0} coincidencia(s). Revisa los resultados.", _hits);
                    break;
                case SearchState.Clean:
                    second = L10n.T("Última búsqueda: sin coincidencias.");
                    break;
                case SearchState.Cancelled:
                    second = L10n.T("Última búsqueda: cancelada.");
                    break;
                default:
                    second = L10n.T("Aún no se ha buscado en este equipo.");
                    break;
            }
            _summary.Detail = first + "\n" + second;

            _countValue.Text = _indicators.ToString();
            _countCaption.Text = _indicators == 1 ? L10n.T("indicador disponible") : L10n.T("indicadores disponibles");
            _indicatorsRow.PerformLayout();
        }

        private void UpdateDetail()
        {
            IocMatch match = _list.SelectedItems.Count == 0 ? null : _list.SelectedItems[0].Tag as IocMatch;
            if (match != null)
            {
                _detail.Text = LocalizeLocation(match.Location);
                _detail.ForeColor = Theme.TextPrimary;
            }
            else
            {
                _detail.Text = _list.Items.Count == 0 ? string.Empty : L10n.T("Selecciona una coincidencia para ver su ubicación completa.");
                _detail.ForeColor = Theme.TextSecondary;
            }
            _detailIcon.Visible = _detail.Text.Length > 0;
        }

        private bool CanAct { get { return !ActionRunning && !AppBusy; } }

        private void UpdateButtons()
        {
            if (_cancel == null) return;
            bool free = CanAct;
            _update.Enabled = free;
            _search.Enabled = free;
            _cancel.Enabled = _searching && ActionRunning && !_cancelRequested;
        }

        /// <summary>
        /// La pagina sigue habilitada durante su propia accion: el boton Detener
        /// busqueda tiene que poder pulsarse.
        /// </summary>
        protected override void OnActionRunningChanged(bool running)
        {
            UpdateButtons();
        }

        protected override void OnActionFailed(Exception ex)
        {
            base.OnActionFailed(ex);
            _searching = false;
            _updating = false;
            _searchBar.Visible = false;
            _updateBar.Visible = false;
            UpdateButtons();
        }

        // ------------------------------------------------------------------
        // Acciones (la misma logica que el antiguo dialogo)
        // ------------------------------------------------------------------

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            return Msg.Show(FindForm(), text, caption, buttons, icon);
        }

        private DialogResult AskUser(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> ask = Ask;
            if (ask == null) ask = DefaultAsk;
            return ask(text, caption, buttons, icon);
        }

        private static void Log(LogLevel level, string message)
        {
            try { AppLog.Write(level, message); }
            catch (Exception) { }
        }

        private void OnProgress(IocProgress value)
        {
            if (value == null || IsDisposed) return;
            string text = value.Stage;
            if (!string.IsNullOrEmpty(value.CurrentItem))
                text = text + " - " + value.CurrentItem;
            Label status = _searching ? _searchStatus : _updateStatus;
            ProgressBarEx bar = _searching ? _searchBar : _updateBar;
            if (!string.IsNullOrEmpty(text)) status.Text = L10n.Tr(text);
            bar.IsIndeterminate = value.Indeterminate;
            if (!value.Indeterminate) bar.Value = value.Percent;
        }

        private void Update_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            _updating = true;
            _updateStatus.Text = L10n.T("Descargando IOCs...");
            _updateBar.IsIndeterminate = true;
            _updateBar.Visible = true;
            ShowIdleList();
            int downloaded = 0;
            Exception error = null;
            Progress<IocProgress> progress = new Progress<IocProgress>(OnProgress);
            RunAction(L10n.T("Descargando IOCs..."), delegate
            {
                return Task.Run(delegate
                {
                    try
                    {
                        downloaded = IocStore.DownloadAll(progress, CancellationToken.None, new Action<LogLevel, string>(Log));
                    }
                    catch (Exception ex)
                    {
                        error = ex;
                    }
                });
            }, delegate
            {
                _updating = false;
                _updateBar.IsIndeterminate = false;
                _updateBar.Visible = false;
                if (error != null) AskUser(error.Message, "Actualizar IOCs", MessageBoxButtons.OK, MessageBoxIcon.Error);
                _indicators = CountIndicators();
                _updateStatus.Text = L10n.T("Descarga completada: ") + downloaded +
                    L10n.T(" archivo(s). IOCs disponibles: ") + _indicators;
                UpdateSummary();
                Action changed = IndicatorsChanged;
                if (changed != null)
                {
                    try { changed(); }
                    catch (Exception ex) { AppLog.Error("IOC: al avisar de los indicadores nuevos: " + ex.Message); }
                }
            });
            if (!ActionRunning && _updating)
            {
                // No se pudo empezar (otra operacion se adelanto).
                _updating = false;
                _updateBar.Visible = false;
                _updateStatus.Text = LastDownloadText();
            }
        }

        private void Search_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            if (CountIndicators() == 0)
            {
                AskUser("No hay IOCs descargados. Pulsa «Actualizar IOCs» primero.",
                    "Buscar IOCs", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            CancellationTokenSource cts = new CancellationTokenSource();
            _cts = cts;
            _searching = true;
            _cancelRequested = false;
            _searchStatus.Text = L10n.T("Buscando IOCs...");
            _searchBar.IsIndeterminate = true;
            _searchBar.Visible = true;
            _list.Items.Clear();
            _hits = 0;
            SetEmpty(L10n.T("Buscando IOCs..."), Theme.GlyphSearch, Theme.Accent, Theme.AccentSoft);
            UpdateDetail();
            List<IocMatch> matches = null;
            Exception error = null;
            CancellationToken token = cts.Token;
            Progress<IocProgress> progress = new Progress<IocProgress>(OnProgress);
            RunAction(L10n.T("Buscando IOCs..."), delegate
            {
                return Task.Run(delegate
                {
                    try
                    {
                        matches = IocStore.Search(progress, token, new Action<LogLevel, string>(Log), null);
                    }
                    catch (Exception ex)
                    {
                        error = ex;
                    }
                });
            }, delegate
            {
                _searching = false;
                bool cancelled = cts.IsCancellationRequested;
                if (_cts == cts) _cts = null;
                cts.Dispose();
                UpdateButtons();
                if (error != null && !cancelled)
                {
                    AskUser(error.Message, "Buscar IOCs", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    _searchBar.Visible = false;
                    _searchStatus.Text = L10n.T("Listo.");
                    ShowIdleList();
                    UpdateSummary();
                    return;
                }
                // Al detenerla se muestran las coincidencias encontradas hasta entonces.
                ShowResults(matches, cancelled);
            });
            if (!ActionRunning && _searching)
            {
                // No se pudo empezar (otra operacion se adelanto).
                _searching = false;
                _cts = null;
                cts.Dispose();
                _searchBar.Visible = false;
                _searchStatus.Text = L10n.T("Listo.");
                ShowIdleList();
                UpdateButtons();
            }
        }

        /// <summary>Solo la busqueda se puede cancelar (la descarga no).</summary>
        public override bool CanCancelAction { get { return _searching && ActionRunning; } }

        public override bool CancelAction()
        {
            if (!CanCancelAction) return false;
            Cancel_Click(this, EventArgs.Empty);
            return true;
        }

        private void Cancel_Click(object sender, EventArgs e)
        {
            CancellationTokenSource cts = _cts;
            if (!_searching || cts == null) return;
            try { cts.Cancel(); }
            catch (ObjectDisposedException) { }
            _cancelRequested = true;
            _searchStatus.Text = L10n.T("Deteniendo la búsqueda...");
            UpdateButtons();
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
