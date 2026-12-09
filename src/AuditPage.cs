using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina Auditoria: resumen del estado de la auditoria de archivos de Windows,
    /// una tarjeta para activar o desactivar la directiva, otra para elegir la
    /// carpeta, el usuario y los accesos que se registran, y la lista de eventos
    /// leidos, que ocupa el alto disponible. Sustituye al antiguo dialogo con la
    /// misma logica y los mismos avisos. Sin permisos de administrador lo explica
    /// en la pagina; con otra operacion en curso, sus acciones se deshabilitan.
    /// </summary>
    public sealed class AuditPage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int MinListHeight = 170;
        private const int WideConfigWidth = 620;
        private const int MaxEvents = 200;
        private const int MaxListedEvents = 5000;
        private const string AdminRequired = "Se necesitan permisos de administrador.";

        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly CardPanel _notice;
        private readonly CardPanel _adminNotice;
        private readonly Label _adminText;

        // Directiva de Windows (en la tarjeta de resumen)
        private readonly RoundedButton _enable;
        private readonly RoundedButton _disable;

        // Configuracion
        private readonly SectionCard _configCard;
        private readonly LayoutRow _configRow;
        private readonly Label _pathLabel;
        private readonly TextBox _txtPath;
        private readonly RoundedButton _browse;
        private readonly Label _userLabel;
        private readonly WheelSafeComboBox _cboUser;
        private readonly Label _rightsLabel;
        private readonly OptionTile _read;
        private readonly OptionTile _write;
        private readonly OptionTile _execute;
        private readonly RoundedButton _apply;

        // Eventos
        private readonly SectionCard _eventsCard;
        private readonly LayoutRow _eventsRow;
        private readonly Label _eventsStatus;
        private readonly RoundedButton _readEvents;
        private readonly StyledListView _list;
        private readonly Label _detailIcon;
        private readonly Label _detail;

        private readonly Timer _timer;
        private DateTime _lastReadUtc = DateTime.UtcNow.AddHours(-1);
        private bool _layingOut;
        private bool _noticeShown;
        private bool _adminShown;
        private bool _elevated;
        private bool _policyEnabled;
        private bool _reading;
        private bool _everRead;
        private string _auditedFolder;
        private int _eventsHeight;

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show). Tambien para
        /// pruebas: se sustituye para no abrir ventanas modales.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        /// <summary>Si ClamGuard tiene permisos de administrador (por defecto, Audit.IsElevated). Para pruebas.</summary>
        public Func<bool> IsElevated;

        /// <summary>Si la directiva de Windows esta activa (por defecto, Audit.IsPolicyEnabled). Para pruebas.</summary>
        public Func<bool> PolicyQuery;

        /// <summary>
        /// Lee los eventos desde la fecha indicada (por defecto,
        /// Audit.ReadRecentEventRecords). Para pruebas y capturas.
        /// </summary>
        public Func<DateTime, List<AuditEvent>> EventReader;

        public AuditPage()
        {
            Ask = DefaultAsk;
            Title = "Auditoría de archivos";
            Subtitle = L10n.T("Registra quién lee, modifica o ejecuta los archivos de una carpeta con la auditoría de Windows.");
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphView, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "Auditoría de archivos";
            _summary.Dock = DockStyle.None;
            _summary.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            // La directiva se activa o desactiva junto a su estado.
            _enable = NewButton("Activar auditoría", ButtonStyle.Primary, 150);
            _enable.Click += delegate { RunPolicy(true); };
            _enable.Margin = Padding.Empty;
            _disable = NewButton("Desactivar auditoría", ButtonStyle.Secondary, 160);
            _disable.Click += delegate { RunPolicy(false); };
            _summary.Actions.Controls.Add(_enable);
            _summary.Actions.Controls.Add(_disable);
            _scroll.Controls.Add(_summary);

            Label noticeText;
            _notice = NewNotice(Theme.GlyphInfo, out noticeText);
            noticeText.Text = "Hay una operación en curso: estas acciones se habilitarán cuando termine.";
            _scroll.Controls.Add(_notice);

            _adminNotice = NewNotice(Theme.GlyphWarning, out _adminText);
            _adminText.Text = "ClamGuard no tiene permisos de administrador: puedes preparar la configuración, pero para activar la auditoría, aplicarla a una carpeta o leer los eventos hay que abrir ClamGuard como administrador.";
            _scroll.Controls.Add(_adminNotice);

            // --- Configuracion ------------------------------------------------
            _configCard = NewCard("Configuración",
                "Windows solo registra los accesos (evento 4663 del registro de Seguridad) con la auditoría activa. Elige la carpeta, de quién y qué accesos se registran.");
            _configRow = new LayoutRow(ArrangeConfig);
            _pathLabel = NewLabel("Carpeta a auditar:", 9f, FontStyle.Bold, Theme.TextPrimary);
            _txtPath = new TextBox();
            _txtPath.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _txtPath.TextChanged += delegate { UpdateButtons(); };
            _browse = NewButton("Examinar", ButtonStyle.Secondary, 100);
            _browse.Click += Browse_Click;
            _userLabel = NewLabel("Usuario:", 9f, FontStyle.Bold, Theme.TextPrimary);
            _cboUser = new WheelSafeComboBox();
            _cboUser.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboUser.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _cboUser.Items.AddRange(new object[] { "Todos (Everyone)", "Usuario actual" });
            _cboUser.SelectedIndex = 0;
            _rightsLabel = NewLabel("Accesos que se registran:", 9f, FontStyle.Bold, Theme.TextPrimary);
            _read = new OptionTile(Theme.GlyphView, "Lectura");
            _write = new OptionTile(Theme.GlyphEdit, "Escritura");
            _execute = new OptionTile(Theme.GlyphPlay, "Ejecución");
            _apply = NewButton("Aplicar a carpeta", ButtonStyle.Primary, 150);
            _apply.Click += Apply_Click;
            _configRow.Controls.Add(_pathLabel);
            _configRow.Controls.Add(_txtPath);
            _configRow.Controls.Add(_browse);
            _configRow.Controls.Add(_userLabel);
            _configRow.Controls.Add(_cboUser);
            _configRow.Controls.Add(_rightsLabel);
            _configRow.Controls.Add(_read);
            _configRow.Controls.Add(_write);
            _configRow.Controls.Add(_execute);
            _configRow.Controls.Add(_apply);
            _configRow.Ready = true;
            _configCard.AddRow(_configRow);
            _scroll.Controls.Add(_configCard);

            // --- Eventos -------------------------------------------------------
            _eventsCard = NewCard("Eventos",
                "Accesos que Windows ha registrado en las carpetas auditadas, del más reciente al más antiguo.");
            _eventsRow = new LayoutRow(ArrangeEvents);
            _eventsStatus = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.TextSecondary);
            _readEvents = NewButton("Leer eventos ahora", ButtonStyle.Secondary, 160);
            _readEvents.Click += delegate { ReadEvents(true); };
            _list = new StyledListView();
            _list.MultiSelect = false;
            _list.Columns.Add("Fecha y hora", Px(150));
            _list.Columns.Add("Usuario", Px(170));
            _list.Columns.Add("Acción", Px(170));
            _list.Columns.Add("Archivo o carpeta", Px(360));
            _list.Columns.Add("Proceso", Px(140));
            _list.SelectedIndexChanged += delegate { UpdateDetail(); };
            _detailIcon = new Label();
            _detailIcon.Font = Theme.Icon(10f);
            _detailIcon.Text = Theme.GlyphInfo;
            _detailIcon.ForeColor = Theme.TextMuted;
            _detailIcon.BackColor = Theme.Surface;
            _detailIcon.AutoSize = false;
            _detailIcon.TextAlign = ContentAlignment.MiddleCenter;
            _detail = NewLabel(string.Empty, 8.75f, FontStyle.Regular, Theme.TextSecondary);
            _eventsRow.Controls.Add(_eventsStatus);
            _eventsRow.Controls.Add(_readEvents);
            _eventsRow.Controls.Add(_list);
            _eventsRow.Controls.Add(_detailIcon);
            _eventsRow.Controls.Add(_detail);
            _eventsRow.Ready = true;
            _eventsCard.AddRow(_eventsRow);
            _scroll.Controls.Add(_eventsCard);

            // Como el dialogo: los eventos nuevos se leen cada minuto mientras se ve la pagina.
            _timer = new Timer();
            _timer.Interval = 60000;
            _timer.Tick += delegate { PollTick(); };

            // La directiva (auditpol) se consulta al mostrarse la pagina, no aqui:
            // la ventana muestra la pagina justo despues de crearla.
            RefreshStatus(false);
            UpdateDetail();
            ResumeLayout(true);
            UpdateButtons();
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas y para la ventana principal
        // ------------------------------------------------------------------

        public SummaryCard Summary { get { return _summary; } }
        public StyledListView EventsList { get { return _list; } }
        public TextBox PathBox { get { return _txtPath; } }
        public ComboBox UserBox { get { return _cboUser; } }
        public ToggleSwitch ReadSwitch { get { return _read.Toggle; } }
        public ToggleSwitch WriteSwitch { get { return _write.Toggle; } }
        public ToggleSwitch ExecuteSwitch { get { return _execute.Toggle; } }
        public RoundedButton BrowseButton { get { return _browse; } }
        public RoundedButton EnableButton { get { return _enable; } }
        public RoundedButton DisableButton { get { return _disable; } }
        public RoundedButton ApplyButton { get { return _apply; } }
        public RoundedButton ReadEventsButton { get { return _readEvents; } }

        /// <summary>Resultado de la ultima lectura de eventos.</summary>
        public string EventsStatus { get { return _eventsStatus.Text; } }

        /// <summary>Linea bajo la lista (ruta completa y proceso del evento elegido).</summary>
        public string EventDetail { get { return _detail.Text; } }

        /// <summary>Hay una lectura de eventos en marcha (manual o automatica).</summary>
        public bool IsReading { get { return _reading; } }

        /// <summary>El aviso «Hay una operación en curso» esta a la vista.</summary>
        public bool BusyNoticeShown { get { return AppBusy && _noticeShown; } }

        /// <summary>El aviso de que faltan permisos de administrador esta a la vista.</summary>
        public bool AdminNoticeShown { get { return _adminShown; } }

        /// <summary>Permisos que se auditan, como el dialogo: Lectura si no se elige ninguno.</summary>
        public string SelectedRights
        {
            get
            {
                List<string> rights = new List<string>();
                if (_read.Toggle.Checked) rights.Add("Read");
                if (_write.Toggle.Checked) rights.Add("Write");
                if (_execute.Toggle.Checked) rights.Add("ExecuteFile");
                if (rights.Count == 0) rights.Add("Read");
                return string.Join(",", rights.ToArray());
            }
        }

        /// <summary>Cuenta auditada: Todos (S-1-1-0) o el usuario actual.</summary>
        public string SelectedAccount
        {
            get { return _cboUser.SelectedIndex == 0 ? "S-1-1-0" : Environment.UserName; }
        }

        public override bool HostScrolls { get { return false; } }

        /// <summary>Se consulta el estado cada vez que se muestra la pagina y se leen eventos cada minuto.</summary>
        public override void OnPageShown()
        {
            base.OnPageShown();
            if (!ActionRunning) RefreshStatus();
            _timer.Start();
        }

        public override void OnPageHidden()
        {
            base.OnPageHidden();
            _timer.Stop();
        }

        public override void SetAppBusy(bool busy)
        {
            base.SetAppBusy(busy);
            UpdateButtons();
            // Las acciones de la propia pagina tambien ocupan la ventana: el aviso es
            // solo para las operaciones de otros.
            bool show = busy && !ActionRunning;
            if (_noticeShown != show)
            {
                _noticeShown = show;
                _notice.Visible = show;
                _scroll.PerformLayout();
            }
        }

        /// <summary>
        /// Lectura automatica (la hace el temporizador cada minuto): en segundo plano,
        /// sin ocupar la ventana. No hace nada sin permisos de administrador, con una
        /// operacion en curso o con otra lectura en marcha.
        /// </summary>
        public void PollEvents()
        {
            ReadEvents(false);
        }

        /// <summary>
        /// Lo que hace el temporizador cada minuto: con la ventana oculta en la
        /// bandeja o minimizada no se leen eventos (nadie los ve).
        /// </summary>
        public void PollTick()
        {
            Form form = FindForm();
            if (form == null || !form.Visible || form.WindowState == FormWindowState.Minimized) return;
            PollEvents();
        }

        /// <summary>Anade eventos leidos al principio de la lista (los mas recientes arriba).</summary>
        public void AddEvents(List<AuditEvent> events)
        {
            _everRead = true;
            if (events != null && events.Count > 0)
            {
                _list.BeginUpdate();
                try
                {
                    for (int i = events.Count - 1; i >= 0; i--)
                    {
                        AuditEvent e = events[i];
                        if (e == null) continue;
                        _list.Items.Insert(0, NewItem(e));
                    }
                    while (_list.Items.Count > MaxListedEvents) _list.Items.RemoveAt(_list.Items.Count - 1);
                    // Columnas ajustadas antes de que la lista recalcule sus barras: si
                    // se ajustan despues, la barra horizontal se queda a la vista.
                    _eventsRow.PerformLayout();
                }
                finally
                {
                    _list.EndUpdate();
                }
            }
            UpdateEmpty();
            UpdateSummary();
            UpdateDetail();
            _eventsRow.PerformLayout();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _timer.Stop();
                _timer.Dispose();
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

        private CardPanel NewNotice(string glyph, out Label text)
        {
            CardPanel notice = new CardPanel();
            notice.FillColor = Theme.WarningSoft;
            notice.BorderColor = Theme.WarningBorder;
            notice.BackColor = Theme.Background;
            notice.Visible = false;
            Label icon = new Label();
            icon.Font = Theme.Icon(12f);
            icon.Text = glyph;
            icon.ForeColor = Theme.Warning;
            icon.BackColor = Theme.WarningSoft;
            icon.AutoSize = false;
            icon.TextAlign = ContentAlignment.MiddleCenter;
            Label label = new Label();
            label.Font = Theme.Ui(9f, FontStyle.Regular);
            label.ForeColor = Theme.Warning;
            label.BackColor = Theme.WarningSoft;
            label.AutoSize = false;
            label.TextAlign = ContentAlignment.MiddleLeft;
            notice.Controls.Add(icon);
            notice.Controls.Add(label);
            notice.Layout += delegate
            {
                int h = notice.ClientSize.Height;
                icon.SetBounds(Px(14), 0, Px(24), Math.Min(h, Px(44)));
                label.SetBounds(Px(44), 0, Math.Max(40, notice.ClientSize.Width - Px(58)), h);
            };
            text = label;
            return notice;
        }

        /// <summary>Alto de un aviso: una linea o las que necesite su texto.</summary>
        private static int NoticeHeight(CardPanel notice, int width)
        {
            Label label = null;
            foreach (Control c in notice.Controls)
            {
                Label l = c as Label;
                if (l != null && l.Font.Name != Theme.IconFontName) label = l;
            }
            if (label == null || string.IsNullOrEmpty(label.Text)) return Px(44);
            int textWidth = Math.Max(40, width - Px(58));
            int text = TextRenderer.MeasureText(label.Text, label.Font, new Size(textWidth, int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
            return Math.Max(Px(44), text + Px(20));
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

        private static int TextHeight(Label label, int width)
        {
            if (string.IsNullOrEmpty(label.Text)) return 0;
            return TextRenderer.MeasureText(label.Text, label.Font, new Size(Math.Max(40, width), int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
        }

        // ------------------------------------------------------------------
        // Distribucion
        // ------------------------------------------------------------------

        private void LayoutColumn()
        {
            // Durante la construccion las tarjetas aun no existen.
            if (_layingOut || _eventsCard == null || _eventsRow == null) return;
            _layingOut = true;
            try
            {
                int available = Math.Max(1, _scroll.ClientSize.Width);
                int width = Math.Min(Px(MaxColumnWidth), available);
                int x = Math.Max(0, (available - width) / 2);
                int y = _scroll.AutoScrollPosition.Y;

                // Botones de la tarjeta de resumen a la medida del texto (ya traducido).
                FitButton(_enable);
                FitButton(_disable);
                Padding margin = new Padding(Px(8), 0, 0, 0);
                if (_disable.Margin != margin) _disable.Margin = margin;
                if (_summary.Left != x || _summary.Top != y || _summary.Width != width)
                    _summary.SetBounds(x, y, width, _summary.Height);
                _summary.PerformLayout();
                y += _summary.Height + Px(CardGap);

                if (_noticeShown)
                {
                    int h = NoticeHeight(_notice, width);
                    _notice.SetBounds(x, y, width, h);
                    _notice.PerformLayout();
                    y += h + Px(12);
                }
                if (_adminShown)
                {
                    int h = NoticeHeight(_adminNotice, width);
                    _adminNotice.SetBounds(x, y, width, h);
                    _adminNotice.PerformLayout();
                    y += h + Px(12);
                }

                PlaceCard(_configCard, _configRow, x, y, width);
                y += _configCard.Height + Px(CardGap);

                // Eventos llega hasta abajo; si no cabe, la pagina se desplaza.
                PlaceCard(_eventsCard, _eventsRow, x, y, width);
                int visibleTop = y - _scroll.AutoScrollPosition.Y;
                int rowTarget = Math.Max(MinEventsHeight(),
                    _scroll.ClientSize.Height - visibleTop - 1 - _eventsCard.Padding.Top - _eventsCard.Padding.Bottom);
                if (rowTarget != _eventsHeight)
                {
                    _eventsHeight = rowTarget;
                    PlaceCard(_eventsCard, _eventsRow, x, y, width);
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

        /// <summary>
        /// Ancha: carpeta y usuario en una linea, y los accesos con Aplicar a carpeta
        /// en la siguiente. Estrecha: uno debajo de otro.
        /// </summary>
        private int ArrangeConfig(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_browse);
            FitButton(_apply);
            int gap = Px(8);
            int column = Px(24);
            int labelHeight = Px(20);
            int fieldHeight = Math.Max(_txtPath.Height, _browse.Height);
            bool wide = inner >= Px(WideConfigWidth);
            int userWidth = Math.Min(inner, Px(240));
            int pathWidth = wide ? inner - userWidth - column : inner;
            int y = Px(2);

            int pathTop = y + labelHeight + Px(4);
            int userLabelTop = wide ? y : pathTop + fieldHeight + Px(12);
            int userX = wide ? pad + pathWidth + column : pad;
            int userTop = userLabelTop + labelHeight + Px(4);
            int userBottom = wide ? userTop + fieldHeight : userTop + _cboUser.Height;
            int rightsLabelTop = Math.Max(pathTop + fieldHeight, userBottom) + Px(16);
            int tilesTop = rightsLabelTop + labelHeight + Px(6);

            // Los tres accesos en fila y, si cabe, Aplicar a carpeta a su derecha.
            int tileHeight = Px(44);
            int minTile = Px(150);
            int maxTile = Px(190);
            int inlineRoom = inner - _apply.Width - Px(16);
            bool applyInline = (inlineRoom - gap * 2) / 3 >= minTile;
            int tilesRoom = applyInline ? inlineRoom : inner;
            int tileWidth = Math.Min(maxTile, (tilesRoom - gap * 2) / 3);
            int perRow = tileWidth >= minTile ? 3 : 1;
            if (perRow == 1) tileWidth = inner;
            int rows = 3 / perRow;
            int tilesBottom = tilesTop + rows * tileHeight + (rows - 1) * gap;
            int applyTop = applyInline ? tilesTop + (tileHeight - _apply.Height) / 2 : tilesBottom + Px(16);
            int height = Math.Max(tilesBottom, applyTop + _apply.Height) + Px(18);
            if (apply)
            {
                _pathLabel.SetBounds(pad, y, pathWidth, labelHeight);
                int boxWidth = Math.Max(Px(80), pathWidth - _browse.Width - gap);
                _txtPath.SetBounds(pad, pathTop + (fieldHeight - _txtPath.Height) / 2, boxWidth, _txtPath.Height);
                _browse.Location = new Point(pad + boxWidth + gap, pathTop + (fieldHeight - _browse.Height) / 2);
                _userLabel.SetBounds(userX, userLabelTop, userWidth, labelHeight);
                int comboTop = wide ? userTop + (fieldHeight - _cboUser.Height) / 2 : userTop;
                _cboUser.SetBounds(userX, comboTop, userWidth, _cboUser.Height);
                _rightsLabel.SetBounds(pad, rightsLabelTop, inner, labelHeight);
                OptionTile[] tiles = new OptionTile[] { _read, _write, _execute };
                for (int i = 0; i < tiles.Length; i++)
                {
                    int col = i % perRow;
                    int row = i / perRow;
                    tiles[i].SetBounds(pad + col * (tileWidth + gap), tilesTop + row * (tileHeight + gap), tileWidth, tileHeight);
                }
                int applyX = applyInline ? pad + inner - _apply.Width : pad;
                _apply.Location = new Point(applyX, applyTop);
            }
            return height;
        }

        private int MinEventsHeight()
        {
            return Px(2) + Px(34) + Px(10) + Px(MinListHeight) + Px(8) + Px(24) + Px(14);
        }

        private int ArrangeEvents(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_readEvents);
            int height = Math.Max(_eventsHeight, MinEventsHeight());
            int barTop = Px(2);
            int listTop = barTop + _readEvents.Height + Px(10);
            int detailHeight = Px(24);
            int listHeight = Math.Max(Px(MinListHeight), height - listTop - Px(8) - detailHeight - Px(14));
            if (apply)
            {
                _readEvents.Location = new Point(pad + inner - _readEvents.Width, barTop);
                _eventsStatus.SetBounds(pad, barTop, Math.Max(0, inner - _readEvents.Width - Px(12)), _readEvents.Height);
                _list.SetBounds(pad, listTop, inner, listHeight);
                FitColumns(inner);
                int detailTop = listTop + listHeight + Px(8);
                _detailIcon.SetBounds(pad, detailTop, Px(20), detailHeight);
                _detail.SetBounds(pad + Px(24), detailTop, Math.Max(0, inner - Px(24)), detailHeight);
            }
            return listTop + listHeight + Px(8) + detailHeight + Px(14);
        }

        /// <summary>Fecha, Usuario, Accion y Proceso fijos; Archivo o carpeta ocupa el resto.</summary>
        private void FitColumns(int width)
        {
            if (_list.Columns.Count < 5) return;
            // Con barra vertical se deja su ancho (y un margen) para que no salga la horizontal.
            bool scrolls = (_list.Items.Count + 1) * Px(32) > _list.Height;
            int scrollBar = Math.Max(SystemInformation.VerticalScrollBarWidth, Px(17));
            int available = Math.Max(Px(400), width - (scrolls ? scrollBar + Px(4) : 0) - Px(4));
            int time = Px(140);
            int user = Px(150);
            int action = Px(160);
            int process = Px(130);
            int obj = Math.Max(Px(120), available - time - user - action - process);
            SetColumnWidth(0, time);
            SetColumnWidth(1, user);
            SetColumnWidth(2, action);
            SetColumnWidth(3, obj);
            SetColumnWidth(4, process);
        }

        private void SetColumnWidth(int index, int width)
        {
            if (_list.Columns[index].Width != width) _list.Columns[index].Width = width;
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        private bool Elevated()
        {
            Func<bool> check = IsElevated;
            try { return check != null ? check() : Audit.IsElevated; }
            catch (Exception) { return false; }
        }

        private bool QueryPolicy()
        {
            Func<bool> query = PolicyQuery;
            try { return query != null ? query() : Audit.IsPolicyEnabled(); }
            catch (Exception) { return false; }
        }

        /// <summary>Consulta los permisos y la directiva (como el dialogo al abrirse y tras cada cambio).</summary>
        private void RefreshStatus()
        {
            RefreshStatus(true);
        }

        private void RefreshStatus(bool queryPolicy)
        {
            _elevated = Elevated();
            if (queryPolicy) _policyEnabled = _elevated && QueryPolicy();
            bool showAdmin = !_elevated;
            if (_adminShown != showAdmin)
            {
                _adminShown = showAdmin;
                _adminNotice.Visible = showAdmin;
                _scroll.PerformLayout();
            }
            if (!_reading)
            {
                _eventsStatus.Text = _elevated
                    ? L10n.T("Los eventos nuevos se leen cada minuto mientras esta página está abierta.")
                    : L10n.T("Sin permisos de administrador no se pueden leer los eventos.");
            }
            UpdateEmpty();
            UpdateSummary();
        }

        private void UpdateSummary()
        {
            string pill, first;
            Color fill, text, border;
            if (!_elevated)
            {
                pill = L10n.T("Sin permisos");
                first = L10n.T("Sin permisos de administrador no se puede consultar ni cambiar la auditoría de Windows.");
                fill = Theme.WarningSoft; text = Theme.Warning; border = Theme.WarningBorder;
            }
            else if (_policyEnabled)
            {
                pill = L10n.T("Activa");
                first = L10n.T("La auditoría de acceso a archivos de Windows está activa.");
                fill = Theme.SuccessSoft; text = Theme.Success; border = Theme.SuccessBorder;
            }
            else
            {
                pill = L10n.T("Desactivada");
                first = L10n.T("La auditoría de acceso a archivos de Windows está desactivada.");
                fill = Theme.Background; text = Theme.TextSecondary; border = Theme.Border;
            }
            _summary.Pill.SetState(pill, fill, text, border);
            // Con la auditoria ya activa, Activar deja de ser la accion destacada.
            ButtonStyle enableStyle = _policyEnabled ? ButtonStyle.Secondary : ButtonStyle.Primary;
            if (_enable.Style != enableStyle) { _enable.Style = enableStyle; _enable.Invalidate(); }
            _summary.Badge.BadgeColor = fill;
            _summary.Badge.GlyphColor = text;
            _summary.Badge.Invalidate();

            string folder = string.IsNullOrEmpty(_auditedFolder)
                ? L10n.T("Ninguna carpeta auditada en esta sesión.")
                : L10n.T("Carpeta auditada: {0}", _auditedFolder);
            string events = _everRead
                ? L10n.T("Eventos leídos: {0}", _list.Items.Count)
                : L10n.T("Aún no se han leído eventos.");
            _summary.Detail = first + "\n" + folder + "   ·   " + events;
        }

        private void UpdateEmpty()
        {
            if (!_elevated)
            {
                SetEmpty(L10n.T("No se pueden leer los eventos.") + "\n" +
                    L10n.T("Abre ClamGuard como administrador para ver quién accede a tus archivos."),
                    Theme.GlyphWarning, Theme.Warning, Theme.WarningSoft);
            }
            else if (_everRead)
            {
                SetEmpty(L10n.T("Sin accesos registrados.") + "\n" +
                    L10n.T("Windows no ha registrado accesos en las carpetas auditadas desde la última lectura."),
                    Theme.GlyphCheck, Theme.Success, Theme.SuccessSoft);
            }
            else
            {
                SetEmpty(L10n.T("Aún no hay eventos.") + "\n" +
                    L10n.T("Aplica la auditoría a una carpeta y pulsa «Leer eventos ahora»."),
                    Theme.GlyphView, Theme.Accent, Theme.AccentSoft);
            }
        }

        private void SetEmpty(string text, string glyph, Color glyphColor, Color glyphBack)
        {
            _list.EmptyText = text;
            _list.EmptyGlyph = glyph;
            _list.EmptyGlyphColor = glyphColor;
            _list.EmptyGlyphBack = glyphBack;
        }

        private static string FileName(string path)
        {
            if (string.IsNullOrEmpty(path)) return string.Empty;
            try { return Path.GetFileName(path); }
            catch (ArgumentException) { return path; }
        }

        private static ListViewItem NewItem(AuditEvent e)
        {
            ListViewItem item = new ListViewItem(e.TimeText ?? string.Empty);
            item.UseItemStyleForSubItems = false;
            item.SubItems.Add(e.User ?? string.Empty);
            ListViewItem.ListViewSubItem action = item.SubItems.Add(e.ActionText);
            // Borrados y cambios de permisos destacan.
            if ((e.Mask & 0x10000) != 0 || (e.Mask & 0x40000) != 0 || (e.Mask & 0x80000) != 0)
                action.ForeColor = Theme.Danger;
            item.SubItems.Add(e.Object ?? string.Empty);
            item.SubItems.Add(FileName(e.Process));
            item.Tag = e;
            return item;
        }

        private void UpdateDetail()
        {
            AuditEvent e = _list.SelectedItems.Count == 0 ? null : _list.SelectedItems[0].Tag as AuditEvent;
            if (e != null)
            {
                _detail.Text = string.IsNullOrEmpty(e.Process)
                    ? e.Object
                    : L10n.T("{0}   (proceso: {1})", e.Object, e.Process);
                _detail.ForeColor = Theme.TextPrimary;
            }
            else
            {
                _detail.Text = _list.Items.Count == 0 ? string.Empty : L10n.T("Selecciona un evento para ver la ruta completa y el proceso.");
                _detail.ForeColor = Theme.TextSecondary;
            }
            _detailIcon.Visible = _detail.Text.Length > 0;
        }

        private bool CanAct { get { return !ActionRunning && !AppBusy; } }

        private void UpdateButtons()
        {
            if (_readEvents == null || _execute == null) return;
            bool free = CanAct;
            // Una lectura de eventos (tambien la automatica) y un cambio no se solapan.
            // La lectura automatica no impide cambiar la directiva; solo no se
            // solapan dos lecturas.
            _enable.Enabled = free;
            _disable.Enabled = free;
            _apply.Enabled = free;
            _readEvents.Enabled = free && !_reading;
            // Lo que se elige no cambia mientras se aplica.
            bool editable = !ActionRunning;
            _browse.Enabled = editable;
            _txtPath.Enabled = editable;
            _cboUser.Enabled = editable;
            _read.Enabled = editable;
            _write.Enabled = editable;
            _execute.Enabled = editable;
        }

        /// <summary>La pagina sigue habilitada durante su propia accion (la lista se puede revisar).</summary>
        protected override void OnActionRunningChanged(bool running)
        {
            UseWaitCursor = running;
            UpdateButtons();
        }

        protected override void OnActionFailed(Exception ex)
        {
            _reading = false;
            UpdateButtons();
            base.OnActionFailed(ex);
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

        private void Browse_Click(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                try { if (Directory.Exists(_txtPath.Text)) dlg.SelectedPath = _txtPath.Text; }
                catch (ArgumentException) { }
                if (dlg.ShowDialog(FindForm()) == DialogResult.OK) _txtPath.Text = dlg.SelectedPath;
            }
        }

        private void RunPolicy(bool enable)
        {
            if (!CanAct) return;
            if (!Elevated())
            {
                AskUser(AdminRequired, "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                RefreshStatus();
                return;
            }
            bool ok = false;
            string error = null;
            RunAction(L10n.T(enable ? "Activando la auditoría..." : "Desactivando la auditoría..."), delegate
            {
                return Task.Run(delegate
                {
                    try
                    {
                        string message;
                        ok = enable ? Audit.EnablePolicy(out message) : Audit.DisablePolicy(out message);
                        error = message;
                    }
                    catch (Exception ex)
                    {
                        error = ex.Message;
                    }
                });
            }, delegate
            {
                if (ok)
                    AskUser(enable ? "Auditoría activada." : "Auditoría desactivada.", "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Information);
                else
                    AskUser(error ?? string.Empty, "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Error);
                RefreshStatus();
            });
        }

        private void Apply_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            if (!Elevated())
            {
                AskUser(AdminRequired, "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                RefreshStatus();
                return;
            }
            string path = _txtPath.Text;
            string account = SelectedAccount;
            string rights = SelectedRights;
            bool ok = false;
            string error = null;
            RunAction(L10n.T("Aplicando la auditoría a la carpeta..."), delegate
            {
                return Task.Run(delegate
                {
                    try
                    {
                        string message;
                        ok = Audit.SetSacl(path, account, rights, true, out message);
                        error = message;
                    }
                    catch (Exception ex)
                    {
                        error = ex.Message;
                    }
                });
            }, delegate
            {
                if (ok)
                {
                    _auditedFolder = path;
                    UpdateSummary();
                    AskUser("Auditoría aplicada a la carpeta.", "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else
                {
                    AskUser(error ?? string.Empty, "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            });
        }

        /// <summary>
        /// Lee los eventos nuevos desde la ultima lectura. A mano es una accion de la
        /// pagina (ocupa la ventana); la automatica va en segundo plano.
        /// </summary>
        private void ReadEvents(bool manual)
        {
            if (_reading || IsDisposed) return;
            if (!CanAct) return;
            if (!Elevated())
            {
                // Como el dialogo, la lectura automatica no hace nada sin permisos; a
                // mano se explica por que no se leen.
                if (manual) AskUser(AdminRequired, "Auditoría", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            DateTime since = _lastReadUtc;
            // La proxima lectura parte de cuando empieza esta: los eventos que
            // lleguen mientras se lee no se pierden.
            DateTime started = DateTime.UtcNow;
            Func<DateTime, List<AuditEvent>> reader = EventReader;
            List<AuditEvent> found = null;
            _reading = true;
            string previous = _eventsStatus.Text;
            _eventsStatus.Text = L10n.T("Consultando eventos...");
            UpdateButtons();
            Func<Task> work = delegate
            {
                return Task.Run(delegate
                {
                    found = reader != null ? reader(since) : Audit.ReadRecentEventRecords(MaxEvents, since);
                });
            };
            Action done = delegate
            {
                _lastReadUtc = started;
                int count = found == null ? 0 : found.Count;
                string time = DateTime.Now.ToString("HH:mm:ss");
                _eventsStatus.Text = count == 0
                    ? L10n.T("No hay eventos nuevos (última lectura: {0}).", time)
                    : L10n.T("{0} evento(s) nuevo(s) (última lectura: {1}).", count, time);
                AddEvents(found);
                _reading = false;
                UpdateButtons();
            };
            if (manual)
            {
                RunAction(L10n.T("Consultando eventos..."), work, done);
                if (!ActionRunning && _reading)
                {
                    // No se pudo empezar (otra operacion se adelanto).
                    _reading = false;
                    _eventsStatus.Text = previous;
                    UpdateButtons();
                }
            }
            else
            {
                RunInBackground(work, done);
            }
        }

        private async void RunInBackground(Func<Task> work, Action done)
        {
            try
            {
                await work();
            }
            catch (Exception ex)
            {
                AppLog.Error("Auditoría: no se pudieron leer los eventos: " + ex.Message);
            }
            if (IsDisposed) return;
            try { done(); }
            catch (Exception ex)
            {
                _reading = false;
                UpdateButtons();
                AppLog.Error("Auditoría: al mostrar los eventos: " + ex.Message);
            }
        }

        /// <summary>
        /// Recuadro de un tipo de acceso (icono, nombre e interruptor). Pulsar en
        /// cualquier parte del recuadro cambia el interruptor.
        /// </summary>
        private sealed class OptionTile : CardPanel
        {
            private readonly Label _icon;
            private readonly Label _caption;

            public ToggleSwitch Toggle { get; private set; }

            public OptionTile(string glyph, string text)
            {
                CornerRadius = 10;
                BackColor = Theme.Surface;
                Cursor = Cursors.Hand;
                _icon = new Label();
                _icon.Font = Theme.Icon(13f);
                _icon.Text = glyph;
                _icon.AutoSize = false;
                _icon.TextAlign = ContentAlignment.MiddleCenter;
                _caption = new Label();
                _caption.Text = text;
                _caption.Font = Theme.Ui(9f, FontStyle.Bold);
                _caption.ForeColor = Theme.TextPrimary;
                _caption.AutoSize = false;
                _caption.AutoEllipsis = true;
                _caption.TextAlign = ContentAlignment.MiddleLeft;
                Toggle = new ToggleSwitch();
                // Activadas por defecto, como las casillas del dialogo.
                Toggle.Checked = true;
                Toggle.CheckedChanged += delegate { ApplyColors(); };
                Controls.Add(_icon);
                Controls.Add(_caption);
                Controls.Add(Toggle);
                _icon.Click += delegate { Toggle.Toggle(); };
                _caption.Click += delegate { Toggle.Toggle(); };
                _icon.Cursor = Cursors.Hand;
                _caption.Cursor = Cursors.Hand;
                ApplyColors();
            }

            protected override void OnClick(EventArgs e)
            {
                Toggle.Toggle();
                base.OnClick(e);
            }

            protected override void OnEnabledChanged(EventArgs e)
            {
                base.OnEnabledChanged(e);
                ApplyColors();
            }

            private static int Px(int value)
            {
                return (int)Math.Round(value * Theme.DpiScale);
            }

            private void ApplyColors()
            {
                bool on = Toggle.Checked;
                Color fill = on ? Theme.AccentSoft : Theme.Background;
                FillColor = fill;
                BorderColor = on ? Theme.AccentBorder : Theme.Border;
                _icon.BackColor = fill;
                _caption.BackColor = fill;
                Toggle.BackColor = fill;
                _icon.ForeColor = !Enabled ? Theme.TextMuted : (on ? Theme.Accent : Theme.TextSecondary);
                _caption.ForeColor = Enabled ? Theme.TextPrimary : Theme.TextMuted;
                Invalidate(true);
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int w = ClientSize.Width;
                int h = ClientSize.Height;
                int toggleWidth = Px(40);
                int toggleHeight = Px(22);
                int toggleLeft = w - Px(12) - toggleWidth;
                Toggle.SetBounds(toggleLeft, (h - toggleHeight) / 2, toggleWidth, toggleHeight);
                _icon.SetBounds(Px(12), 0, Px(26), h);
                _caption.SetBounds(Px(44), 0, Math.Max(1, toggleLeft - Px(52)), h);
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
