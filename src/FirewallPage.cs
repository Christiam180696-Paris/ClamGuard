using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>Lo que se consulta del cortafuegos para mostrarlo en la pagina.</summary>
    public sealed class FirewallSnapshot
    {
        /// <summary>Texto de Firewall.GetStatus (una linea por perfil o «Error: ...»).</summary>
        public string Status = string.Empty;
        public List<FirewallRule> Rules = new List<FirewallRule>();
        /// <summary>Error al leer las reglas (vacio si no lo hubo).</summary>
        public string Error = string.Empty;
        public bool Elevated;

        /// <summary>Consulta el estado y las reglas (tarda unos segundos: PowerShell).</summary>
        public static FirewallSnapshot Query()
        {
            FirewallSnapshot snapshot = new FirewallSnapshot();
            snapshot.Elevated = Firewall.IsElevated;
            snapshot.Status = Firewall.GetStatus() ?? string.Empty;
            string error;
            snapshot.Rules = Firewall.ListRules(out error) ?? new List<FirewallRule>();
            snapshot.Error = error ?? string.Empty;
            return snapshot;
        }
    }

    /// <summary>Estado de un perfil del cortafuegos (Domain, Private o Public).</summary>
    public sealed class FirewallProfileState
    {
        public string Name = string.Empty;
        public bool Enabled;
        public string Inbound = string.Empty;
        public string Outbound = string.Empty;
    }

    /// <summary>
    /// Pagina Cortafuegos: estado de los perfiles, modo de funcionamiento, reglas
    /// de programas y de puertos y la lista de reglas activas. Sustituye al
    /// antiguo dialogo del cortafuegos con la misma logica y los mismos avisos.
    /// </summary>
    public sealed class FirewallPage : PageBase
    {
        private const int MaxColumnWidth = 920;
        private const int CardGap = 16;
        private const string Caption = "Cortafuegos";

        private readonly Func<FirewallSnapshot> _loader;
        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly CardPanel _notice;
        private readonly Label _noticeText;
        private readonly List<Control> _column = new List<Control>();
        private readonly Dictionary<string, SectionCard> _cardsByKey = new Dictionary<string, SectionCard>();
        private readonly List<RoundedButton> _actionButtons = new List<RoundedButton>();
        private bool _layingOut;
        private bool _noticeShown;

        // Modo
        private readonly List<FirewallModeTile> _tiles = new List<FirewallModeTile>();
        private RoundedButton _applyMode;
        private RoundedButton _resetDefaults;
        private string _currentMode = string.Empty;
        private bool _modeChosenByUser;

        // Programas
        private StyledListView _lstPrograms;
        private Label _programsCount;
        private RoundedButton _addProgram;
        private RoundedButton _removeProgram;

        // Puertos
        private StyledListView _lstPorts;
        private readonly List<RoundedButton> _filterButtons = new List<RoundedButton>();
        private string _portFilter = "all";
        private RoundedButton _closePort;
        private RoundedButton _editPort;
        private RoundedButton _openPort;
        private RoundedButton _savePort;
        private Label _portFormTitle;
        private Label _portLabel;
        private TextBox _txtPort;
        private ComboBox _cboProtocol;
        private Label _commonLabel;
        private ComboBox _cboCommon;
        private Label _portDescription;
        private string _editingRuleName = string.Empty;

        // Reglas activas
        private SectionCard _rulesCard;
        private StyledListView _lstRules;

        private RoundedButton _refresh;
        private List<FirewallRule> _rules = new List<FirewallRule>();
        private bool _refreshing;
        private bool _refreshPending;
        private bool _loaded;
        private bool _queryFailed;
        private bool _rulesUnreadable;
        private bool _elevated;

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show). Tambien para
        /// pruebas: se sustituye para no abrir ventanas modales.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        public FirewallPage() : this(null)
        {
        }

        /// <summary>Con <paramref name="loader"/> se sustituye la consulta real (pruebas).</summary>
        public FirewallPage(Func<FirewallSnapshot> loader)
        {
            _loader = loader ?? FirewallSnapshot.Query;
            Ask = DefaultAsk;
            Title = "Cortafuegos";
            Subtitle = L10n.T("Consultando el cortafuegos…");
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.AutoScrollMargin = new Size(0, CardGap);
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphShield, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "Cortafuegos de Windows";
            _refresh = NewButton("Actualizar", ButtonStyle.Secondary, 110);
            _refresh.Click += delegate { RefreshStatus(); };
            _summary.Actions.Controls.Add(_refresh);
            AddToColumn(_summary);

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
            noticeIcon.Name = "icon";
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
            AddToColumn(_notice);

            AddCard("modo", BuildModeCard());
            AddCard("programas", BuildProgramsCard());
            AddCard("puertos", BuildPortsCard());
            _rulesCard = BuildRulesCard();
            AddCard("reglas", _rulesCard);

            ShowLoadingState();
            ResumeLayout(true);
            UpdateButtons();
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas y para la ventana principal
        // ------------------------------------------------------------------

        public SummaryCard Summary { get { return _summary; } }
        public StyledListView ProgramsList { get { return _lstPrograms; } }
        public StyledListView PortsList { get { return _lstPorts; } }
        public StyledListView RulesList { get { return _lstRules; } }
        public RoundedButton RefreshButton { get { return _refresh; } }
        public RoundedButton ApplyModeButton { get { return _applyMode; } }
        public RoundedButton ResetDefaultsButton { get { return _resetDefaults; } }
        public RoundedButton AddProgramButton { get { return _addProgram; } }
        public RoundedButton RemoveProgramButton { get { return _removeProgram; } }
        public RoundedButton OpenPortButton { get { return _openPort; } }
        public RoundedButton ClosePortButton { get { return _closePort; } }
        public RoundedButton EditPortButton { get { return _editPort; } }
        public RoundedButton SavePortButton { get { return _savePort; } }
        public TextBox PortBox { get { return _txtPort; } }
        public ComboBox ProtocolBox { get { return _cboProtocol; } }
        public string EditingRuleName { get { return _editingRuleName; } }
        public bool IsLoading { get { return _refreshing; } }

        /// <summary>El aviso «Hay una operación en curso» esta a la vista.</summary>
        public bool BusyNoticeShown { get { return AppBusy && _noticeShown; } }

        /// <summary>Modo aplicado ahora: active, blockall, allowall, custom o vacio si no se sabe.</summary>
        public string CurrentMode { get { return _currentMode; } }

        /// <summary>Modo elegido en la tarjeta Modo (active, blockall o allowall).</summary>
        public string SelectedMode
        {
            get
            {
                foreach (FirewallModeTile tile in _tiles) if (tile.Selected) return tile.Mode;
                return "active";
            }
            set { SelectMode(value, true); }
        }

        /// <summary>Filtro de la lista de puertos: all, allow o block.</summary>
        public string PortFilter
        {
            get { return _portFilter; }
            set
            {
                string filter = value == "allow" || value == "block" ? value : "all";
                _portFilter = filter;
                for (int i = 0; i < _filterButtons.Count; i++)
                {
                    bool active = _filterButtons[i].Name == filter;
                    _filterButtons[i].Style = active ? ButtonStyle.Primary : ButtonStyle.Secondary;
                    _filterButtons[i].Invalidate();
                }
                PopulatePorts();
            }
        }

        public override bool HostScrolls { get { return false; } }

        /// <summary>Se consulta al mostrarse (la primera vez y al volver).</summary>
        public override void OnPageShown()
        {
            base.OnPageShown();
            if (!ActionRunning) RefreshStatus();
        }

        public override void SetAppBusy(bool busy)
        {
            base.SetAppBusy(busy);
            UpdateButtons();
            if (_noticeShown != busy)
            {
                _noticeShown = busy;
                _notice.Visible = busy;
                _scroll.PerformLayout();
            }
        }

        /// <summary>Desplaza la pagina hasta una tarjeta: resumen (arriba), modo, programas, puertos o reglas.</summary>
        public void ShowCard(string key)
        {
            if (key == "resumen")
            {
                _scroll.AutoScrollPosition = Point.Empty;
                return;
            }
            SectionCard card;
            if (key == null || !_cardsByKey.TryGetValue(key, out card)) return;
            _scroll.PerformLayout();
            int target = card.Top - _scroll.AutoScrollPosition.Y - Px(CardGap);
            _scroll.AutoScrollPosition = new Point(0, Math.Max(0, target));
        }

        // ------------------------------------------------------------------
        // Construccion
        // ------------------------------------------------------------------

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private void AddToColumn(Control control)
        {
            control.Dock = DockStyle.None;
            control.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _column.Add(control);
            _scroll.Controls.Add(control);
        }

        private void AddCard(string key, SectionCard card)
        {
            card.AutoSize = false;
            _cardsByKey[key] = card;
            AddToColumn(card);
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

        private RoundedButton NewAction(string text, ButtonStyle style, int minWidth)
        {
            RoundedButton button = NewButton(text, style, minWidth);
            _actionButtons.Add(button);
            return button;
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

        private static StyledListView NewList(params object[] columns)
        {
            StyledListView list = new StyledListView();
            list.MultiSelect = false;
            for (int i = 0; i + 1 < columns.Length; i += 2)
                list.Columns.Add((string)columns[i], Px((int)columns[i + 1]));
            return list;
        }

        private SectionCard BuildModeCard()
        {
            SectionCard card = new SectionCard("Modo", "Selecciona el modo de funcionamiento del cortafuegos.");
            LayoutRow row = new LayoutRow(ArrangeMode);

            AddTile(row, "active", "Normal", "Bloquea las conexiones entrantes y permite las salientes.",
                "Recomendado", Theme.SuccessSoft, Theme.Success, Theme.SuccessBorder);
            AddTile(row, "blockall", "Bloquear todo",
                "Bloquea entrada y salida: solo pasan los programas y puertos que añadas como excepción.",
                string.Empty, Theme.Surface, Theme.TextSecondary, Theme.Border);
            AddTile(row, "allowall", "Permitir todo",
                "Deja pasar todo el tráfico. Úsalo solo para diagnosticar un problema.",
                "No recomendado", Theme.DangerSoft, Theme.Danger, Theme.DangerBorder);
            _tiles[0].Selected = true;

            _applyMode = NewAction("Aplicar modo", ButtonStyle.Primary, 130);
            _applyMode.Click += ApplyMode_Click;
            _resetDefaults = NewAction("Restaurar por defecto", ButtonStyle.Secondary, 150);
            _resetDefaults.Click += ResetDefaults_Click;
            row.Controls.Add(_applyMode);
            row.Controls.Add(_resetDefaults);
            row.Ready = true;
            card.AddRow(row);
            return card;
        }

        private void AddTile(Control row, string mode, string title, string description, string badge,
            Color badgeFill, Color badgeText, Color badgeBorder)
        {
            FirewallModeTile tile = new FirewallModeTile();
            tile.Mode = mode;
            tile.Text = title;
            tile.Description = L10n.T(description);
            tile.Badge = string.IsNullOrEmpty(badge) ? string.Empty : L10n.T(badge);
            tile.BadgeFill = badgeFill;
            tile.BadgeText = badgeText;
            tile.BadgeBorder = badgeBorder;
            tile.CurrentText = L10n.T("Modo actual");
            tile.Click += delegate { SelectMode(tile.Mode, true); };
            tile.MoveRequested += delegate(object sender, int step)
            {
                int index = _tiles.IndexOf(tile) + step;
                if (index < 0 || index >= _tiles.Count) return;
                SelectMode(_tiles[index].Mode, true);
                _tiles[index].Focus();
            };
            tile.TextChanged += delegate { row.PerformLayout(); };
            _tiles.Add(tile);
            row.Controls.Add(tile);
        }

        private void SelectMode(string mode, bool byUser)
        {
            bool found = false;
            foreach (FirewallModeTile tile in _tiles) if (tile.Mode == mode) found = true;
            if (!found) return;
            foreach (FirewallModeTile tile in _tiles) tile.Selected = tile.Mode == mode;
            if (byUser) _modeChosenByUser = true;
        }

        private int ArrangeMode(int width, bool apply)
        {
            int pad = Px(20);
            int gap = Px(12);
            int inner = Math.Max(Px(120), width - pad * 2);
            bool threeColumns = inner >= Px(600);
            int tileWidth = threeColumns ? (inner - gap * 2) / 3 : inner;
            int tileHeight = 0;
            foreach (FirewallModeTile tile in _tiles) tileHeight = Math.Max(tileHeight, tile.HeightFor(tileWidth));

            int y = Px(2);
            for (int i = 0; i < _tiles.Count; i++)
            {
                int x = threeColumns ? pad + i * (tileWidth + gap) : pad;
                int top = threeColumns ? y : y + i * (tileHeight + gap);
                if (apply) _tiles[i].SetBounds(x, top, tileWidth, tileHeight);
            }
            y += threeColumns ? tileHeight : _tiles.Count * tileHeight + (_tiles.Count - 1) * gap;
            y += Px(16);

            FitButton(_applyMode);
            FitButton(_resetDefaults);
            if (apply)
            {
                _applyMode.Location = new Point(pad, y);
                _resetDefaults.Location = new Point(_applyMode.Right + Px(8), y);
            }
            return y + _applyMode.Height + Px(20);
        }

        private SectionCard BuildProgramsCard()
        {
            SectionCard card = new SectionCard("Programas",
                "Programas a los que ClamGuard o Windows permiten recibir conexiones (reglas de entrada con programa).");
            LayoutRow row = new LayoutRow(ArrangePrograms);
            _programsCount = NewLabel(string.Empty, 9f, FontStyle.Regular, Theme.TextSecondary);
            _addProgram = NewAction("Añadir programa", ButtonStyle.Primary, 140);
            _addProgram.Click += AddProgram_Click;
            _removeProgram = NewAction("Quitar seleccionado", ButtonStyle.Secondary, 150);
            _removeProgram.Click += RemoveProgram_Click;
            _lstPrograms = NewList("Regla", 260, "Programa", 480);
            _lstPrograms.SelectedIndexChanged += delegate { UpdateButtons(); };
            row.Controls.Add(_programsCount);
            row.Controls.Add(_addProgram);
            row.Controls.Add(_removeProgram);
            row.Controls.Add(_lstPrograms);
            row.Ready = true;
            card.AddRow(row);
            return card;
        }

        private static void FillColumns(ListView list, int width, params int[] percents)
        {
            // Se reserva la barra de desplazamiento solo si las filas no caben.
            bool scrolls = (list.Items.Count + 1) * Px(32) > list.Height;
            int available = Math.Max(Px(100), width - (scrolls ? SystemInformation.VerticalScrollBarWidth : 0) - Px(2));
            int used = 0;
            for (int i = 0; i < list.Columns.Count && i < percents.Length; i++)
            {
                int w = i == list.Columns.Count - 1 ? available - used : available * percents[i] / 100;
                w = Math.Max(Px(50), w);
                if (list.Columns[i].Width != w) list.Columns[i].Width = w;
                used += w;
            }
        }

        private int ArrangePrograms(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_addProgram);
            FitButton(_removeProgram);
            int buttonsWidth = _addProgram.Width + Px(8) + _removeProgram.Width;
            int y = Px(2);
            int lineHeight = _addProgram.Height;
            if (apply)
            {
                _removeProgram.Location = new Point(pad + inner - _removeProgram.Width, y);
                _addProgram.Location = new Point(_removeProgram.Left - Px(8) - _addProgram.Width, y);
                _programsCount.SetBounds(pad, y, Math.Max(0, inner - buttonsWidth - Px(12)), lineHeight);
            }
            y += lineHeight + Px(10);
            int listHeight = Px(200);
            if (apply)
            {
                _lstPrograms.SetBounds(pad, y, inner, listHeight);
                FillColumns(_lstPrograms, inner, 34, 66);
            }
            return y + listHeight + Px(20);
        }

        private SectionCard BuildPortsCard()
        {
            SectionCard card = new SectionCard("Puertos",
                "Puertos de entrada con una regla activa. Abre un puerto para que otros equipos puedan conectarse a un servicio de este equipo.");
            LayoutRow row = new LayoutRow(ArrangePorts);

            string[][] filters = new string[][]
            {
                new string[] { "all", "Todos" },
                new string[] { "allow", "Abiertos" },
                new string[] { "block", "Cerrados" }
            };
            foreach (string[] filter in filters)
            {
                RoundedButton button = NewButton(filter[1], ButtonStyle.Secondary, 80);
                // Tag guarda el ancho minimo; la clave del filtro va en Name.
                button.Tag = 80;
                button.Name = filter[0];
                string key = filter[0];
                button.Click += delegate { PortFilter = key; };
                _filterButtons.Add(button);
                row.Controls.Add(button);
            }

            _editPort = NewAction("Editar seleccionado", ButtonStyle.Secondary, 150);
            _editPort.Click += EditPort_Click;
            _closePort = NewAction("Cerrar seleccionado", ButtonStyle.Danger, 150);
            _closePort.Click += RemovePort_Click;
            row.Controls.Add(_editPort);
            row.Controls.Add(_closePort);

            _lstPorts = NewList("Regla", 300, "Protocolo", 100, "Puerto", 100, "Acción", 120);
            _lstPorts.SelectedIndexChanged += delegate { UpdateButtons(); };
            _lstPorts.DoubleClick += delegate { if (_editPort.Enabled) EditPort_Click(_lstPorts, EventArgs.Empty); };
            row.Controls.Add(_lstPorts);

            _portFormTitle = NewLabel("Abrir un puerto", 9.5f, FontStyle.Bold, Theme.TextPrimary);
            _portLabel = NewLabel("Puerto:", 9f, FontStyle.Regular, Theme.TextPrimary);
            _portLabel.AutoEllipsis = false;
            _txtPort = new TextBox();
            _txtPort.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _txtPort.Width = 90;
            _cboProtocol = new WheelSafeComboBox();
            _cboProtocol.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboProtocol.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _cboProtocol.Items.AddRange(new object[] { "TCP", "UDP" });
            _cboProtocol.SelectedIndex = 0;
            _cboProtocol.Width = 80;
            _commonLabel = NewLabel("Puertos comunes:", 9f, FontStyle.Regular, Theme.TextPrimary);
            _commonLabel.AutoEllipsis = false;
            _cboCommon = new WheelSafeComboBox();
            _cboCommon.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboCommon.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _cboCommon.Items.AddRange(new object[] {
                "Elegir un puerto…", "21 - FTP", "22 - SSH", "23 - Telnet", "25 - SMTP", "53 - DNS",
                "80 - HTTP", "110 - POP3", "143 - IMAP", "443 - HTTPS", "445 - SMB",
                "3306 - MySQL", "3389 - RDP", "5432 - PostgreSQL", "8080 - HTTP alt"
            });
            _cboCommon.Width = 170;
            // Sin nada elegido la lista se ve gris: empieza en «Elegir un puerto…».
            _cboCommon.SelectedIndex = 0;
            _cboCommon.SelectedIndexChanged += delegate
            {
                if (_cboCommon.SelectedIndex <= 0) return;
                string[] parts = _cboCommon.SelectedItem.ToString().Split(new string[] { " - " }, StringSplitOptions.None);
                int p;
                if (parts.Length > 0 && int.TryParse(parts[0].Trim(), out p)) _txtPort.Text = p.ToString();
            };
            _portDescription = NewLabel("Descripción: -", 8.75f, FontStyle.Regular, Theme.TextSecondary);
            _txtPort.TextChanged += delegate { UpdatePortDescription(); };

            _openPort = NewAction("Abrir puerto", ButtonStyle.Primary, 120);
            _openPort.Click += AddPort_Click;
            _savePort = NewAction("Guardar cambios", ButtonStyle.Secondary, 130);
            _savePort.Click += SavePort_Click;

            row.Controls.Add(_portFormTitle);
            row.Controls.Add(_portLabel);
            row.Controls.Add(_txtPort);
            row.Controls.Add(_cboProtocol);
            row.Controls.Add(_commonLabel);
            row.Controls.Add(_cboCommon);
            row.Controls.Add(_portDescription);
            row.Controls.Add(_openPort);
            row.Controls.Add(_savePort);
            row.Ready = true;
            card.AddRow(row);
            PortFilter = "all";
            return card;
        }

        private static int LabelWidth(Label label)
        {
            return TextRenderer.MeasureText(label.Text, label.Font).Width + Px(4);
        }

        /// <summary>
        /// Coloca controles en lineas (pasan a la siguiente si no caben), centrados
        /// en vertical en su linea. Devuelve la altura ocupada.
        /// </summary>
        private static int Flow(Control[] items, int[] widths, int left, int top, int width, int gap, bool apply)
        {
            int x = 0;
            int y = top;
            int line = 0;
            int start = 0;
            for (int i = 0; i <= items.Length; i++)
            {
                bool wrap = i == items.Length || (x > 0 && x + widths[i] > width);
                if (wrap)
                {
                    if (apply)
                    {
                        int cx = left;
                        for (int j = start; j < i; j++)
                        {
                            int h = items[j] is Label ? Math.Max(items[j].Height, line) : items[j].Height;
                            items[j].SetBounds(cx, y + (line - h) / 2, widths[j], h);
                            cx += widths[j] + gap;
                        }
                    }
                    if (i == items.Length) break;
                    y += line + gap;
                    x = 0;
                    line = 0;
                    start = i;
                }
                x += widths[i] + gap;
                int itemHeight = items[i] is Label ? Px(20) : items[i].Height;
                line = Math.Max(line, itemHeight);
            }
            return y + line - top;
        }

        private int ArrangePorts(int width, bool apply)
        {
            int pad = Px(20);
            int gap = Px(8);
            int inner = Math.Max(Px(120), width - pad * 2);
            int y = Px(2);

            // Filtro a la izquierda; acciones sobre la seleccion a la derecha (o debajo).
            int filterWidth = 0;
            foreach (RoundedButton b in _filterButtons) { FitButton(b); filterWidth += b.Width + Px(4); }
            FitButton(_editPort);
            FitButton(_closePort);
            int actionsWidth = _editPort.Width + gap + _closePort.Width;
            int lineHeight = _editPort.Height;
            if (apply)
            {
                int fx = pad;
                foreach (RoundedButton b in _filterButtons) { b.Location = new Point(fx, y); fx += b.Width + Px(4); }
            }
            bool actionsBelow = filterWidth + Px(16) + actionsWidth > inner;
            int actionsTop = actionsBelow ? y + lineHeight + gap : y;
            if (apply)
            {
                _closePort.Location = new Point(pad + inner - _closePort.Width, actionsTop);
                _editPort.Location = new Point(_closePort.Left - gap - _editPort.Width, actionsTop);
            }
            y = actionsTop + lineHeight + Px(10);

            int listHeight = Px(190);
            if (apply)
            {
                _lstPorts.SetBounds(pad, y, inner, listHeight);
                FillColumns(_lstPorts, inner, 46, 16, 16, 22);
            }
            y += listHeight + Px(18);

            // Formulario para abrir o editar un puerto, separado por una linea.
            if (apply) _formSeparator = y;
            y += Px(16);
            int titleHeight = Px(22);
            if (apply) _portFormTitle.SetBounds(pad, y, inner, titleHeight);
            y += titleHeight + Px(8);

            _txtPort.Width = Px(90);
            _cboProtocol.Width = Px(80);
            _cboCommon.Width = Px(180);
            Control[] fields = new Control[] { _portLabel, _txtPort, _cboProtocol, _commonLabel, _cboCommon };
            int[] widths = new int[] { LabelWidth(_portLabel), _txtPort.Width, _cboProtocol.Width, LabelWidth(_commonLabel), _cboCommon.Width };
            y += Flow(fields, widths, pad, y, inner, gap, apply) + Px(8);

            int descHeight = Px(20);
            if (apply) _portDescription.SetBounds(pad, y, inner, descHeight);
            y += descHeight + Px(10);

            FitButton(_openPort);
            FitButton(_savePort);
            if (apply)
            {
                _openPort.Location = new Point(pad, y);
                _savePort.Location = new Point(_openPort.Right + gap, y);
            }
            return y + _openPort.Height + Px(20);
        }

        private int _formSeparator = -1;

        private SectionCard BuildRulesCard()
        {
            SectionCard card = new SectionCard("Reglas activas", " ");
            LayoutRow row = new LayoutRow(ArrangeRules);
            _lstRules = NewList("Regla", 360, "Dirección", 100, "Acción", 100, "Puerto", 140);
            row.Controls.Add(_lstRules);
            row.Ready = true;
            card.AddRow(row);
            return card;
        }

        private int ArrangeRules(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            int listHeight = Px(260);
            if (apply)
            {
                _lstRules.SetBounds(pad, Px(2), inner, listHeight);
                FillColumns(_lstRules, inner, 52, 15, 15, 18);
            }
            return Px(2) + listHeight + Px(20);
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        /// <summary>
        /// Lee las lineas «Nombre: activo=X, entrada=Y, salida=Z» de
        /// Firewall.GetStatus. Un error o un texto sin perfiles da una lista vacia.
        /// </summary>
        public static List<FirewallProfileState> ParseProfiles(string status)
        {
            List<FirewallProfileState> profiles = new List<FirewallProfileState>();
            if (string.IsNullOrEmpty(status)) return profiles;
            Regex line = new Regex(@"^\s*(\w+):\s*activo=(\w+),\s*entrada=(\w+),\s*salida=(\w+)\s*$");
            foreach (string raw in status.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                Match m = line.Match(raw);
                if (!m.Success) continue;
                FirewallProfileState profile = new FirewallProfileState();
                profile.Name = m.Groups[1].Value;
                profile.Enabled = !string.Equals(m.Groups[2].Value, "False", StringComparison.OrdinalIgnoreCase);
                profile.Inbound = m.Groups[3].Value;
                profile.Outbound = m.Groups[4].Value;
                profiles.Add(profile);
            }
            return profiles;
        }

        // Sin configurar, Windows bloquea la entrada y permite la salida.
        private static bool Blocks(string action, bool inbound)
        {
            if (string.Equals(action, "Block", StringComparison.OrdinalIgnoreCase)) return true;
            if (string.Equals(action, "Allow", StringComparison.OrdinalIgnoreCase)) return false;
            return inbound;
        }

        /// <summary>
        /// Modo que corresponde a las acciones predeterminadas de los perfiles:
        /// active (entrada bloqueada, salida permitida), blockall, allowall o custom.
        /// </summary>
        public static string DetectMode(List<FirewallProfileState> profiles)
        {
            if (profiles == null || profiles.Count == 0) return string.Empty;
            string mode = null;
            foreach (FirewallProfileState p in profiles)
            {
                bool inBlock = Blocks(p.Inbound, true);
                bool outBlock = Blocks(p.Outbound, false);
                string m = inBlock && !outBlock ? "active" : inBlock && outBlock ? "blockall" : !inBlock && !outBlock ? "allowall" : "custom";
                if (mode == null) mode = m;
                else if (mode != m) return "custom";
            }
            return mode ?? string.Empty;
        }

        private static string ModeName(string mode)
        {
            switch (mode)
            {
                case "active": return L10n.T("Normal");
                case "blockall": return L10n.T("Bloquear todo");
                case "allowall": return L10n.T("Permitir todo");
                case "custom": return L10n.T("Personalizado");
                default: return L10n.T("Desconocido");
            }
        }

        private static string ProfileName(string name)
        {
            switch ((name ?? string.Empty).ToLowerInvariant())
            {
                case "domain": return L10n.T("Dominio");
                case "private": return L10n.T("Privado");
                case "public": return L10n.T("Público");
                default: return name;
            }
        }

        private void ShowLoadingState()
        {
            Subtitle = L10n.T("Consultando el cortafuegos…");
            _summary.Pill.SetState(L10n.T("Consultando…"), Theme.Background, Theme.TextSecondary, Theme.BorderStrong);
            if (!_loaded)
            {
                _summary.Detail = L10n.T("Leyendo el estado de los perfiles y las reglas del cortafuegos de Windows.");
                string loading = L10n.T("Consultando el cortafuegos…");
                _lstPrograms.EmptyText = loading;
                _lstPorts.EmptyText = loading;
                _lstRules.EmptyText = loading;
            }
            _refresh.Enabled = false;
        }

        /// <summary>
        /// Consulta el estado y las reglas en segundo plano (PowerShell tarda unos
        /// segundos) y actualiza la pagina al terminar.
        /// </summary>
        public async void RefreshStatus()
        {
            if (IsDisposed) return;
            if (_refreshing)
            {
                // Se pidio otra vez mientras se consultaba (por ejemplo, tras aplicar
                // un cambio): se repite al terminar para no mostrar datos viejos.
                _refreshPending = true;
                return;
            }
            _refreshing = true;
            _refreshPending = false;
            ShowLoadingState();
            FirewallSnapshot snapshot = null;
            Func<FirewallSnapshot> loader = _loader;
            try
            {
                snapshot = await Task.Run(delegate { return loader(); });
            }
            catch (Exception ex)
            {
                snapshot = new FirewallSnapshot();
                snapshot.Elevated = Firewall.IsElevated;
                snapshot.Status = "Error: " + ex.Message;
                snapshot.Error = ex.Message;
            }
            _refreshing = false;
            if (IsDisposed) return;
            ApplySnapshot(snapshot);
            if (_refreshPending)
            {
                _refreshPending = false;
                RefreshStatus();
            }
        }

        /// <summary>Muestra lo consultado (tambien para pruebas, sin PowerShell).</summary>
        public void ApplySnapshot(FirewallSnapshot snapshot)
        {
            if (snapshot == null) snapshot = new FirewallSnapshot();
            _loaded = true;
            _refresh.Enabled = !_refreshing;
            _rules = snapshot.Rules ?? new List<FirewallRule>();

            List<FirewallProfileState> profiles = ParseProfiles(snapshot.Status);
            string statusError = (snapshot.Status ?? string.Empty).StartsWith("Error:", StringComparison.Ordinal)
                ? snapshot.Status.Substring(6).Trim() : string.Empty;
            string error = statusError.Length > 0 ? statusError : (snapshot.Error ?? string.Empty);
            _queryFailed = profiles.Count == 0;
            _currentMode = DetectMode(profiles);
            if (!_modeChosenByUser && (_currentMode == "active" || _currentMode == "blockall" || _currentMode == "allowall"))
                SelectMode(_currentMode, false);
            foreach (FirewallModeTile tile in _tiles) tile.IsCurrent = tile.Mode == _currentMode;

            _elevated = snapshot.Elevated;
            _rulesUnreadable = _queryFailed || !string.IsNullOrEmpty(error);
            UpdateSummary(profiles, snapshot.Elevated, error);
            PopulatePrograms(error);
            PopulatePorts();
            PopulateRules(error);
            UpdateButtons();
        }

        private void UpdateSummary(List<FirewallProfileState> profiles, bool elevated, string error)
        {
            string adminNote = elevated ? string.Empty :
                "\n" + L10n.T("Sin permisos de administrador: puedes consultar el cortafuegos, pero no cambiarlo.");
            if (_queryFailed)
            {
                _summary.Pill.SetState(L10n.T("No disponible"), Theme.WarningSoft, Theme.Warning, Theme.WarningBorder);
                _summary.Badge.BadgeColor = Theme.WarningSoft;
                _summary.Badge.GlyphColor = Theme.Warning;
                _summary.Badge.Glyph = Theme.GlyphWarning;
                _summary.Detail = L10n.T("No se pudo consultar el cortafuegos: ") +
                    (string.IsNullOrEmpty(error) ? L10n.T("sin respuesta de Windows.") : error) + adminNote;
                Subtitle = L10n.T("Estado: no se pudo consultar") +
                    (elevated ? L10n.T(" (Administrador)") : L10n.T(" (Sin permisos de administrador)"));
                return;
            }

            int enabled = 0;
            List<string> parts = new List<string>();
            foreach (FirewallProfileState p in profiles)
            {
                if (p.Enabled) enabled++;
                parts.Add(ProfileName(p.Name) + " " + (p.Enabled ? L10n.T("activo") : L10n.T("desactivado")));
            }
            bool allOn = enabled == profiles.Count;
            bool risky = _currentMode == "allowall" || _currentMode == "custom";
            if (enabled == 0)
            {
                _summary.Pill.SetState(L10n.T("Desactivado"), Theme.DangerSoft, Theme.Danger, Theme.DangerBorder);
                _summary.Badge.BadgeColor = Theme.DangerSoft;
                _summary.Badge.GlyphColor = Theme.Danger;
                _summary.Badge.Glyph = Theme.GlyphWarning;
            }
            else if (!allOn)
            {
                _summary.Pill.SetState(L10n.T("Parcial"), Theme.WarningSoft, Theme.Warning, Theme.WarningBorder);
                _summary.Badge.BadgeColor = Theme.WarningSoft;
                _summary.Badge.GlyphColor = Theme.Warning;
                _summary.Badge.Glyph = Theme.GlyphShield;
            }
            else
            {
                _summary.Pill.SetState(L10n.T("Activo"), Theme.SuccessSoft, Theme.Success, Theme.SuccessBorder);
                _summary.Badge.BadgeColor = risky ? Theme.WarningSoft : Theme.SuccessSoft;
                _summary.Badge.GlyphColor = risky ? Theme.Warning : Theme.Success;
                _summary.Badge.Glyph = Theme.GlyphShield;
            }

            string modeLine = L10n.T("Modo actual: ") + ModeName(_currentMode);
            if (_currentMode == "active") modeLine += " · " + L10n.T("entradas bloqueadas, salidas permitidas.");
            else if (_currentMode == "blockall") modeLine += " · " + L10n.T("entradas y salidas bloqueadas salvo excepciones.");
            else if (_currentMode == "allowall") modeLine += " · " + L10n.T("todo el tráfico permitido (no recomendado).");
            else if (_currentMode == "custom") modeLine += " · " + L10n.T("los perfiles tienen configuraciones distintas.");
            _summary.Detail = modeLine + "\n" + L10n.T("Perfiles: ") + string.Join(" · ", parts.ToArray()) + adminNote;

            int ports = 0;
            foreach (FirewallRule r in _rules) if (r.HasLocalPort && r.IsInbound && r.Enabled) ports++;
            Subtitle = L10n.T("Estado: consultado. Puertos listados: ") + ports +
                (elevated ? L10n.T(" (Administrador)") : L10n.T(" (Sin permisos de administrador)"));
        }

        private void PopulatePrograms(string error)
        {
            _lstPrograms.BeginUpdate();
            try
            {
                _lstPrograms.Items.Clear();
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (FirewallRule r in _rules)
                {
                    if (!r.HasProgram || !r.IsInbound) continue;
                    if (!seen.Add(r.DisplayName + "\n" + r.Program)) continue;
                    ListViewItem item = new ListViewItem(r.DisplayName);
                    item.SubItems.Add(r.Program);
                    item.Tag = r.DisplayName;
                    _lstPrograms.Items.Add(item);
                }
            }
            finally
            {
                _lstPrograms.EndUpdate();
            }
            if (_lstPrograms.Parent != null) _lstPrograms.Parent.PerformLayout();
            bool unreadable = _queryFailed || !string.IsNullOrEmpty(error);
            _lstPrograms.EmptyText = unreadable ? UnreadableText() : L10n.T("No hay programas con regla de entrada.");
            int n = _lstPrograms.Items.Count;
            _programsCount.Text = unreadable ? string.Empty :
                n == 1 ? L10n.T("1 programa con regla") : n + L10n.T(" programas con regla");
        }

        /// <summary>Texto de las listas cuando no se pudieron leer las reglas.</summary>
        private string UnreadableText()
        {
            string text = L10n.T("No se pudo leer la lista de reglas.");
            if (!_elevated) text += "\n" + L10n.T("Ejecuta ClamGuard como administrador para ver las reglas.");
            return text;
        }

        private sealed class PortEntry
        {
            public string Name;
            public string Protocol;
            public string Port;
        }

        private void PopulatePorts()
        {
            if (_lstPorts == null) return;
            _lstPorts.BeginUpdate();
            try
            {
                _lstPorts.Items.Clear();
                HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (FirewallRule r in _rules)
                {
                    if (!r.HasLocalPort || !r.IsInbound || !r.Enabled) continue;
                    if (_portFilter == "allow" && !r.IsAllow) continue;
                    if (_portFilter == "block" && r.IsAllow) continue;
                    if (!seen.Add(r.DisplayName + "\n" + r.Protocol + "\n" + r.LocalPort)) continue;
                    ListViewItem item = new ListViewItem(r.DisplayName);
                    item.SubItems.Add(r.Protocol);
                    item.SubItems.Add(r.LocalPort);
                    ListViewItem.ListViewSubItem action = item.SubItems.Add(r.IsAllow ? L10n.T("Permitir") : L10n.T("Bloquear"));
                    item.UseItemStyleForSubItems = false;
                    action.ForeColor = r.IsAllow ? Theme.Success : Theme.Danger;
                    PortEntry entry = new PortEntry();
                    entry.Name = r.DisplayName;
                    entry.Protocol = r.Protocol;
                    entry.Port = r.LocalPort;
                    item.Tag = entry;
                    _lstPorts.Items.Add(item);
                }
            }
            finally
            {
                _lstPorts.EndUpdate();
            }
            if (_lstPorts.Parent != null) _lstPorts.Parent.PerformLayout();
            if (!_loaded) return;
            _lstPorts.EmptyText = _rulesUnreadable ? UnreadableText() : L10n.T("No hay puertos con este filtro.");
            UpdateButtons();
        }

        private void PopulateRules(string error)
        {
            int enabled = 0;
            _lstRules.BeginUpdate();
            try
            {
                _lstRules.Items.Clear();
                foreach (FirewallRule r in _rules)
                {
                    if (!r.Enabled) continue;
                    enabled++;
                    ListViewItem item = new ListViewItem(r.DisplayName);
                    item.SubItems.Add(r.IsInbound ? L10n.T("Entrada") : L10n.T("Salida"));
                    ListViewItem.ListViewSubItem action = item.SubItems.Add(r.IsAllow ? L10n.T("Permitir") : L10n.T("Bloquear"));
                    item.SubItems.Add(r.HasLocalPort ? r.Protocol + "/" + r.LocalPort : string.Empty);
                    item.UseItemStyleForSubItems = false;
                    action.ForeColor = r.IsAllow ? Theme.Success : Theme.Danger;
                    _lstRules.Items.Add(item);
                }
            }
            finally
            {
                _lstRules.EndUpdate();
            }
            if (_lstRules.Parent != null) _lstRules.Parent.PerformLayout();
            _lstRules.EmptyText = _rulesUnreadable ? UnreadableText() : L10n.T("No hay reglas activas.");
            string description = _rules.Count + L10n.T(" reglas en total, ") + enabled + L10n.T(" activas.");
            if (!string.IsNullOrEmpty(error)) description += "\n" + L10n.T("Error: ") + error;
            _rulesCard.Description = description;
        }

        private void UpdatePortDescription()
        {
            int p;
            if (int.TryParse(_txtPort.Text, out p))
            {
                string desc = PortDescription(p);
                _portDescription.Text = L10n.T("Descripción: ") + L10n.T(string.IsNullOrEmpty(desc) ? "Puerto personalizado" : desc);
            }
            else
            {
                _portDescription.Text = L10n.T("Descripción: -");
            }
        }

        private void UpdateButtons()
        {
            if (_applyMode == null) return;
            bool free = !AppBusy;
            _applyMode.Enabled = free;
            _resetDefaults.Enabled = free;
            _addProgram.Enabled = free;
            _removeProgram.Enabled = free && SelectedItem(_lstPrograms) != null;
            _openPort.Enabled = free;
            _savePort.Enabled = free;
            bool portSelected = SelectedItem(_lstPorts) != null;
            _editPort.Enabled = free && portSelected;
            _closePort.Enabled = free && portSelected;
        }

        // ------------------------------------------------------------------
        // Acciones (la misma logica que el antiguo dialogo)
        // ------------------------------------------------------------------

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            IWin32Window owner = FindForm();
            // Las preguntas Si/No proponen «No» por defecto.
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

        private bool CanAct { get { return !ActionRunning && !AppBusy; } }

        private void ShowError(bool ok, string error)
        {
            if (!ok) AskUser(string.IsNullOrEmpty(error) ? "Error" : error, Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }

        private void ApplyMode_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            if (!Firewall.IsElevated)
            {
                AskUser("Se necesitan permisos de administrador para cambiar el cortafuegos. Ejecuta ClamGuard como administrador.",
                    Caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            string mode = SelectedMode;
            if (mode == "allowall")
            {
                DialogResult confirm = AskUser(
                    "El modo «Permitir todo» deja pasar TODAS las conexiones entrantes: cualquier programa " +
                    "del equipo quedará accesible desde la red (incluidas redes Wi-Fi públicas).\n\n" +
                    "Úsalo solo para diagnosticar un problema y vuelve al modo Normal al terminar.\n\n¿Continuar?",
                    Caption, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (confirm != DialogResult.Yes) return;
            }
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Aplicando el modo del cortafuegos..."), delegate
            {
                return Task.Run(delegate { ok = Firewall.SetMode(mode, out error); });
            }, delegate
            {
                if (ok)
                {
                    if (mode == "blockall")
                        AskUser("Modo bloquear todo aplicado. Se deshabilitaron las reglas existentes. Agrega programas/puertos para permitir trafico.",
                            Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    else
                        AskUser("Modo aplicado correctamente.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    _modeChosenByUser = false;
                }
                else
                {
                    ShowError(false, error);
                }
                RefreshStatus();
            });
        }

        private void ResetDefaults_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            if (AskUser("Se restaurará la configuración predeterminada del cortafuegos. ¿Continuar?",
                Caption, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Restaurando el cortafuegos..."), delegate
            {
                return Task.Run(delegate { ok = FirewallState.ResetToDefaults(out error); });
            }, delegate
            {
                if (ok)
                {
                    AskUser("Configuración restaurada.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    _modeChosenByUser = false;
                }
                else
                {
                    ShowError(false, error);
                }
                RefreshStatus();
            });
        }

        private void AddProgram_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            string path;
            using (OpenFileDialog dlg = new OpenFileDialog())
            {
                dlg.Filter = L10n.T("Ejecutables (*.exe)|*.exe|Todos (*.*)|*.*");
                if (dlg.ShowDialog(FindForm()) != DialogResult.OK) return;
                path = dlg.FileName;
            }
            string name = "CG-" + Path.GetFileNameWithoutExtension(path);
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Añadiendo la regla del programa..."), delegate
            {
                return Task.Run(delegate { ok = Firewall.AddProgram(name, path, true, out error); });
            }, delegate
            {
                ShowError(ok, error);
                RefreshStatus();
            });
        }

        private void RemoveProgram_Click(object sender, EventArgs e)
        {
            ListViewItem selected = SelectedItem(_lstPrograms);
            if (!CanAct || selected == null) return;
            string name = selected.Tag as string ?? selected.Text;
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Quitando la regla del cortafuegos..."), delegate
            {
                return Task.Run(delegate { ok = Firewall.RemoveProgram(name, out error); });
            }, delegate
            {
                ShowError(ok, error);
                RefreshStatus();
            });
        }

        private PortEntry SelectedPort
        {
            get
            {
                ListViewItem selected = SelectedItem(_lstPorts);
                return selected == null ? null : selected.Tag as PortEntry;
            }
        }

        /// <summary>Elemento seleccionado (tambien sin identificador de ventana creado).</summary>
        private static ListViewItem SelectedItem(ListView list)
        {
            foreach (ListViewItem item in list.Items) if (item.Selected) return item;
            return null;
        }

        private void EditPort_Click(object sender, EventArgs e)
        {
            PortEntry entry = SelectedPort;
            if (entry == null) return;
            _editingRuleName = entry.Name;
            _txtPort.Text = entry.Port;
            int proto = _cboProtocol.Items.IndexOf((entry.Protocol ?? string.Empty).ToUpperInvariant());
            if (proto >= 0) _cboProtocol.SelectedIndex = proto;
            _portFormTitle.Text = L10n.T("Editar la regla: ") + entry.Name;
        }

        private void EndEditing()
        {
            _editingRuleName = string.Empty;
            _portFormTitle.Text = "Abrir un puerto";
        }

        private bool ReadPort(out int port)
        {
            if (!int.TryParse(_txtPort.Text.Trim(), out port))
            {
                AskUser("Puerto inválido.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }
            return true;
        }

        private void AddPort_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            int port;
            if (!ReadPort(out port)) return;
            string proto = _cboProtocol.SelectedItem == null ? "TCP" : _cboProtocol.SelectedItem.ToString();
            string name = "CG-Port-" + port + "-" + proto;
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Abriendo el puerto..."), delegate
            {
                return Task.Run(delegate { ok = Firewall.AddPort(name, port, proto, true, out error); });
            }, delegate
            {
                ShowError(ok, error);
                RefreshStatus();
            });
        }

        private void SavePort_Click(object sender, EventArgs e)
        {
            if (!CanAct) return;
            int port;
            if (!ReadPort(out port)) return;
            string proto = _cboProtocol.SelectedItem == null ? "TCP" : _cboProtocol.SelectedItem.ToString();
            string editing = _editingRuleName;
            string name = string.IsNullOrEmpty(editing) ? "CG-Port-" + port + "-" + proto : editing;
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Guardando la regla del puerto..."), delegate
            {
                return Task.Run(delegate
                {
                    string removeError;
                    if (!string.IsNullOrEmpty(editing)) Firewall.RemovePort(editing, out removeError);
                    ok = Firewall.AddPort(name, port, proto, true, out error);
                });
            }, delegate
            {
                if (ok) EndEditing();
                ShowError(ok, error);
                RefreshStatus();
            });
        }

        private void RemovePort_Click(object sender, EventArgs e)
        {
            PortEntry entry = SelectedPort;
            if (!CanAct || entry == null) return;
            string name = entry.Name;
            bool ok = false;
            string error = string.Empty;
            RunAction(L10n.T("Cerrando el puerto..."), delegate
            {
                return Task.Run(delegate { ok = Firewall.RemovePort(name, out error); });
            }, delegate
            {
                if (ok && name == _editingRuleName) EndEditing();
                ShowError(ok, error);
                RefreshStatus();
            });
        }

        private static string PortDescription(int port)
        {
            switch (port)
            {
                case 20: return "FTP (datos)";
                case 21: return "FTP (control)";
                case 22: return "SSH";
                case 23: return "Telnet";
                case 25: return "SMTP (correo salida)";
                case 53: return "DNS";
                case 67:
                case 68: return "DHCP";
                case 80: return "HTTP (web)";
                case 110: return "POP3 (correo)";
                case 143: return "IMAP (correo)";
                case 443: return "HTTPS (web segura)";
                case 445: return "SMB (recursos compartidos)";
                case 3306: return "MySQL";
                case 3389: return "RDP (escritorio remoto)";
                case 5432: return "PostgreSQL";
                case 5900: return "VNC";
                case 8080: return "HTTP alternativo";
                default: return string.Empty;
            }
        }

        // ------------------------------------------------------------------
        // Distribucion
        // ------------------------------------------------------------------

        private void LayoutColumn()
        {
            if (_layingOut) return;
            _layingOut = true;
            try
            {
                int available = Math.Max(1, _scroll.ClientSize.Width);
                int width = Math.Min(Px(MaxColumnWidth), available);
                int x = Math.Max(0, (available - width) / 2);
                int y = _scroll.AutoScrollPosition.Y;
                for (int i = 0; i < _column.Count; i++)
                {
                    Control control = _column[i];
                    if (control == _notice && !_noticeShown) continue;
                    int height = control == _notice ? Px(44) : control.Height;
                    if (control.Left != x || control.Top != y || control.Width != width || control.Height != height)
                        control.SetBounds(x, y, width, height);
                    control.PerformLayout();
                    y += control.Height + Px(control == _notice ? 12 : CardGap);
                }
            }
            finally
            {
                _layingOut = false;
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
                // Transparente: la tarjeta pinta su fondo y su borde redondeado
                // tambien bajo la ultima fila (con fondo opaco se borraba el borde inferior).
                SetStyle(ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor |
                    ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
                BackColor = Color.Transparent;
                Height = 100;
            }

            /// <summary>Hasta que la fila tiene todos sus controles no se coloca nada.</summary>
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

            protected override void OnPaint(PaintEventArgs e)
            {
                base.OnPaint(e);
                FirewallPage page = null;
                for (Control p = Parent; p != null && page == null; p = p.Parent) page = p as FirewallPage;
                if (page == null || page._formSeparator < 0 || !Contains(page._portFormTitle)) return;
                int pad = Px(20);
                using (Pen pen = new Pen(Theme.Border))
                    e.Graphics.DrawLine(pen, pad, page._formSeparator, Width - pad, page._formSeparator);
            }
        }
    }

    /// <summary>
    /// Opcion de modo del cortafuegos: tarjeta seleccionable con titulo,
    /// descripcion, una etiqueta (Recomendado / No recomendado) y la marca del
    /// modo aplicado ahora.
    /// </summary>
    public sealed class FirewallModeTile : Control
    {
        private bool _selected;
        private bool _current;
        private bool _hover;
        private string _description = string.Empty;
        private string _badge = string.Empty;
        private string _currentText = string.Empty;
        private readonly Font _titleFont;
        private readonly Font _descFont;
        private readonly Font _badgeFont;
        private readonly Font _iconFont;

        /// <summary>Flechas: pide pasar a la opcion anterior (-1) o siguiente (+1).</summary>
        public event Action<object, int> MoveRequested;

        public FirewallModeTile()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            TabStop = true;
            Cursor = Cursors.Hand;
            BackColor = Theme.Surface;
            _titleFont = Theme.Ui(10.5f, FontStyle.Bold);
            _descFont = Theme.Ui(8.75f, FontStyle.Regular);
            _badgeFont = Theme.Ui(8f, FontStyle.Bold);
            _iconFont = Theme.Icon(8f);
            BadgeFill = Theme.Surface;
            BadgeText = Theme.TextSecondary;
            BadgeBorder = Theme.Border;
            Size = new Size(240, 120);
        }

        public string Mode { get; set; }

        public string Description
        {
            get { return _description; }
            set { _description = value ?? string.Empty; Invalidate(); }
        }

        /// <summary>Etiqueta de la opcion (vacia si no tiene).</summary>
        public string Badge
        {
            get { return _badge; }
            set { _badge = value ?? string.Empty; Invalidate(); }
        }

        public Color BadgeFill { get; set; }
        public Color BadgeText { get; set; }
        public Color BadgeBorder { get; set; }

        /// <summary>Texto de la marca del modo aplicado («Modo actual»).</summary>
        public string CurrentText
        {
            get { return _currentText; }
            set { _currentText = value ?? string.Empty; Invalidate(); }
        }

        public bool Selected
        {
            get { return _selected; }
            set { if (_selected == value) return; _selected = value; Invalidate(); }
        }

        public bool IsCurrent
        {
            get { return _current; }
            set { if (_current == value) return; _current = value; Invalidate(); }
        }

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _titleFont.Dispose();
                _descFont.Dispose();
                _badgeFont.Dispose();
                _iconFont.Dispose();
            }
            base.Dispose(disposing);
        }

        private int TextLeft { get { return Px(14) + Px(18) + Px(10); } }

        private int TextWidth(int width)
        {
            return Math.Max(Px(40), width - TextLeft - Px(14));
        }

        private int MeasureDescription(int width)
        {
            if (_description.Length == 0) return 0;
            return TextRenderer.MeasureText(_description, _descFont, new Size(TextWidth(width), int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
        }

        private int TitleHeight
        {
            get { return TextRenderer.MeasureText("Ag", _titleFont).Height; }
        }

        /// <summary>Altura necesaria para un ancho dado.</summary>
        public int HeightFor(int width)
        {
            return Px(14) + TitleHeight + Px(4) + MeasureDescription(width) + Px(12) + Px(22) + Px(14);
        }

        protected override bool IsInputKey(Keys keyData)
        {
            Keys key = keyData & Keys.KeyCode;
            if (key == Keys.Left || key == Keys.Right || key == Keys.Up || key == Keys.Down) return true;
            return base.IsInputKey(keyData);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            if (e.KeyCode == Keys.Space || e.KeyCode == Keys.Enter)
            {
                OnClick(EventArgs.Empty);
                e.Handled = true;
                return;
            }
            int step = e.KeyCode == Keys.Left || e.KeyCode == Keys.Up ? -1 :
                e.KeyCode == Keys.Right || e.KeyCode == Keys.Down ? 1 : 0;
            if (step == 0) return;
            Action<object, int> handler = MoveRequested;
            if (handler != null) handler(this, step);
            e.Handled = true;
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (CanFocus) Focus();
        }

        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; Invalidate(); }
        protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e); Invalidate(); }
        protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e); Invalidate(); }
        protected override void OnEnabledChanged(EventArgs e) { base.OnEnabledChanged(e); Invalidate(); }
        protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            // Siempre sobre la superficie de la tarjeta (la fila que la contiene es transparente).
            g.Clear(BackColor);

            Rectangle rect = new Rectangle(1, 1, Width - 3, Height - 3);
            if (rect.Width <= 0 || rect.Height <= 0) return;
            Color fill = _selected ? Theme.AccentSoft : (_hover ? Theme.Background : Theme.Surface);
            Color border = _selected ? Theme.Accent : (_hover ? Theme.BorderStrong : Theme.Border);
            using (GraphicsPath path = Theme.RoundedRect(rect, Px(10)))
            {
                using (SolidBrush brush = new SolidBrush(fill)) g.FillPath(brush, path);
                using (Pen pen = new Pen(border, _selected ? Px(2) : 1)) g.DrawPath(pen, path);
            }
            if (Focused && ShowFocusCues)
            {
                Rectangle focus = Rectangle.Inflate(rect, -Px(4), -Px(4));
                using (GraphicsPath path = Theme.RoundedRect(focus, Px(7)))
                using (Pen pen = new Pen(Theme.AccentBorder, 1))
                {
                    pen.DashStyle = DashStyle.Dot;
                    g.DrawPath(pen, path);
                }
            }

            // Circulo de opcion.
            int pad = Px(14);
            int radio = Px(18);
            int titleHeight = TitleHeight;
            Rectangle circle = new Rectangle(pad, pad + (titleHeight - radio) / 2, radio, radio);
            using (SolidBrush brush = new SolidBrush(Theme.Surface)) g.FillEllipse(brush, circle);
            using (Pen pen = new Pen(_selected ? Theme.Accent : Theme.BorderStrong, Px(2))) g.DrawEllipse(pen, circle);
            if (_selected)
            {
                Rectangle dot = Rectangle.Inflate(circle, -Px(5), -Px(5));
                using (SolidBrush brush = new SolidBrush(Theme.Accent)) g.FillEllipse(brush, dot);
            }

            Color textColor = Enabled ? Theme.TextPrimary : Theme.TextMuted;
            int textLeft = TextLeft;
            int textWidth = TextWidth(Width);
            TextRenderer.DrawText(g, Text, _titleFont, new Rectangle(textLeft, pad, textWidth, titleHeight), textColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            int descTop = pad + titleHeight + Px(4);
            int descHeight = MeasureDescription(Width);
            TextRenderer.DrawText(g, _description, _descFont, new Rectangle(textLeft, descTop, textWidth, descHeight),
                Enabled ? Theme.TextSecondary : Theme.TextMuted, TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix);

            // Linea inferior: etiqueta a la izquierda y «Modo actual» a la derecha.
            int lineHeight = Px(22);
            int lineTop = Height - pad - lineHeight;
            int right = Width - pad;
            if (_current && _currentText.Length > 0)
            {
                Size textSize = TextRenderer.MeasureText(_currentText, _badgeFont);
                int iconWidth = Px(16);
                int x = right - textSize.Width;
                TextRenderer.DrawText(g, _currentText, _badgeFont, new Rectangle(x, lineTop, textSize.Width, lineHeight),
                    Theme.Success, TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
                TextRenderer.DrawText(g, Theme.GlyphCheck, _iconFont, new Rectangle(x - iconWidth, lineTop, iconWidth, lineHeight),
                    Theme.Success, TextFormatFlags.VerticalCenter | TextFormatFlags.HorizontalCenter | TextFormatFlags.SingleLine);
                right = x - iconWidth - Px(8);
            }
            if (_badge.Length > 0)
            {
                int badgeWidth = Math.Min(Math.Max(0, right - textLeft), TextRenderer.MeasureText(_badge, _badgeFont).Width + Px(18));
                if (badgeWidth > Px(30))
                {
                    Rectangle pill = new Rectangle(textLeft, lineTop, badgeWidth, lineHeight - 1);
                    using (GraphicsPath path = Theme.RoundedRect(pill, pill.Height / 2))
                    {
                        using (SolidBrush brush = new SolidBrush(BadgeFill)) g.FillPath(brush, path);
                        using (Pen pen = new Pen(BadgeBorder)) g.DrawPath(pen, path);
                    }
                    TextRenderer.DrawText(g, _badge, _badgeFont, pill, BadgeText,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                        TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                }
            }
        }
    }
}
