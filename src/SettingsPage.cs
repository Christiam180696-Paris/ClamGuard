using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    public enum SettingsSection
    {
        General,
        Folders,
        Advanced,
        Dns,
        Maintenance,
        Updates
    }

    /// <summary>Acciones que la pagina Ajustes pide a la ventana principal (cualquiera puede ser null).</summary>
    public sealed class SettingsPageActions
    {
        public Action Saved { get; set; }
        public Action CheckUpdates { get; set; }
        public Action RequestUninstall { get; set; }
        /// <summary>Abrir la pagina Cuarentena.</summary>
        public Action OpenQuarantine { get; set; }
    }

    /// <summary>
    /// Pagina Ajustes: los mismos ajustes que el antiguo dialogo de configuracion,
    /// en tarjetas, con una barra inferior fija para guardar o descartar cambios.
    /// </summary>
    public sealed class SettingsPage : PageBase
    {
        private const int MaxColumnWidth = 860;
        private const int CardGap = 16;

        private AppSettings _settings;
        private string _engineDir;
        private readonly SettingsPageActions _actions;
        private readonly Panel _scroll;
        private readonly Panel _saveBar;
        private readonly Label _busyLabel;
        private readonly RoundedButton _save;
        private readonly RoundedButton _discard;
        private readonly List<SectionCard> _cards = new List<SectionCard>();
        private readonly Dictionary<SettingsSection, SectionCard> _sections = new Dictionary<SettingsSection, SectionCard>();
        private string _snapshot;
        private bool _loading;
        private bool _layingOut;
        private int _engineQuery;

        // General
        private TextBox _txtClamDir;
        private Label _lblEngineInfo;
        private ToggleSwitch _tglOnAccess;
        private ToggleSwitch _tglProcessStart;
        private ToggleSwitch _tglDns;
        private ComboBox _cboDnsProvider;
        private TextBox _txtDnsV4;
        private TextBox _txtDnsV6;
        private Label _lblDnsError;
        private Label _lblDnsStatus;
        private Label _lblDnsNoteEncryption;
        private Label _lblDnsNoteAdGuard;
        private Label _lblDnsNoteVpn;
        private BlockRow _dnsCustomRow;
        // Valor del interruptor DNS al leer los ajustes (para saber si el usuario lo tocó).
        private bool _loadedDnsEnabled;
        private BlockRow _dnsInfoRow;
        private bool _dnsCustomShown;
        private ToggleSwitch _tglRemovable;
        private WheelSafeNumericUpDown _numMaxFile;
        private ComboBox _cboAction;
        private WheelSafeNumericUpDown _numInterval;
        private WheelSafeNumericUpDown _numPort;
        private ComboBox _cboLanguage;
        private ToggleSwitch _tglContextMenu;

        // Carpetas
        private ListBox _lstMonitor;
        private ListBox _lstQuick;

        // Proteccion avanzada
        private ToggleSwitch _tglPua;
        private ToggleSwitch _tglAntiRansomware;
        private ToggleSwitch _tglSchedule;
        private ComboBox _cboScheduleDay;
        private WheelSafeNumericUpDown _numScheduleHour;
        private ListBox _lstExcluded;
        private TextBox _txtExtensions;
        private TextBox _txtSignatureUrls;
        private ListBox _lstCustomSignatures;
        private WheelSafeNumericUpDown _numThreads;
        private ToggleSwitch _tglAllProfiles;
        private ToggleSwitch _tglExtendedPaths;
        private ToggleSwitch _tglLowPrivilege;
        private WheelSafeNumericUpDown _numQuarantineDays;
        private WheelSafeNumericUpDown _numQuarantineMB;

        // Mantenimiento y actualizaciones
        private Label _lblServiceState;
        private RoundedButton _fullUninstall;
        private RoundedButton _checkUpdates;
        private RoundedButton _importSignatures;
        private RoundedButton _removeSignatures;
        private RoundedButton _allowList;
        private RoundedButton _openQuarantine;
        private SectionCard _maintenanceCard;
        private SectionCard _updatesCard;
        private string _updatesDescription;
        // Botones que lanzan acciones: se deshabilitan mientras la aplicacion esta ocupada.
        private readonly List<RoundedButton> _actionButtons = new List<RoundedButton>();

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show). Tambien para
        /// pruebas: se sustituye para no abrir ventanas modales.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        public SettingsPage(AppSettings settings, SettingsPageActions actions)
        {
            if (settings == null) throw new ArgumentNullException("settings");
            _settings = settings;
            _actions = actions ?? new SettingsPageActions();
            Ask = DefaultAsk;
            Title = "Ajustes";
            Subtitle = "Los cambios se guardan en " + AppPaths.DataDir;
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.AutoScrollMargin = new Size(0, CardGap);
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };

            _saveBar = new Panel();
            _saveBar.Dock = DockStyle.Bottom;
            _saveBar.Height = 64;
            _saveBar.BackColor = Theme.Surface;
            _saveBar.Visible = false;
            _saveBar.Paint += delegate(object sender, PaintEventArgs e)
            {
                using (Pen pen = new Pen(Theme.Border)) e.Graphics.DrawLine(pen, 0, 0, _saveBar.Width, 0);
            };

            _busyLabel = new Label();
            _busyLabel.Text = "Hay una operación en curso";
            _busyLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            _busyLabel.ForeColor = Theme.TextSecondary;
            _busyLabel.BackColor = Theme.Surface;
            _busyLabel.AutoSize = false;
            _busyLabel.AutoEllipsis = true;
            _busyLabel.TextAlign = ContentAlignment.MiddleRight;
            _busyLabel.Visible = false;
            _saveBar.Controls.Add(_busyLabel);

            _save = new RoundedButton();
            _save.Text = "Guardar cambios";
            _save.Style = ButtonStyle.Primary;
            _save.BackColor = Theme.Surface;
            _save.Size = new Size(150, 36);
            _save.Click += delegate { TrySave(); };
            _saveBar.Controls.Add(_save);

            _discard = new RoundedButton();
            _discard.Text = "Descartar";
            _discard.Style = ButtonStyle.Secondary;
            _discard.BackColor = Theme.Surface;
            _discard.Size = new Size(120, 36);
            _discard.Click += delegate { Discard(); };
            _saveBar.Controls.Add(_discard);
            _saveBar.Layout += delegate { LayoutSaveBar(); };

            // El panel que se rellena va primero para que la barra se acople abajo.
            Controls.Add(_scroll);
            Controls.Add(_saveBar);

            AddCard(SettingsSection.General, BuildGeneralCard());
            AddCard(SettingsSection.Folders, BuildFoldersCard());
            AddCard(SettingsSection.Advanced, BuildAdvancedCard());
            AddCard(SettingsSection.Dns, BuildDnsCard());
            AddCard(SettingsSection.Maintenance, BuildMaintenanceCard());
            AddCard(SettingsSection.Updates, BuildUpdatesCard());

            LoadValues(_settings);
            UpdateEngineInfo();
            _snapshot = CaptureState();
            ResumeLayout(true);
            UpdateSaveBar();
        }

        // Tambien para pruebas
        public ToggleSwitch RemovableToggle { get { return _tglRemovable; } }

        // Tambien para pruebas
        public ToggleSwitch ExtendedPathsToggle { get { return _tglExtendedPaths; } }

        // Tambien para pruebas
        public ToggleSwitch OnAccessToggle { get { return _tglOnAccess; } }

        // Tambien para pruebas
        public ToggleSwitch ProcessStartToggle { get { return _tglProcessStart; } }

        // Tambien para pruebas
        public ToggleSwitch DnsToggle { get { return _tglDns; } }
        public ComboBox DnsProviderCombo { get { return _cboDnsProvider; } }
        public TextBox DnsV4Box { get { return _txtDnsV4; } }
        public TextBox DnsV6Box { get { return _txtDnsV6; } }
        public Label DnsErrorLabel { get { return _lblDnsError; } }
        public Label DnsStatusLabel { get { return _lblDnsStatus; } }
        public Label DnsEncryptionNote { get { return _lblDnsNoteEncryption; } }
        public bool DnsEncryptionNoteShown { get { return NoteStack.IsShown(_lblDnsNoteEncryption); } }
        public Label DnsAdGuardNote { get { return _lblDnsNoteAdGuard; } }
        public Label DnsVpnNote { get { return _lblDnsNoteVpn; } }
        public bool DnsCustomShown { get { return _dnsCustomShown; } }
        public bool DnsAdGuardNoteShown { get { return NoteStack.IsShown(_lblDnsNoteAdGuard); } }

        /// <summary>
        /// Estado por adaptador, si el DNS va cifrado y el último aviso del servicio (24 h);
        /// las pruebas los sustituyen.
        /// </summary>
        public static Func<DnsStatus> DnsStatusSource = DnsProtection.CurrentStatus;
        public static Func<bool> DnsEncryptionSupported = DefaultDnsEncryptionSupported;
        public static Func<string> DnsLastEventSource = DnsProtection.RecentEvent;

        // DoH está desactivado en 1.5.0 (DnsFeatures.DohEnabled): ningún Windows cifra el DNS.
        private static bool DefaultDnsEncryptionSupported()
        {
            if (!DnsFeatures.DohEnabled) return false;
            try { return RealNetworkConfig.WindowsBuild() >= 22000; }
            catch { return false; }
        }

        private static readonly string[] DnsProviderValues = new string[] { "cloudflare", "adguard", "custom" };
        public const string DnsCloudflareText = "Cloudflare: bloquea malware";
        public const string DnsAdGuardText = "AdGuard DNS: bloquea publicidad, rastreadores y malware";
        public const string DnsCustomText = "Personalizado (por ejemplo, tu Pi-hole)";
        public const string DnsNoEncryptionText = "En esta versión el DNS no va cifrado con ningún proveedor.";
        public const string DnsCustomNoteText = "El DNS personalizado no va cifrado.";
        public const string DnsAdGuardNoteText = "Bloquear publicidad puede romper alguna web; si pasa, vuelve a Cloudflare o desactívalo.";
        public const string DnsVpnNoteText = "No tiene efecto si el navegador usa su propio DNS seguro o con una VPN que fuerce el suyo.";
        public const string DnsPendingText = "Pendiente: el servicio residente lo aplicará en unos segundos.";
        public const string DnsIpv4ErrorText = "Escribe una o dos direcciones IPv4 válidas, por ejemplo 192.168.1.2.";
        public const string DnsIpv6ErrorText = "Las direcciones IPv6 no son válidas; déjalas vacías o escribe hasta dos.";

        /// <summary>
        /// Valida con el mismo analizador que el servicio (sin ceros a la izquierda, cuatro números).
        /// Devuelve el texto del error, o null si son válidas.
        /// </summary>
        public static string ValidateCustomDns(string v4, string v6)
        {
            StringBuilder sb = new StringBuilder();
            if (DnsProviders.Get(DnsProvider.Custom, v4, string.Empty) == null) sb.Append(DnsIpv4ErrorText);
            if (DnsProviders.Get(DnsProvider.Custom, "1.1.1.1", v6) == null)
            {
                if (sb.Length > 0) sb.Append('\n');
                sb.Append(DnsIpv6ErrorText);
            }
            return sb.Length == 0 ? null : sb.ToString();
        }

        private SectionCard BuildDnsCard()
        {
            SectionCard card = new SectionCard("Protección DNS",
                "Cambia el DNS de tus adaptadores de red para bloquear sitios peligrosos. El servicio residente lo aplica y lo mantiene. Puedes desactivarla en cualquier momento.");

            _tglDns = NewToggle();
            AddRow(card, new SettingRow("Activar la protección DNS", string.Empty, _tglDns));

            _cboDnsProvider = NewCombo(380, DnsCloudflareText, DnsAdGuardText, DnsCustomText);
            _cboDnsProvider.DropDownWidth = 380;
            _cboDnsProvider.SelectedIndexChanged += delegate { UpdateDnsVisibility(); };
            AddRow(card, new SettingRow("Servidor DNS", string.Empty, _cboDnsProvider));

            _txtDnsV4 = new TextBox();
            _txtDnsV4.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtDnsV4.TextChanged += OnValueChanged;
            _txtDnsV4.TextChanged += delegate { UpdateDnsError(false); };
            _txtDnsV6 = new TextBox();
            _txtDnsV6.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtDnsV6.TextChanged += OnValueChanged;
            _txtDnsV6.TextChanged += delegate { UpdateDnsError(false); };
            _lblDnsError = NewNote(Theme.Danger);
            _dnsCustomRow = new BlockRow("Direcciones del DNS personalizado",
                "IPv4 (una o dos, separadas por comas) e IPv6 (opcional).",
                new DnsCustomEditor(_txtDnsV4, _txtDnsV6, _lblDnsError, NewUnit("IPv4"), NewUnit("IPv6")));
            AddRow(card, _dnsCustomRow);

            _lblDnsStatus = NewNote(Theme.TextPrimary);
            _lblDnsNoteEncryption = NewNote(Theme.TextSecondary);
            _lblDnsNoteEncryption.Text = DnsNoEncryptionText;
            _lblDnsNoteAdGuard = NewNote(Theme.TextSecondary);
            _lblDnsNoteAdGuard.Text = DnsAdGuardNoteText;
            _lblDnsNoteVpn = NewNote(Theme.TextSecondary);
            _lblDnsNoteVpn.Text = DnsVpnNoteText;
            _dnsInfoRow = new BlockRow("Estado", string.Empty,
                new NoteStack(_lblDnsStatus, _lblDnsNoteEncryption, _lblDnsNoteAdGuard, _lblDnsNoteVpn));
            AddRow(card, _dnsInfoRow);
            return card;
        }

        private static Label NewNote(Color color)
        {
            Label label = new Label();
            label.AutoSize = false;
            label.Font = Theme.Ui(8.75f, FontStyle.Regular);
            label.ForeColor = color;
            label.BackColor = Theme.Surface;
            return label;
        }

        private string SelectedDnsProvider()
        {
            int i = _cboDnsProvider.SelectedIndex;
            return DnsProviderValues[i < 0 || i >= DnsProviderValues.Length ? 0 : i];
        }

        private void UpdateDnsVisibility()
        {
            if (_dnsCustomRow == null || _lblDnsNoteEncryption == null) return;
            _dnsCustomShown = _cboDnsProvider.SelectedIndex == 2;
            _dnsCustomRow.Visible = _dnsCustomShown;
            NoteStack.SetShown(_lblDnsNoteAdGuard, _cboDnsProvider.SelectedIndex == 1);
            // Una sola nota: sin DNS cifrado (1.5.0, cualquier Windows) sale con todos los
            // proveedores; con DNS cifrado, solo con Personalizado, que nunca lo va.
            bool encryption = DnsEncryptionSupported();
            string note = encryption ? DnsCustomNoteText : DnsNoEncryptionText;
            if (!string.Equals(_lblDnsNoteEncryption.Text, L10n.Tr(note), StringComparison.Ordinal))
                _lblDnsNoteEncryption.Text = L10n.Tr(note);
            NoteStack.SetShown(_lblDnsNoteEncryption, !encryption || _cboDnsProvider.SelectedIndex == 2);
            UpdateDnsError(false);
        }

        /// <summary>Muestra el error de las IP personalizadas. Devuelve true si son válidas (o no se usan).</summary>
        private bool UpdateDnsError(bool force)
        {
            if (_lblDnsError == null) return true;
            string error = null;
            if (_cboDnsProvider.SelectedIndex == 2) error = ValidateCustomDns(_txtDnsV4.Text, _txtDnsV6.Text);
            bool valid = error == null;
            // Al escribir no se avisa con los dos campos vacíos: solo al guardar.
            if (!force && error != null && _txtDnsV4.Text.Trim().Length == 0 && _txtDnsV6.Text.Trim().Length == 0) error = null;
            _lblDnsError.Text = error == null ? string.Empty : string.Join("\n", Array.ConvertAll(error.Split('\n'), delegate(string line) { return L10n.Tr(line); }));
            if (_lblDnsError.Parent != null) _lblDnsError.Parent.PerformLayout();
            return valid;
        }

        /// <summary>Línea de estado por adaptador (la lee del servicio; nunca lanza).</summary>
        private void RefreshDnsStatus()
        {
            if (_lblDnsStatus == null) return;
            StringBuilder sb = new StringBuilder();
            try
            {
                DnsStatus status = DnsStatusSource();
                if (status != null && status.Adapters != null)
                {
                    foreach (DnsAdapterStatus a in status.Adapters)
                    {
                        if (sb.Length > 0) sb.Append('\n');
                        sb.Append(a.Name).Append(": ").Append(L10n.Tr(a.Text));
                    }
                }
                if (_settings != null && !_settings.DnsProtectionEnabled)
                {
                    // El servicio la apagó (el DNS no responde en esta red, etc.): se dice por qué.
                    string ev = DnsLastEventSource == null ? null : DnsLastEventSource();
                    if (!string.IsNullOrEmpty(ev)) sb.Insert(0, L10n.Tr(ev) + "." + (sb.Length > 0 ? "\n" : string.Empty));
                }
                if (sb.Length == 0 && _settings != null && _settings.DnsProtectionEnabled) sb.Append(L10n.Tr(DnsPendingText));
            }
            catch { }
            string text = sb.ToString();
            if (!string.Equals(_lblDnsStatus.Text, text, StringComparison.Ordinal))
            {
                _lblDnsStatus.Text = text;
                if (_lblDnsStatus.Parent != null) _lblDnsStatus.Parent.PerformLayout();
            }
        }

        /// <summary>
        /// Relee lo que cambia el servicio (lo llama la ventana con Ajustes a la vista y al
        /// llegar un aviso DNS): sin cambios pendientes y con otros valores DNS en el disco
        /// (por ejemplo, el servicio apagó la opción), se releen los ajustes; si no, solo el
        /// estado por adaptador.
        /// </summary>
        public void RefreshDnsState()
        {
            try
            {
                if (_snapshot != null && !IsDirty)
                {
                    AppSettings disk = AppSettings.Load();
                    if (disk.DnsProtectionEnabled != _settings.DnsProtectionEnabled ||
                        !string.Equals(disk.DnsProvider ?? string.Empty, _settings.DnsProvider ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                    {
                        Discard();
                        return;
                    }
                }
                RefreshDnsStatus();
            }
            catch
            {
            }
        }

        /// <summary>El análisis al arrancar solo se puede cambiar con la protección al acceder activa.</summary>
        private void UpdateProcessStartEnabled()
        {
            if (_tglProcessStart != null && _tglOnAccess != null) _tglProcessStart.Enabled = _tglOnAccess.Checked;
        }

        // Tambien para pruebas
        public RoundedButton SaveButton { get { return _save; } }

        // Tambien para pruebas
        public TextBox ClamAvPathBox { get { return _txtClamDir; } }

        // Tambien para pruebas
        public RoundedButton FullUninstallButton { get { return _fullUninstall; } }

        // Tambien para pruebas
        public RoundedButton CheckUpdatesButton { get { return _checkUpdates; } }

        // Tambien para pruebas
        public RoundedButton ImportSignaturesButton { get { return _importSignatures; } }

        // Tambien para pruebas
        public RoundedButton RemoveSignaturesButton { get { return _removeSignatures; } }

        // Tambien para pruebas
        public RoundedButton AllowListButton { get { return _allowList; } }

        // Tambien para pruebas
        public RoundedButton OpenQuarantineButton { get { return _openQuarantine; } }

        // Tambien para pruebas
        public WheelSafeNumericUpDown MaxFileSizeBox { get { return _numMaxFile; } }

        // Tambien para pruebas
        public ComboBox ThreatActionBox { get { return _cboAction; } }

        // Tambien para pruebas
        public bool SaveBarShown { get { return _saveBar.Visible; } }

        // Tambien para pruebas
        public SectionCard MaintenanceCard { get { return _maintenanceCard; } }

        public override bool HostScrolls { get { return false; } }

        /// <summary>
        /// Sin cambios pendientes, al volver a la pagina se relee la configuracion
        /// de disco (y la informacion del motor si cambio la carpeta de ClamAV),
        /// para no mostrar valores antiguos.
        /// </summary>
        public override void OnPageShown()
        {
            base.OnPageShown();
            if (_snapshot == null || IsDirty) return;
            Discard();
            if (!string.Equals(_engineDir ?? string.Empty, AppPaths.FindClamAvDirectory(_txtClamDir.Text) ?? string.Empty,
                StringComparison.OrdinalIgnoreCase))
                UpdateEngineInfo();
        }

        public override bool IsDirty
        {
            get { return _snapshot != null && !string.Equals(_snapshot, CaptureState(), StringComparison.Ordinal); }
        }

        public override void SetAppBusy(bool busy)
        {
            base.SetAppBusy(busy);
            for (int i = 0; i < _actionButtons.Count; i++) _actionButtons[i].Enabled = !busy;
            UpdateBusyNotice();
            UpdateSaveBar();
        }

        /// <summary>
        /// Con una operacion en curso, las tarjetas con botones deshabilitados
        /// explican por que (aunque no haya cambios y no se vea la barra inferior).
        /// </summary>
        private void UpdateBusyNotice()
        {
            const string notice = "Hay una operación en curso: estas acciones se habilitarán cuando termine.";
            if (_maintenanceCard != null)
            {
                string text = AppBusy ? notice : string.Empty;
                if (_maintenanceCard.Description != text) _maintenanceCard.Description = text;
            }
            if (_updatesCard != null)
            {
                string text = AppBusy ? _updatesDescription + "\n" + notice : _updatesDescription;
                if (_updatesCard.Description != text) _updatesCard.Description = text;
            }
        }

        /// <summary>Desplaza el area de contenido hasta la tarjeta indicada.</summary>
        public void ShowSection(SettingsSection section)
        {
            SectionCard card;
            if (!_sections.TryGetValue(section, out card)) return;
            _scroll.PerformLayout();
            int target = card.Top - _scroll.AutoScrollPosition.Y;
            _scroll.AutoScrollPosition = new Point(0, Math.Max(0, target));
        }

        // ------------------------------------------------------------------
        // Construccion
        // ------------------------------------------------------------------

        private int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private void AddCard(SettingsSection section, SectionCard card)
        {
            card.Dock = DockStyle.None;
            card.AutoSize = false;
            card.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _cards.Add(card);
            _sections[section] = card;
            _scroll.Controls.Add(card);
        }

        private static void AddRow(SectionCard card, Control row)
        {
            BlockRow previous = card.Body.Controls.Count > 0
                ? card.Body.Controls[card.Body.Controls.Count - 1] as BlockRow
                : null;
            if (previous != null) previous.ShowSeparator = true;
            BlockRow added = row as BlockRow;
            if (added != null) added.ShowSeparator = false;
            card.AddRow(row);
        }

        private ToggleSwitch NewToggle()
        {
            ToggleSwitch toggle = new ToggleSwitch();
            toggle.CheckedChanged += OnValueChanged;
            return toggle;
        }

        private WheelSafeNumericUpDown NewNumber(int min, int max, int width)
        {
            WheelSafeNumericUpDown number = new WheelSafeNumericUpDown();
            number.Minimum = min;
            number.Maximum = max;
            number.Font = Theme.Ui(9f, FontStyle.Regular);
            number.Width = width;
            number.ValueChanged += OnValueChanged;
            // Lo escrito cuenta como cambio antes de confirmarlo (Intro o salir del campo).
            number.TextChanged += OnValueChanged;
            return number;
        }

        private ComboBox NewCombo(int width, params object[] items)
        {
            ComboBox combo = new WheelSafeComboBox();
            combo.DropDownStyle = ComboBoxStyle.DropDownList;
            combo.Font = Theme.Ui(9f, FontStyle.Regular);
            combo.Items.AddRange(items);
            combo.Width = width;
            combo.SelectedIndexChanged += OnValueChanged;
            return combo;
        }

        private static ListBox NewList(int height)
        {
            ListBox list = new ListBox();
            list.Font = Theme.Ui(8.75f, FontStyle.Regular);
            list.HorizontalScrollbar = true;
            list.IntegralHeight = false;
            list.Height = height;
            return list;
        }

        private static RoundedButton NewButton(string text, ButtonStyle style, int width)
        {
            RoundedButton button = new RoundedButton();
            button.Text = text;
            button.Style = style;
            button.BackColor = Theme.Surface;
            button.Size = new Size(width, 32);
            return button;
        }

        private static Label NewUnit(string text)
        {
            Label label = new Label();
            label.Text = text;
            label.Font = Theme.Ui(8.5f, FontStyle.Regular);
            label.ForeColor = Theme.TextSecondary;
            label.BackColor = Theme.Surface;
            label.AutoSize = true;
            return label;
        }

        private SectionCard BuildGeneralCard()
        {
            SectionCard card = new SectionCard("General",
                "El servicio residente aplica estos cambios automáticamente en unos segundos.\n" +
                "ClamGuard y Windows Defender protegen a la vez: ClamGuard nunca desactiva Defender.");

            _txtClamDir = new TextBox();
            _txtClamDir.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtClamDir.TextChanged += OnValueChanged;

            RoundedButton browse = NewButton("Examinar…", ButtonStyle.Secondary, 96);
            browse.Click += delegate
            {
                using (FolderBrowserDialog dialog = new FolderBrowserDialog())
                {
                    dialog.Description = "Carpeta de instalación de ClamAV";
                    dialog.ShowNewFolderButton = false;
                    if (Directory.Exists(_txtClamDir.Text)) dialog.SelectedPath = _txtClamDir.Text;
                    if (dialog.ShowDialog(FindForm()) == DialogResult.OK) _txtClamDir.Text = dialog.SelectedPath;
                }
            };

            RoundedButton detect = NewButton("Detectar", ButtonStyle.Ghost, 84);
            detect.Click += delegate
            {
                string found = AppPaths.FindClamAvDirectory(null);
                if (found == null)
                {
                    AskUser("No se encontró ClamAV en las ubicaciones habituales.",
                        "Detectar ClamAV", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else
                {
                    _txtClamDir.Text = found;
                }
            };

            _lblEngineInfo = new Label();
            _lblEngineInfo.Font = Theme.Ui(8.5f, FontStyle.Regular);
            _lblEngineInfo.ForeColor = Theme.TextMuted;
            _lblEngineInfo.BackColor = Theme.Surface;
            _lblEngineInfo.AutoSize = false;
            _lblEngineInfo.AutoEllipsis = true;
            _lblEngineInfo.Height = 20;

            AddRow(card, new BlockRow("Motor antivirus",
                "Carpeta donde está instalado ClamAV (clamscan.exe, clamd.exe y freshclam.exe).",
                new PathEditor(_txtClamDir, browse, detect, _lblEngineInfo)));

            _tglOnAccess = NewToggle();
            AddRow(card, new SettingRow("Analizar archivos nuevos o modificados en tiempo real",
                "Requiere el servicio residente.", _tglOnAccess));

            // Depende de la protección al acceder: sin ella se desactiva (conserva su valor).
            _tglProcessStart = NewToggle();
            AddRow(card, new SettingRow("Analizar los programas al arrancarlos",
                ProcessStartWatcher.SettingDescription, _tglProcessStart));
            _tglOnAccess.CheckedChanged += delegate { UpdateProcessStartEnabled(); };

            _tglRemovable = NewToggle();
            AddRow(card, new SettingRow("Analizar unidades extraíbles (USB) al conectarlas.", string.Empty, _tglRemovable));

            _numMaxFile = NewNumber(1, 4096, 80);
            AddRow(card, new SettingRow("No analizar archivos mayores de:", string.Empty,
                new InlineEditor(_numMaxFile, NewUnit("MB"))));

            _cboAction = NewCombo(260, "Poner en cuarentena (recomendado)", "Eliminar permanentemente");
            AddRow(card, new SettingRow("Cuando se detecte una amenaza:",
                "Elige cómo tratar los archivos detectados. La cuarentena permite restaurarlos si es un falso positivo.",
                _cboAction));

            _numInterval = NewNumber(1, 168, 70);
            AddRow(card, new SettingRow("Comprobar firmas cada:", string.Empty,
                new InlineEditor(_numInterval, NewUnit("horas"))));

            _numPort = NewNumber(1024, 65535, 90);
            AddRow(card, new SettingRow("Puerto local de clamd:", string.Empty, _numPort));

            // El nombre de cada idioma se escribe en ese idioma y no se traduce.
            _cboLanguage = NewCombo(140, "Español", "English");
            AddRow(card, new SettingRow("Idioma / Language:", string.Empty, _cboLanguage));

            _tglContextMenu = NewToggle();
            AddRow(card, new SettingRow(
                "Añadir «Analizar con ClamGuard» al menú contextual del Explorador (archivos, carpetas y unidades).",
                "Como ClamGuard necesita permisos de administrador, Windows pedirá confirmación (UAC) si la ventana no está abierta.",
                _tglContextMenu));
            return card;
        }

        private SectionCard BuildFoldersCard()
        {
            SectionCard card = new SectionCard("Carpetas",
                "Consejo: evita vigilar carpetas con millones de archivos temporales, como la caché de un navegador.");

            _lstMonitor = NewList(150);
            AddRow(card, new BlockRow("Protección residente: carpetas vigiladas",
                "Los archivos nuevos o modificados en estas carpetas se analizan en segundo plano.",
                FolderListEditor(_lstMonitor)));

            _lstQuick = NewList(130);
            AddRow(card, new BlockRow("Análisis rápido: carpetas habituales",
                "Rutas que se analizan al pulsar «Análisis rápido».",
                FolderListEditor(_lstQuick)));
            return card;
        }

        private ListEditor FolderListEditor(ListBox list)
        {
            RoundedButton add = NewButton("Agregar…", ButtonStyle.Secondary, 108);
            add.Click += delegate
            {
                using (FolderBrowserDialog dialog = new FolderBrowserDialog())
                {
                    dialog.Description = "Selecciona una carpeta";
                    dialog.ShowNewFolderButton = false;
                    if (dialog.ShowDialog(FindForm()) != DialogResult.OK) return;
                    string full;
                    try { full = Path.GetFullPath(dialog.SelectedPath).TrimEnd('\\'); }
                    catch { return; }
                    for (int i = 0; i < list.Items.Count; i++)
                    {
                        if (string.Equals(list.Items[i].ToString(), full, StringComparison.OrdinalIgnoreCase)) return;
                    }
                    list.Items.Add(full);
                    UpdateSaveBar();
                }
            };

            RoundedButton remove = NewButton("Quitar", ButtonStyle.Ghost, 108);
            remove.Click += delegate
            {
                if (list.SelectedIndex >= 0) list.Items.RemoveAt(list.SelectedIndex);
                UpdateSaveBar();
            };
            return new ListEditor(list, add, remove);
        }

        private SectionCard BuildAdvancedCard()
        {
            SectionCard card = new SectionCard("Protección avanzada", string.Empty);

            _tglPua = NewToggle();
            AddRow(card, new SettingRow(
                "Detectar aplicaciones potencialmente no deseadas (PUA: adware, toolbars, mineros…).",
                "Puede producir más falsos positivos. Las firmas y reglas YARA importadas se cargan junto a las oficiales.",
                _tglPua));

            _tglAntiRansomware = NewToggle();
            AddRow(card, new SettingRow(
                "Protección anti-ransomware (archivos trampa): corta el programa que intente cifrarlos.",
                string.Empty, _tglAntiRansomware));

            _tglSchedule = NewToggle();
            AddRow(card, new SettingRow(
                "Ejecutar un análisis rápido automáticamente (lo hace el servicio residente):",
                string.Empty, _tglSchedule));

            _cboScheduleDay = NewCombo(150, "Todos los días", "Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo");
            _numScheduleHour = NewNumber(0, 23, 56);
            Label at = NewUnit("a las");
            at.Font = Theme.Ui(9f, FontStyle.Regular);
            at.ForeColor = Theme.TextPrimary;
            AddRow(card, new SettingRow("Análisis programado",
                "Si el equipo estaba apagado, se hace en las 6 horas siguientes.",
                new InlineEditor(_cboScheduleDay, at, _numScheduleHour, NewUnit(":00"))));

            _lstExcluded = NewList(84);
            AddRow(card, new BlockRow("Exclusiones",
                "Carpetas que no se analizan (ni en tiempo real, ni en los análisis). Úsalas con cuidado.",
                FolderListEditor(_lstExcluded)));

            _txtExtensions = new TextBox();
            _txtExtensions.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtExtensions.TextChanged += OnValueChanged;
            AddRow(card, new BlockRow("Extensiones excluidas (separadas por comas, p. ej. .iso, .vhdx):",
                string.Empty, _txtExtensions));

            _txtSignatureUrls = new TextBox();
            _txtSignatureUrls.Multiline = true;
            _txtSignatureUrls.ScrollBars = ScrollBars.Vertical;
            _txtSignatureUrls.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtSignatureUrls.Height = 64;
            _txtSignatureUrls.TextChanged += OnValueChanged;
            AddRow(card, new BlockRow("Firmas adicionales",
                "URL https de bases de firmas de terceros (una por línea, terminadas en .ndb, .hdb, .ldb, .yar…). " +
                "freshclam las descarga junto a las oficiales. Usa solo fuentes de confianza.",
                _txtSignatureUrls));

            _lstCustomSignatures = NewList(64);
            RoundedButton import = GateWhileBusy(NewButton("Importar…", ButtonStyle.Secondary, 108));
            _importSignatures = import;
            import.Click += delegate
            {
                using (OpenFileDialog dialog = new OpenFileDialog())
                {
                    dialog.Filter = "Firmas ClamAV y reglas YARA|*.ndb;*.hdb;*.hsb;*.ldb;*.cdb;*.yar;*.yara;*.ign2;*.fp;*.sfp;*.mdb;*.msb|Todos (*.*)|*.*";
                    if (dialog.ShowDialog(FindForm()) != DialogResult.OK) return;
                    string error;
                    if (!CustomSignatures.Import(dialog.FileName, out error))
                        AskUser(error, "Importar firmas", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else
                    {
                        ReloadCustomSignatures();
                        ReloadEngineSignatures();
                    }
                }
            };
            RoundedButton removeSig = GateWhileBusy(NewButton("Quitar", ButtonStyle.Ghost, 108));
            _removeSignatures = removeSig;
            removeSig.Click += delegate
            {
                if (_lstCustomSignatures.SelectedIndex < 0) return;
                string error;
                if (!CustomSignatures.Remove(_lstCustomSignatures.SelectedItem.ToString(), out error))
                    AskUser(error, "Quitar firmas", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                ReloadCustomSignatures();
                ReloadEngineSignatures();
            };
            AddRow(card, new BlockRow("Archivos de firmas o reglas YARA importados:", string.Empty,
                new ListEditor(_lstCustomSignatures, import, removeSig)));

            _tglAllProfiles = NewToggle();
            AddRow(card, new SettingRow(
                "Vigilar también Escritorio, Descargas, Documentos y temporal de todos los usuarios del equipo.",
                string.Empty, _tglAllProfiles));

            _tglExtendedPaths = NewToggle();
            AddRow(card, new SettingRow(
                "Vigilar también AppData, Inicio, ProgramData y adjuntos de Outlook",
                string.Empty, _tglExtendedPaths));

            _tglLowPrivilege = NewToggle();
            AddRow(card, new SettingRow(
                "Ejecutar el motor con una cuenta de pocos privilegios (LocalService) en lugar de SYSTEM (recomendado).",
                string.Empty, _tglLowPrivilege));

            // El arranque con Windows es obligatorio: se muestra activado y sin
            // poder desactivarlo (ClamGuard lo vuelve a registrar en cada apertura).
            ToggleSwitch trayLogon = new ToggleSwitch();
            trayLogon.Checked = true;
            trayLogon.Enabled = false;
            AddRow(card, new SettingRow(
                "Iniciar ClamGuard automáticamente con Windows, en la bandeja (sin aviso de UAC).",
                string.Empty, trayLogon));

            _numThreads = NewNumber(1, 8, 90);
            AddRow(card, new SettingRow("Hilos de análisis del residente:", string.Empty, _numThreads));

            _numQuarantineDays = NewNumber(0, 3650, 90);
            AddRow(card, new SettingRow("Borrar de la cuarentena tras:", string.Empty,
                new InlineEditor(_numQuarantineDays, NewUnit("días (0 = nunca)"))));

            _numQuarantineMB = NewNumber(100, 102400, 90);
            AddRow(card, new SettingRow("Espacio máximo de la cuarentena:", string.Empty,
                new InlineEditor(_numQuarantineMB, NewUnit("MB (se borran los más antiguos)"))));

            RoundedButton allowed = GateWhileBusy(NewButton("Ver", ButtonStyle.Secondary, 96));
            _allowList = allowed;
            allowed.Click += delegate
            {
                using (AllowListDialog dialog = new AllowListDialog()) dialog.ShowDialog(FindForm());
            };
            AddRow(card, new SettingRow("Archivos marcados como seguros", string.Empty, allowed));
            return card;
        }

        private RoundedButton NewActionButton(string text, ButtonStyle style, int width, EventHandler click)
        {
            RoundedButton button = NewButton(text, style, width);
            button.Height = 34;
            button.Click += click;
            return GateWhileBusy(button);
        }

        /// <summary>El boton se deshabilita mientras la aplicacion esta ocupada.</summary>
        private RoundedButton GateWhileBusy(RoundedButton button)
        {
            button.Enabled = !AppBusy;
            _actionButtons.Add(button);
            return button;
        }

        private SectionCard BuildMaintenanceCard()
        {
            SectionCard card = new SectionCard("Mantenimiento", string.Empty);
            _maintenanceCard = card;

            RoundedButton start = NewActionButton("Iniciar", ButtonStyle.Secondary, 100, delegate { ServiceAction(true); });
            RoundedButton stop = NewActionButton("Detener", ButtonStyle.Secondary, 100, delegate { ServiceAction(false); });
            RoundedButton refresh = NewActionButton("Actualizar estado", ButtonStyle.Ghost, 132, delegate { UpdateServiceState(); });
            // El estado del servicio ocupa el lugar de la descripcion de la fila.
            BlockRow service = new BlockRow("Servicio residente", " ", new ActionsEditor(null, start, stop, refresh));
            _lblServiceState = service.DescriptionLabel;
            _lblServiceState.Font = Theme.Ui(9f, FontStyle.Regular);
            AddRow(card, service);
            UpdateServiceState();

            RoundedButton logs = NewActionButton("Abrir registros", ButtonStyle.Secondary, 140,
                delegate { ShowDataFolder(AppPaths.LogsDir); });
            RoundedButton data = NewActionButton("Abrir carpeta de datos", ButtonStyle.Secondary, 170,
                delegate { ShowDataFolder(AppPaths.DataDir); });
            // La cuarentena se puede abrir durante una operacion (como desde el menu lateral).
            RoundedButton quarantine = NewButton("Abrir cuarentena", ButtonStyle.Secondary, 150);
            quarantine.Height = 34;
            quarantine.Click += delegate
            {
                Action open = _actions.OpenQuarantine;
                if (open != null) open();
            };
            _openQuarantine = quarantine;
            AddRow(card, new BlockRow("Datos y registros", string.Empty, new ActionsEditor(null, logs, data, quarantine)));

            RoundedButton uninstall = NewActionButton("Desinstalar servicio residente", ButtonStyle.Secondary, 220, Uninstall_Click);
            uninstall.Height = 36;
            _fullUninstall = NewActionButton("Desinstalar ClamGuard por completo…", ButtonStyle.Danger, 300, FullUninstall_Click);
            _fullUninstall.Height = 36;

            Label fullUninstallInfo = new Label();
            fullUninstallInfo.Text = "La desinstalación completa elimina el programa, el motor ClamAV, los datos y la cuarentena.";
            fullUninstallInfo.Font = Theme.Ui(8.25f, FontStyle.Regular);
            fullUninstallInfo.ForeColor = Theme.TextMuted;
            fullUninstallInfo.BackColor = Theme.Surface;
            fullUninstallInfo.AutoSize = false;

            AddRow(card, new BlockRow("Desinstalación",
                "«Desinstalar servicio residente» solo detiene la protección y quita el arranque automático.\n" +
                "Para borrar también el motor ClamAV, las firmas, los registros, la configuración y la cuarentena, " +
                "usa «Desinstalar ClamGuard por completo…».",
                new ActionsEditor(fullUninstallInfo, uninstall, _fullUninstall)));
            return card;
        }

        private SectionCard BuildUpdatesCard()
        {
            _updatesDescription = "Comprueba si hay una versión nueva de ClamGuard en GitHub.";
            SectionCard card = new SectionCard("Actualizaciones", _updatesDescription);
            _updatesCard = card;
            _checkUpdates = NewActionButton("Buscar actualizaciones", ButtonStyle.Secondary, 180, delegate
            {
                if (_actions.CheckUpdates != null) _actions.CheckUpdates();
            });
            AddRow(card, new SettingRow("Versión actual", "ClamGuard " + AppPaths.ProductVersion, _checkUpdates));
            return card;
        }

        // ------------------------------------------------------------------
        // Mantenimiento (movido sin cambios del antiguo dialogo)
        // ------------------------------------------------------------------

        private void FullUninstall_Click(object sender, EventArgs e)
        {
            // Sustituye a RequestUninstall del dialogo: la ventana principal abre la desinstalacion.
            if (_actions.RequestUninstall != null) _actions.RequestUninstall();
        }

        private void UpdateServiceState()
        {
            if (_lblServiceState == null) return;
            ResidentState state = ResidentService.GetState();
            _lblServiceState.Text = "Estado actual: " + ResidentService.DescribeState(state) +
                (state == ResidentState.NotInstalled ? "  ·  se instala desde la ventana principal." : string.Empty);
            _lblServiceState.ForeColor = state == ResidentState.Running ? Theme.Success : Theme.TextSecondary;
            if (_lblServiceState.Parent != null) _lblServiceState.Parent.PerformLayout();
        }

        // Arrancar el servicio puede tardar hasta 2 minutos: se hace fuera del hilo
        // de la interfaz para que la ventana no deje de responder. RunAction (PageBase)
        // deshabilita la pagina, impide reiniciar y deja la ventana principal ocupada
        // (no deja empezar un analisis y el menu lateral muestra la accion).
        private void ServiceAction(bool start)
        {
            if (ActionRunning || AppBusy) return;
            string error = string.Empty;
            bool ok = false;
            RunAction(start ? "Iniciando el servicio residente…" : "Deteniendo el servicio residente…", async delegate
            {
                try
                {
                    ok = await Task.Run(delegate
                    {
                        string e;
                        bool r = start ? ResidentService.Start(out e) : ResidentService.Stop(out e);
                        error = e;
                        return r;
                    });
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }
            }, delegate
            {
                if (!ok && !string.IsNullOrEmpty(error))
                    AskUser(error, "Servicio residente", MessageBoxButtons.OK, MessageBoxIcon.Error);
                UpdateServiceState();
            });
        }

        private void Uninstall_Click(object sender, EventArgs e)
        {
            if (ActionRunning || AppBusy) return;
            if (ResidentService.GetState() == ResidentState.NotInstalled)
            {
                AskUser("El servicio residente no está instalado.", "Desinstalar",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            // Si/No con «No» por defecto (lo pone DefaultAsk), como en el dialogo.
            DialogResult confirm = AskUser(
                "Se detendrá y eliminará el servicio residente de ClamGuard.\n\n" +
                "Se volverá a activar automáticamente la próxima vez que se abra ClamGuard o al iniciar sesión.\n\n¿Continuar?",
                "Desinstalar protección residente", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            string error = string.Empty;
            bool ok = false;
            RunAction("Desinstalando el servicio residente…", async delegate
            {
                try
                {
                    ok = await Task.Run(delegate
                    {
                        string err;
                        bool r = ResidentService.Uninstall(out err);
                        error = err;
                        return r;
                    });
                }
                catch (Exception ex)
                {
                    error = ex.Message;
                }
            }, delegate
            {
                if (!ok)
                    AskUser(error, "Desinstalar", MessageBoxButtons.OK, MessageBoxIcon.Error);
                UpdateServiceState();
            });
        }

        /// <summary>
        /// La carpeta de datos solo es accesible para administradores, así que el
        /// Explorador (que se ejecuta sin elevar) no puede abrirla: se muestra en
        /// un visor dentro de ClamGuard, que sí tiene permisos.
        /// </summary>
        private void ShowDataFolder(string path)
        {
            try
            {
                Directory.CreateDirectory(path);
                using (DataFolderDialog dialog = new DataFolderDialog(path)) dialog.ShowDialog(FindForm());
            }
            catch (Exception ex)
            {
                AskUser(ex.Message, "Abrir carpeta", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ------------------------------------------------------------------
        // Valores
        // ------------------------------------------------------------------

        private static void SetNumber(WheelSafeNumericUpDown number, int value)
        {
            // Tambien descarta lo escrito sin confirmar (al descartar o releer).
            number.Reset(value);
        }

        private static void FillList(ListBox list, List<string> items)
        {
            list.Items.Clear();
            if (items == null) return;
            for (int i = 0; i < items.Count; i++) list.Items.Add(items[i]);
        }

        private static string JoinList(List<string> items, string separator)
        {
            return items == null ? string.Empty : string.Join(separator, items.ToArray());
        }

        private void LoadValues(AppSettings s)
        {
            _loading = true;
            try
            {
                _txtClamDir.Text = s.ClamAvDirectory ?? string.Empty;
                _tglOnAccess.Checked = s.OnAccessEnabled;
                _tglProcessStart.Checked = s.ScanOnProcessStart;
                UpdateProcessStartEnabled();
                _tglRemovable.Checked = s.ScanRemovableDrives;
                SetNumber(_numMaxFile, s.MaxScanFileSizeMB);
                _cboAction.SelectedIndex = s.IsDeletePolicy ? 1 : 0;
                SetNumber(_numInterval, s.UpdateIntervalHours);
                SetNumber(_numPort, s.ClamdPort);
                _cboLanguage.SelectedIndex = string.Equals(s.Language, L10n.English, StringComparison.OrdinalIgnoreCase) ? 1 : 0;
                _tglContextMenu.Checked = s.ContextMenuEnabled;

                _tglDns.Checked = s.DnsProtectionEnabled;
                _loadedDnsEnabled = s.DnsProtectionEnabled;
                int dnsIndex = Array.IndexOf(DnsProviderValues, (s.DnsProvider ?? string.Empty).ToLowerInvariant());
                _cboDnsProvider.SelectedIndex = dnsIndex < 0 ? 0 : dnsIndex;
                _txtDnsV4.Text = s.DnsCustomV4 ?? string.Empty;
                _txtDnsV6.Text = s.DnsCustomV6 ?? string.Empty;
                UpdateDnsVisibility();

                FillList(_lstMonitor, s.MonitorPaths);
                FillList(_lstQuick, s.QuickScanPaths);

                _tglPua.Checked = s.DetectPua;
                _tglAntiRansomware.Checked = s.AntiRansomwareEnabled;
                _tglSchedule.Checked = s.ScheduledScanEnabled;
                _cboScheduleDay.SelectedIndex = Math.Max(0, Math.Min(7, s.ScheduledScanDay));
                SetNumber(_numScheduleHour, s.ScheduledScanHour);
                FillList(_lstExcluded, s.ExcludedPaths);
                _txtExtensions.Text = JoinList(s.ExcludedExtensions, ", ");
                _txtSignatureUrls.Text = JoinList(s.ExtraSignatureUrls, "\r\n");
                _tglAllProfiles.Checked = s.MonitorAllProfiles;
                _tglExtendedPaths.Checked = s.MonitorExtendedPaths;
                _tglLowPrivilege.Checked = s.ClamdLowPrivilege;
                SetNumber(_numThreads, s.ScanThreads);
                SetNumber(_numQuarantineDays, s.QuarantineMaxDays);
                SetNumber(_numQuarantineMB, s.QuarantineMaxTotalMB);
            }
            finally
            {
                _loading = false;
            }
            ReloadCustomSignatures();
            RefreshDnsStatus();
        }

        /// <summary>Todos los valores editables en un texto, para saber si hay cambios.</summary>
        private string CaptureState()
        {
            StringBuilder sb = new StringBuilder();
            Action<object> add = delegate(object value) { sb.Append(value).Append('\u0001'); };
            add(_txtClamDir.Text);
            add(_tglOnAccess.Checked);
            add(_tglProcessStart.Checked);
            add(_tglRemovable.Checked);
            add(_numMaxFile.PendingValue);
            add(_cboAction.SelectedIndex);
            add(_numInterval.PendingValue);
            add(_numPort.PendingValue);
            add(_cboLanguage.SelectedIndex);
            add(_tglContextMenu.Checked);
            add(_tglDns.Checked);
            add(_cboDnsProvider.SelectedIndex);
            add(_txtDnsV4.Text);
            add(_txtDnsV6.Text);
            AppendList(sb, _lstMonitor);
            AppendList(sb, _lstQuick);
            add(_tglPua.Checked);
            add(_tglAntiRansomware.Checked);
            add(_tglSchedule.Checked);
            add(_cboScheduleDay.SelectedIndex);
            add(_numScheduleHour.PendingValue);
            AppendList(sb, _lstExcluded);
            add(_txtExtensions.Text);
            add(_txtSignatureUrls.Text);
            add(_tglAllProfiles.Checked);
            add(_tglExtendedPaths.Checked);
            add(_tglLowPrivilege.Checked);
            add(_numThreads.PendingValue);
            add(_numQuarantineDays.PendingValue);
            add(_numQuarantineMB.PendingValue);
            return sb.ToString();
        }

        private static void AppendList(StringBuilder sb, ListBox list)
        {
            for (int i = 0; i < list.Items.Count; i++) sb.Append(list.Items[i]).Append('\u0002');
            sb.Append('\u0001');
        }

        private void OnValueChanged(object sender, EventArgs e)
        {
            UpdateSaveBar();
        }

        private void UpdateSaveBar()
        {
            if (_loading || _snapshot == null) return;
            bool dirty = IsDirty;
            _save.Enabled = !AppBusy;
            _busyLabel.Visible = AppBusy;
            if (_saveBar.Visible != dirty) _saveBar.Visible = dirty;
            LayoutSaveBar();
        }

        private void ReloadCustomSignatures()
        {
            if (_lstCustomSignatures == null) return;
            _lstCustomSignatures.Items.Clear();
            List<string> files = CustomSignatures.List();
            for (int i = 0; i < files.Count; i++) _lstCustomSignatures.Items.Add(files[i]);
        }

        private void ReloadEngineSignatures()
        {
            int port = _settings.ClamdPort;
            System.Threading.Tasks.Task.Run(delegate
            {
                if (ClamAv.PingTrusted(port, 1000)) ClamAv.ReloadClamd(port, 60000);
            });
        }

        /// <summary>
        /// Muestra la carpeta del motor al momento y su version cuando la da
        /// clamscan --version, que se ejecuta en segundo plano para no bloquear la
        /// ventana. No afecta a los cambios pendientes (la etiqueta no es un ajuste).
        /// </summary>
        private async void UpdateEngineInfo()
        {
            string dir = AppPaths.FindClamAvDirectory(_txtClamDir.Text);
            _engineDir = dir;
            int query = ++_engineQuery;
            if (dir == null)
            {
                _lblEngineInfo.Text = "No se detecta una instalación válida de ClamAV.";
                _lblEngineInfo.ForeColor = Theme.Warning;
                return;
            }
            // «Detectado: » es una sola palabra: la traduccion automatica de
            // fragmentos no la cambia dentro de otro texto, se traduce aqui.
            string detected = L10n.T("Detectado: ") + dir;
            _lblEngineInfo.Text = detected;
            _lblEngineInfo.ForeColor = Theme.Success;

            AppSettings settings = _settings;
            EngineInfo info;
            try
            {
                info = await Task.Run(delegate { return ClamAv.QueryEngine(settings); });
            }
            catch
            {
                return;
            }
            // Solo la ultima consulta, en el hilo de la interfaz y con la pagina viva.
            if (IsDisposed || _lblEngineInfo.IsDisposed || query != _engineQuery || InvokeRequired) return;
            if (info == null || string.IsNullOrEmpty(info.Version)) return;
            _lblEngineInfo.Text = detected + L10n.T("  ·  versión ") + info.Version;
        }

        private static List<string> CollectList(ListBox list)
        {
            List<string> paths = new List<string>();
            for (int i = 0; i < list.Items.Count; i++)
            {
                string path = (list.Items[i] ?? string.Empty).ToString();
                if (!string.IsNullOrEmpty(path) && !AppPaths.ContainsPath(paths, path)) paths.Add(path);
            }
            return paths;
        }

        // ------------------------------------------------------------------
        // Guardar y descartar
        // ------------------------------------------------------------------

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            IWin32Window owner = FindForm();
            // Las preguntas Si/No (carpeta de ClamAV no valida, desinstalar el servicio)
            // proponen «No» por defecto, como en el antiguo dialogo.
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

        /// <summary>
        /// Guarda con la misma validacion y efectos que el antiguo dialogo.
        /// Devuelve false si el usuario cancela.
        /// </summary>
        public override bool TrySave()
        {
            // Las IP personalizadas se validan antes de tocar nada: si no valen, no se guarda.
            if (!UpdateDnsError(true))
            {
                ShowSection(SettingsSection.Dns);
                return false;
            }
            string previousClamDir = _settings.ClamAvDirectory ?? string.Empty;
            string dir = AppPaths.NormalizeDirectory(_txtClamDir.Text);
            if (!string.IsNullOrEmpty(_txtClamDir.Text) && !AppPaths.IsValidClamAvDir(dir, false))
            {
                DialogResult answer = AskUser(
                    "La carpeta indicada no contiene clamscan.exe ni freshclam.exe.\n\n¿Guardar de todos modos?",
                    "Ruta de ClamAV", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (answer != DialogResult.Yes) return false;
            }
            else if (dir != null && !AppPaths.IsTrustedClamAvDir(dir))
            {
                AskUser(
                    "La carpeta de ClamAV indicada no es segura: " +
                    SecureFs.DescribeTrust(dir, "clamd.exe", "clamscan.exe", "freshclam.exe") + ".\n\n" +
                    "El servicio ejecuta esos programas con privilegios de sistema, así que solo se aceptan carpetas " +
                    "que únicamente puedan modificar los administradores (por ejemplo, Archivos de programa\\ClamAV). " +
                    "Se usará la instalación de confianza que se detecte automáticamente.",
                    "Ruta de ClamAV", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                dir = null;
            }

            if (dir == null) dir = AppPaths.FindClamAvDirectory(null);
            _settings.ClamAvDirectory = dir == null ? string.Empty : dir;

            _settings.MonitorPaths = CollectList(_lstMonitor);
            _settings.QuickScanPaths = CollectList(_lstQuick);
            _settings.OnAccessEnabled = _tglOnAccess.Checked;
            _settings.ScanOnProcessStart = _tglProcessStart.Checked;
            _settings.ScanRemovableDrives = _tglRemovable.Checked;
            _settings.MaxScanFileSizeMB = (int)_numMaxFile.Value;
            _settings.QuarantineAction = _cboAction.SelectedIndex == 1 ? "delete" : "quarantine";
            _settings.UpdateIntervalHours = (int)_numInterval.Value;
            _settings.ClamdPort = (int)_numPort.Value;

            _settings.DetectPua = _tglPua.Checked;
            _settings.AntiRansomwareEnabled = _tglAntiRansomware.Checked;
            _settings.ScheduledScanEnabled = _tglSchedule.Checked;
            _settings.ScheduledScanDay = _cboScheduleDay.SelectedIndex;
            _settings.ScheduledScanHour = (int)_numScheduleHour.Value;
            _settings.ExcludedPaths = CollectList(_lstExcluded);
            _settings.ExcludedExtensions = new List<string>(_txtExtensions.Text.Split(
                new char[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries));

            List<string> urls = new List<string>();
            List<string> rejected = new List<string>();
            foreach (string raw in _txtSignatureUrls.Text.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string url = raw.Trim();
                if (url.Length == 0) continue;
                if (AppSettings.IsValidSignatureUrl(url)) urls.Add(url);
                else rejected.Add(url);
            }
            if (rejected.Count > 0)
            {
                AskUser("Se ignoran estas URL porque no son https o no terminan en una extensión de firmas:\n\n" +
                    string.Join("\n", rejected.ToArray()), "Firmas adicionales", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            _settings.ExtraSignatureUrls = urls;

            bool menuChanged = _settings.ContextMenuEnabled != _tglContextMenu.Checked;
            _settings.ContextMenuEnabled = _tglContextMenu.Checked;
            if (menuChanged)
            {
                string menuError;
                if (!ExplorerMenu.Apply(_settings.ContextMenuEnabled, out menuError))
                    AskUser("No se pudo cambiar el menú contextual: " + menuError, "Configuración",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }

            _settings.MonitorAllProfiles = _tglAllProfiles.Checked;
            _settings.MonitorExtendedPaths = _tglExtendedPaths.Checked;
            _settings.ClamdLowPrivilege = _tglLowPrivilege.Checked;
            _settings.ScanThreads = (int)_numThreads.Value;
            // El servicio puede haber apagado la opción (el DNS no respondía): si el usuario no
            // ha tocado el interruptor, se guarda lo del disco y no se vuelve a activar.
            if (_tglDns.Checked == _loadedDnsEnabled)
                _settings.DnsProtectionEnabled = AppSettings.Load().DnsProtectionEnabled;
            else
                _settings.DnsProtectionEnabled = _tglDns.Checked;
            _settings.DnsProvider = SelectedDnsProvider();
            _settings.DnsCustomV4 = _txtDnsV4.Text.Trim();
            _settings.DnsCustomV6 = _txtDnsV6.Text.Trim();
            _settings.QuarantineMaxDays = (int)_numQuarantineDays.Value;
            _settings.QuarantineMaxTotalMB = (int)_numQuarantineMB.Value;

            string newLanguage = _cboLanguage.SelectedIndex == 1 ? L10n.English : L10n.Spanish;
            bool languageChanged = !string.Equals(_settings.Language, newLanguage, StringComparison.OrdinalIgnoreCase);
            _settings.Language = newLanguage;

            _settings.Normalize();
            _settings.Save();
            ClamAv.WriteConfigs(_settings);

            if (languageChanged)
            {
                // Se muestra en los dos idiomas porque aún no se ha aplicado el nuevo
                // (lang\en.json lo deja igual para que no se traduzca a medias).
                AskUser("Reinicia ClamGuard para aplicar el nuevo idioma.\n\nRestart ClamGuard to apply the new language.",
                    "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }

            // Como al reabrir el dialogo: se muestran los valores ya normalizados.
            LoadValues(_settings);
            // UpdateEngineInfo ejecuta clamscan --version: solo si cambio la carpeta.
            if (!string.Equals(previousClamDir, _settings.ClamAvDirectory ?? string.Empty, StringComparison.OrdinalIgnoreCase))
                UpdateEngineInfo();
            _snapshot = CaptureState();
            UpdateSaveBar();
            if (_actions.Saved != null) _actions.Saved();
            return true;
        }

        /// <summary>Vuelve a los valores guardados en disco.</summary>
        public override void Discard()
        {
            // La configuracion pudo cambiar fuera de la pagina (por ejemplo, al
            // instalar ClamAV desde la ventana principal): se guarda sobre la de disco.
            _settings = AppSettings.Load();
            LoadValues(_settings);
            _snapshot = CaptureState();
            UpdateSaveBar();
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
                for (int i = 0; i < _cards.Count; i++)
                {
                    SectionCard card = _cards[i];
                    if (card.Left != x || card.Top != y || card.Width != width)
                        card.SetBounds(x, y, width, card.Height);
                    card.PerformLayout();
                    y += card.Height + Px(CardGap);
                }
            }
            finally
            {
                _layingOut = false;
            }
        }

        private void LayoutSaveBar()
        {
            int pad = Px(20);
            int gap = Px(8);
            int width = _saveBar.ClientSize.Width;
            int height = _saveBar.ClientSize.Height;
            _save.Location = new Point(Math.Max(0, width - pad - _save.Width), (height - _save.Height) / 2);
            _discard.Location = new Point(Math.Max(0, _save.Left - gap - _discard.Width), (height - _discard.Height) / 2);
            int labelWidth = Math.Max(0, _discard.Left - Px(16) - pad);
            _busyLabel.SetBounds(pad, (height - Px(24)) / 2, labelWidth, Px(24));
        }

        // ------------------------------------------------------------------
        // Editores
        // ------------------------------------------------------------------

        /// <summary>
        /// Fila con titulo y descripcion arriba y un editor a todo el ancho debajo
        /// (listas, rutas y cuadros de texto).
        /// </summary>
        private sealed class BlockRow : Panel
        {
            private readonly Label _title;
            private readonly Label _description;
            private readonly Control _body;
            private bool _showSeparator = true;

            public BlockRow(string title, string description, Control body)
            {
                // Transparente: la tarjeta pinta su fondo y su borde redondeado tambien bajo
                // la ultima fila (con fondo opaco se tapaban las esquinas inferiores).
                SetStyle(ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor |
                    ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
                BackColor = Color.Transparent;

                _title = new Label();
                _title.AutoSize = false;
                _title.Text = title;
                _title.Font = Theme.Ui(9.5f, FontStyle.Bold);
                _title.ForeColor = Theme.TextPrimary;
                _title.BackColor = Color.Transparent;

                _description = new Label();
                _description.AutoSize = false;
                _description.Text = description;
                _description.Font = Theme.Ui(8.5f, FontStyle.Regular);
                _description.ForeColor = Theme.TextSecondary;
                _description.BackColor = Color.Transparent;

                _body = body;
                Controls.Add(_title);
                Controls.Add(_description);
                Controls.Add(_body);
                _body.SizeChanged += delegate { if (Parent != null) PerformLayout(); };
                Height = 120;
            }

            public bool ShowSeparator
            {
                get { return _showSeparator; }
                set { _showSeparator = value; Invalidate(); }
            }

            public Label DescriptionLabel { get { return _description; } }

            private int Px(int value)
            {
                return (int)Math.Round(value * Theme.DpiScale);
            }

            private static int Measure(Label label, int width)
            {
                if (string.IsNullOrEmpty(label.Text)) return 0;
                return TextRenderer.MeasureText(label.Text, label.Font, new Size(Math.Max(40, width), int.MaxValue),
                    TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
            }

            private int BodyTop(int width)
            {
                int textWidth = Math.Max(40, width - Px(16) * 2);
                int text = Measure(_title, textWidth) + Measure(_description, textWidth);
                return Px(14) + text + (text > 0 ? Px(8) : 0);
            }

            public override Size GetPreferredSize(Size proposedSize)
            {
                int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
                return new Size(width, BodyTop(width) + _body.Height + Px(14));
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int pad = Px(16);
                int textWidth = Math.Max(40, Width - pad * 2);
                int titleHeight = Measure(_title, textWidth);
                int descHeight = Measure(_description, textWidth);
                _title.SetBounds(pad, Px(14), textWidth, titleHeight);
                _description.SetBounds(pad, Px(14) + titleHeight, textWidth, descHeight);
                int top = BodyTop(Width);
                _body.SetBounds(pad, top, textWidth, _body.Height);
                int height = top + _body.Height + Px(14);
                if (Height != height) Height = height;
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                base.OnPaint(e);
                if (!_showSeparator) return;
                using (Pen pen = new Pen(Theme.Border))
                    e.Graphics.DrawLine(pen, Px(16), Height - 1, Width - Px(16), Height - 1);
            }
        }

        /// <summary>Dos campos de IP con su etiqueta y el error debajo.</summary>
        private sealed class DnsCustomEditor : Panel
        {
            private readonly TextBox _v4;
            private readonly TextBox _v6;
            private readonly Label _error;
            private readonly Label _l4;
            private readonly Label _l6;

            public DnsCustomEditor(TextBox v4, TextBox v6, Label error, Label l4, Label l6)
            {
                BackColor = Theme.Surface;
                _v4 = v4; _v6 = v6; _error = error; _l4 = l4; _l6 = l6;
                Controls.Add(_l4); Controls.Add(_v4); Controls.Add(_l6); Controls.Add(_v6); Controls.Add(_error);
                Height = 60;
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int gap = (int)Math.Round(8 * Theme.DpiScale);
                int labelWidth = Math.Max(_l4.PreferredWidth, _l6.PreferredWidth) + gap;
                int line = _v4.Height + gap;
                _l4.SetBounds(0, (_v4.Height - _l4.Height) / 2, labelWidth, _l4.Height);
                _v4.SetBounds(labelWidth, 0, Math.Max(40, Width - labelWidth), _v4.Height);
                _l6.SetBounds(0, line + (_v6.Height - _l6.Height) / 2, labelWidth, _l6.Height);
                _v6.SetBounds(labelWidth, line, Math.Max(40, Width - labelWidth), _v6.Height);
                int height = line + _v6.Height;
                if (!string.IsNullOrEmpty(_error.Text))
                {
                    int errorHeight = TextRenderer.MeasureText(_error.Text, _error.Font, new Size(Math.Max(40, Width), int.MaxValue),
                        TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
                    _error.SetBounds(0, height + gap, Width, errorHeight);
                    height += gap + errorHeight;
                }
                if (Height != height) Height = height;
            }
        }

        /// <summary>Etiquetas de texto apiladas a todo el ancho; solo cuentan las visibles y con texto.</summary>
        private sealed class NoteStack : Panel
        {
            private readonly Label[] _labels;

            /// <summary>El indicador va en Tag: Visible es falso en todo si la ventana aún no se ha mostrado.</summary>
            public static bool IsShown(Label label)
            {
                return !(label.Tag is bool) || (bool)label.Tag;
            }

            public static void SetShown(Label label, bool shown)
            {
                label.Tag = shown;
                label.Visible = shown;
            }

            public NoteStack(params Label[] labels)
            {
                BackColor = Theme.Surface;
                _labels = labels;
                for (int i = 0; i < _labels.Length; i++)
                {
                    Controls.Add(_labels[i]);
                    _labels[i].VisibleChanged += delegate { PerformLayout(); };
                    _labels[i].TextChanged += delegate { PerformLayout(); };
                }
                Height = 20;
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int gap = (int)Math.Round(6 * Theme.DpiScale);
                int y = 0;
                for (int i = 0; i < _labels.Length; i++)
                {
                    Label l = _labels[i];
                    if (!NoteStack.IsShown(l) || string.IsNullOrEmpty(l.Text)) continue;
                    int h = TextRenderer.MeasureText(l.Text, l.Font, new Size(Math.Max(40, Width), int.MaxValue),
                        TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
                    if (y > 0) y += gap;
                    l.SetBounds(0, y, Width, h);
                    y += h;
                }
                if (Height != y)
                {
                    Height = y;
                    if (Parent != null) Parent.PerformLayout();
                }
            }
        }

        /// <summary>Lista a todo el ancho con una columna de botones a la derecha.</summary>
        private sealed class ListEditor : Panel
        {
            private readonly ListBox _list;
            private readonly RoundedButton[] _buttons;

            public ListEditor(ListBox list, params RoundedButton[] buttons)
            {
                BackColor = Theme.Surface;
                _list = list;
                _buttons = buttons;
                Controls.Add(_list);
                int buttonsHeight = 0;
                for (int i = 0; i < _buttons.Length; i++)
                {
                    Controls.Add(_buttons[i]);
                    buttonsHeight += _buttons[i].Height + (i > 0 ? 8 : 0);
                }
                Height = Math.Max(_list.Height, buttonsHeight);
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int gap = (int)Math.Round(8 * Theme.DpiScale);
                int buttonWidth = 0;
                for (int i = 0; i < _buttons.Length; i++) buttonWidth = Math.Max(buttonWidth, _buttons[i].Width);
                int x = Math.Max(0, Width - buttonWidth);
                int y = 0;
                for (int i = 0; i < _buttons.Length; i++)
                {
                    _buttons[i].Location = new Point(x, y);
                    y += _buttons[i].Height + gap;
                }
                _list.SetBounds(0, 0, Math.Max(40, x - gap * 2), Height);
            }
        }

        /// <summary>
        /// Botones en fila (pasan a la linea siguiente si no caben) y, opcionalmente,
        /// una nota debajo a todo el ancho.
        /// </summary>
        private sealed class ActionsEditor : Panel
        {
            private readonly Label _footer;
            private readonly RoundedButton[] _buttons;

            public ActionsEditor(Label footer, params RoundedButton[] buttons)
            {
                BackColor = Theme.Surface;
                _footer = footer;
                _buttons = buttons;
                int height = 0;
                for (int i = 0; i < _buttons.Length; i++)
                {
                    Controls.Add(_buttons[i]);
                    height = Math.Max(height, _buttons[i].Height);
                }
                if (_footer != null)
                {
                    Controls.Add(_footer);
                    height += 10 + 20;
                }
                Height = height;
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int gap = (int)Math.Round(8 * Theme.DpiScale);
                int width = Math.Max(1, Width);
                int x = 0;
                int y = 0;
                int line = 0;
                for (int i = 0; i < _buttons.Length; i++)
                {
                    RoundedButton button = _buttons[i];
                    if (x > 0 && x + button.Width > width)
                    {
                        x = 0;
                        y += line + gap;
                        line = 0;
                    }
                    button.Location = new Point(x, y);
                    x += button.Width + gap;
                    line = Math.Max(line, button.Height);
                }
                int height = y + line;
                if (_footer != null)
                {
                    int footerTop = height + (int)Math.Round(10 * Theme.DpiScale);
                    int footerHeight = string.IsNullOrEmpty(_footer.Text) ? 0 :
                        TextRenderer.MeasureText(_footer.Text, _footer.Font, new Size(width, int.MaxValue),
                            TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
                    _footer.SetBounds(0, footerTop, width, footerHeight);
                    height = footerTop + footerHeight;
                }
                // La fila que lo contiene se recoloca al cambiar la altura.
                if (Height != height) Height = height;
            }
        }

        /// <summary>Ruta con Examinar y Detectar en una linea y el estado debajo.</summary>
        private sealed class PathEditor : Panel
        {
            private readonly TextBox _path;
            private readonly RoundedButton _browse;
            private readonly RoundedButton _detect;
            private readonly Label _status;

            public PathEditor(TextBox path, RoundedButton browse, RoundedButton detect, Label status)
            {
                BackColor = Theme.Surface;
                _path = path;
                _browse = browse;
                _detect = detect;
                _status = status;
                Controls.Add(_path);
                Controls.Add(_browse);
                Controls.Add(_detect);
                Controls.Add(_status);
                Height = Math.Max(_browse.Height, _path.Height) + 6 + _status.Height;
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int gap = (int)Math.Round(8 * Theme.DpiScale);
                int line = Math.Max(_browse.Height, _path.Height);
                _detect.Location = new Point(Math.Max(0, Width - _detect.Width), 0);
                _browse.Location = new Point(Math.Max(0, _detect.Left - gap - _browse.Width), 0);
                _path.SetBounds(0, (line - _path.Height) / 2, Math.Max(40, _browse.Left - gap), _path.Height);
                _status.SetBounds(0, Math.Max(line, Height - _status.Height), Width, _status.Height);
            }
        }

        /// <summary>
        /// Controles en una linea (numero y unidad, dia y hora). Se ajusta a su
        /// contenido cuando cambia un texto (por ejemplo, al traducirlo).
        /// </summary>
        private sealed class InlineEditor : Panel
        {
            private readonly Control[] _parts;

            public InlineEditor(params Control[] parts)
            {
                BackColor = Theme.Surface;
                _parts = parts;
                int width = 0;
                int height = 0;
                for (int i = 0; i < _parts.Length; i++)
                {
                    Controls.Add(_parts[i]);
                    width += PartWidth(_parts[i]) + (i > 0 ? 8 : 0);
                    height = Math.Max(height, _parts[i].Height);
                    _parts[i].SizeChanged += delegate { PerformLayout(); };
                }
                Size = new Size(width, height);
            }

            private static int PartWidth(Control part)
            {
                Label label = part as Label;
                return label != null && label.AutoSize ? label.PreferredWidth : part.Width;
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                int gap = (int)Math.Round(8 * Theme.DpiScale);
                int x = 0;
                int height = 0;
                for (int i = 0; i < _parts.Length; i++) height = Math.Max(height, _parts[i].Height);
                for (int i = 0; i < _parts.Length; i++)
                {
                    if (i > 0) x += gap;
                    _parts[i].Location = new Point(x, (height - _parts[i].Height) / 2);
                    x += PartWidth(_parts[i]);
                }
                if (Width != x || Height != height)
                {
                    Size = new Size(x, height);
                    if (Parent != null) Parent.PerformLayout();
                }
            }
        }
    }
}
