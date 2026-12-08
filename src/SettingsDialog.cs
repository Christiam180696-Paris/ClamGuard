using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    public sealed class SettingsDialog : Form
    {
        private readonly AppSettings _settings;
        private TextBox _txtClamDir;
        private Label _lblEngineInfo;
        private CheckBox _chkOnAccess;
        private CheckBox _chkRemovable;
        private ComboBox _cboAction;
        private NumericUpDown _numInterval;
        private NumericUpDown _numPort;
        private NumericUpDown _numMaxFile;
        private ListBox _lstMonitor;
        private ListBox _lstQuick;
        private Label _lblServiceState;
        private int _selectedTab;
        private bool _requestUninstall;

        public SettingsDialog(AppSettings settings) : this(settings, 0)
        {
        }

        public SettingsDialog(AppSettings settings, int selectedTab)
        {
            _settings = settings;
            _selectedTab = selectedTab;
            BuildUi();
        }

        /// <summary>
        /// Indica que el usuario pidió abrir la desinstalación completa. La
        /// ventana principal la muestra al cerrarse este diálogo.
        /// </summary>
        public bool RequestUninstall { get { return _requestUninstall; } }

        private void BuildUi()
        {
            Text = "Configuración de ClamGuard";
            ClientSize = new Size(820, 660);
            MinimumSize = new Size(740, 600);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            TabControl tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.Font = Theme.Ui(9f, FontStyle.Regular);
            tabs.Padding = new Point(14, 5);
            Controls.Add(tabs);

            TabPage general = new TabPage("General");
            general.BackColor = Theme.Surface;
            general.Padding = new Padding(18);
            tabs.TabPages.Add(general);
            BuildGeneralTab(general);

            TabPage folders = new TabPage("Carpetas");
            folders.BackColor = Theme.Surface;
            folders.Padding = new Padding(18);
            tabs.TabPages.Add(folders);
            BuildFoldersTab(folders);

            TabPage maintenance = new TabPage("Mantenimiento");
            maintenance.BackColor = Theme.Surface;
            maintenance.Padding = new Padding(18);
            tabs.TabPages.Add(maintenance);
            BuildMaintenanceTab(maintenance);

            TabPage advanced = new TabPage("Protección avanzada");
            advanced.BackColor = Theme.Surface;
            advanced.Padding = new Padding(18);
            advanced.AutoScroll = true;
            tabs.TabPages.Add(advanced);
            BuildAdvancedTab(advanced);

            if (_selectedTab >= 0 && _selectedTab < tabs.TabPages.Count)
                tabs.SelectedIndex = _selectedTab;

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 60;
            bottom.BackColor = Theme.Surface;
            Controls.Add(bottom);
            bottom.BringToFront();

            Label hint = new Label();
            hint.Text = "Los cambios se guardan en " + AppPaths.DataDir;
            hint.Font = Theme.Ui(8.25f, FontStyle.Regular);
            hint.ForeColor = Theme.TextMuted;
            hint.BackColor = Theme.Surface;
            hint.AutoSize = false;
            hint.AutoEllipsis = true;
            hint.Location = new Point(18, 20);
            hint.Size = new Size(400, 20);
            bottom.Controls.Add(hint);

            RoundedButton save = new RoundedButton();
            save.Text = "Guardar";
            save.Style = ButtonStyle.Primary;
            save.BackColor = Theme.Surface;
            save.Size = new Size(112, 36);
            save.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            save.Location = new Point(bottom.Width - 112 - 18, 12);
            save.Click += Save_Click;
            bottom.Controls.Add(save);
            AcceptButton = save;

            RoundedButton cancel = new RoundedButton();
            cancel.Text = "Cancelar";
            cancel.Style = ButtonStyle.Secondary;
            cancel.BackColor = Theme.Surface;
            cancel.Size = new Size(112, 36);
            cancel.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            cancel.Location = new Point(save.Left - 112 - 8, 12);
            cancel.Click += delegate { DialogResult = DialogResult.Cancel; Close(); };
            bottom.Controls.Add(cancel);
            CancelButton = cancel;

            EventHandler place = delegate
            {
                save.Left = bottom.Width - save.Width - 18;
                cancel.Left = save.Left - cancel.Width - 8;
                // La ruta de la carpeta no debe meterse debajo de los botones.
                hint.Width = Math.Max(80, cancel.Left - hint.Left - 16);
            };
            bottom.Resize += place;
            place(null, EventArgs.Empty);
        }

        private void BuildGeneralTab(TabPage page)
        {
            Label motor = SectionLabel("Motor antivirus", 0);
            page.Controls.Add(motor);

            Label motorInfo = new Label();
            motorInfo.Text = "Carpeta donde está instalado ClamAV (clamscan.exe, clamd.exe y freshclam.exe).";
            motorInfo.Font = Theme.Ui(8.5f, FontStyle.Regular);
            motorInfo.ForeColor = Theme.TextSecondary;
            motorInfo.BackColor = Theme.Surface;
            motorInfo.AutoSize = false;
            motorInfo.Location = new Point(0, 26);
            motorInfo.Size = new Size(740, 20);
            page.Controls.Add(motorInfo);

            _txtClamDir = new TextBox();
            _txtClamDir.Text = _settings.ClamAvDirectory;
            _txtClamDir.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtClamDir.Location = new Point(0, 50);
            _txtClamDir.Width = 540;
            page.Controls.Add(_txtClamDir);

            RoundedButton browse = new RoundedButton();
            browse.Text = "Examinar…";
            browse.Style = ButtonStyle.Secondary;
            browse.BackColor = Theme.Surface;
            browse.Size = new Size(96, 30);
            browse.Location = new Point(548, 48);
            browse.Click += delegate
            {
                using (FolderBrowserDialog dialog = new FolderBrowserDialog())
                {
                    dialog.Description = "Carpeta de instalación de ClamAV";
                    dialog.ShowNewFolderButton = false;
                    if (Directory.Exists(_txtClamDir.Text)) dialog.SelectedPath = _txtClamDir.Text;
                    if (dialog.ShowDialog(this) == DialogResult.OK) _txtClamDir.Text = dialog.SelectedPath;
                }
            };
            page.Controls.Add(browse);

            RoundedButton detect = new RoundedButton();
            detect.Text = "Detectar";
            detect.Style = ButtonStyle.Ghost;
            detect.BackColor = Theme.Surface;
            detect.Size = new Size(84, 30);
            detect.Location = new Point(650, 48);
            detect.Click += delegate
            {
                string found = AppPaths.FindClamAvDirectory(null);
                if (found == null)
                {
                    Msg.Show(this, "No se encontró ClamAV en las ubicaciones habituales.",
                        "Detectar ClamAV", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else
                {
                    _txtClamDir.Text = found;
                }
            };
            page.Controls.Add(detect);

            _lblEngineInfo = new Label();
            _lblEngineInfo.Font = Theme.Ui(8.5f, FontStyle.Regular);
            _lblEngineInfo.ForeColor = Theme.TextMuted;
            _lblEngineInfo.BackColor = Theme.Surface;
            _lblEngineInfo.AutoSize = false;
            _lblEngineInfo.Location = new Point(0, 84);
            _lblEngineInfo.Size = new Size(740, 20);
            UpdateEngineInfo();
            page.Controls.Add(_lblEngineInfo);

            page.Controls.Add(Divider(118));

            Label protection = SectionLabel("Protección", 140);
            page.Controls.Add(protection);

            _chkOnAccess = new CheckBox();
            _chkOnAccess.Text = "Analizar archivos nuevos o modificados en tiempo real (requiere el residente).";
            _chkOnAccess.Checked = _settings.OnAccessEnabled;
            _chkOnAccess.Font = Theme.Ui(9f, FontStyle.Regular);
            _chkOnAccess.ForeColor = Theme.TextPrimary;
            _chkOnAccess.BackColor = Theme.Surface;
            _chkOnAccess.AutoSize = true;
            _chkOnAccess.Location = new Point(0, 168);
            page.Controls.Add(_chkOnAccess);

            _chkRemovable = new CheckBox();
            _chkRemovable.Text = "Analizar unidades extraíbles (USB) al conectarlas.";
            _chkRemovable.Checked = _settings.ScanRemovableDrives;
            _chkRemovable.Font = Theme.Ui(9f, FontStyle.Regular);
            _chkRemovable.ForeColor = Theme.TextPrimary;
            _chkRemovable.BackColor = Theme.Surface;
            _chkRemovable.AutoSize = true;
            _chkRemovable.Location = new Point(0, 194);
            page.Controls.Add(_chkRemovable);


            Label maxFileLabel = new Label();
            maxFileLabel.Text = "No analizar archivos mayores de:";
            maxFileLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            maxFileLabel.ForeColor = Theme.TextPrimary;
            maxFileLabel.BackColor = Theme.Surface;
            maxFileLabel.AutoSize = true;
            maxFileLabel.Location = new Point(0, 260);
            page.Controls.Add(maxFileLabel);

            _numMaxFile = new NumericUpDown();
            _numMaxFile.Minimum = 1;
            _numMaxFile.Maximum = 4096;
            _numMaxFile.Value = Math.Max(1, Math.Min(4096, _settings.MaxScanFileSizeMB));
            _numMaxFile.Font = Theme.Ui(9f, FontStyle.Regular);
            _numMaxFile.Location = new Point(232, 256);
            _numMaxFile.Width = 80;
            page.Controls.Add(_numMaxFile);

            Label maxFileUnit = new Label();
            maxFileUnit.Text = "MB (0 = ilimitado no permitido)";
            maxFileUnit.Font = Theme.Ui(8.5f, FontStyle.Regular);
            maxFileUnit.ForeColor = Theme.TextSecondary;
            maxFileUnit.BackColor = Theme.Surface;
            maxFileUnit.AutoSize = true;
            maxFileUnit.Location = new Point(320, 260);
            page.Controls.Add(maxFileUnit);

            Label actionLabel = new Label();
            actionLabel.Text = "Cuando se detecte una amenaza:";
            actionLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            actionLabel.ForeColor = Theme.TextPrimary;
            actionLabel.BackColor = Theme.Surface;
            actionLabel.AutoSize = true;
            actionLabel.Location = new Point(0, 300);
            page.Controls.Add(actionLabel);

            _cboAction = new ComboBox();
            _cboAction.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboAction.Font = Theme.Ui(9f, FontStyle.Regular);
            _cboAction.Items.Add("Poner en cuarentena (recomendado)");
            _cboAction.Items.Add("Eliminar permanentemente");
            _cboAction.SelectedIndex = _settings.IsDeletePolicy ? 1 : 0;
            _cboAction.Location = new Point(232, 296);
            _cboAction.Width = 260;
            page.Controls.Add(_cboAction);

            Label intervalLabel = new Label();
            intervalLabel.Text = "Comprobar firmas cada:";
            intervalLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            intervalLabel.ForeColor = Theme.TextPrimary;
            intervalLabel.BackColor = Theme.Surface;
            intervalLabel.AutoSize = true;
            intervalLabel.Location = new Point(0, 340);
            page.Controls.Add(intervalLabel);

            _numInterval = new NumericUpDown();
            _numInterval.Minimum = 1;
            _numInterval.Maximum = 168;
            _numInterval.Value = Math.Max(1, Math.Min(168, _settings.UpdateIntervalHours));
            _numInterval.Font = Theme.Ui(9f, FontStyle.Regular);
            _numInterval.Location = new Point(232, 336);
            _numInterval.Width = 70;
            page.Controls.Add(_numInterval);

            Label hours = new Label();
            hours.Text = "horas";
            hours.Font = Theme.Ui(9f, FontStyle.Regular);
            hours.ForeColor = Theme.TextSecondary;
            hours.BackColor = Theme.Surface;
            hours.AutoSize = true;
            hours.Location = new Point(308, 340);
            page.Controls.Add(hours);

            Label portLabel = new Label();
            portLabel.Text = "Puerto local de clamd:";
            portLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            portLabel.ForeColor = Theme.TextPrimary;
            portLabel.BackColor = Theme.Surface;
            portLabel.AutoSize = true;
            portLabel.Location = new Point(0, 380);
            page.Controls.Add(portLabel);

            _numPort = new NumericUpDown();
            _numPort.Minimum = 1024;
            _numPort.Maximum = 65535;
            _numPort.Value = _settings.ClamdPort;
            _numPort.Font = Theme.Ui(9f, FontStyle.Regular);
            _numPort.Location = new Point(232, 376);
            _numPort.Width = 90;
            page.Controls.Add(_numPort);

            Label note = new Label();
            note.Text = "El servicio residente aplica estos cambios automáticamente en unos segundos.\n" +
                "ClamGuard y Windows Defender protegen a la vez: ClamGuard nunca desactiva Defender.";
            note.Font = Theme.Ui(8.5f, FontStyle.Regular);
            note.ForeColor = Theme.TextMuted;
            note.BackColor = Theme.Surface;
            note.AutoSize = false;
            note.Location = new Point(0, 424);
            note.Size = new Size(740, 56);
            page.Controls.Add(note);
        }

        private void BuildFoldersTab(TabPage page)
        {
            Label monitorLabel = SectionLabel("Protección residente: carpetas vigiladas", 0);
            page.Controls.Add(monitorLabel);

            Label monitorInfo = new Label();
            monitorInfo.Text = "Los archivos nuevos o modificados en estas carpetas se analizan en segundo plano.";
            monitorInfo.Font = Theme.Ui(8.5f, FontStyle.Regular);
            monitorInfo.ForeColor = Theme.TextSecondary;
            monitorInfo.BackColor = Theme.Surface;
            monitorInfo.AutoSize = false;
            monitorInfo.Location = new Point(0, 26);
            monitorInfo.Size = new Size(740, 20);
            page.Controls.Add(monitorInfo);

            _lstMonitor = new ListBox();
            _lstMonitor.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _lstMonitor.Location = new Point(0, 50);
            _lstMonitor.Size = new Size(620, 150);
            _lstMonitor.HorizontalScrollbar = true;
            _lstMonitor.IntegralHeight = false;
            for (int i = 0; i < _settings.MonitorPaths.Count; i++) _lstMonitor.Items.Add(_settings.MonitorPaths[i]);
            page.Controls.Add(_lstMonitor);

            AddFolderButtons(page, _lstMonitor, 48);

            page.Controls.Add(Divider(224));

            Label quickLabel = SectionLabel("Análisis rápido: carpetas habituales", 244);
            page.Controls.Add(quickLabel);

            Label quickInfo = new Label();
            quickInfo.Text = "Rutas que se analizan al pulsar «Análisis rápido».";
            quickInfo.Font = Theme.Ui(8.5f, FontStyle.Regular);
            quickInfo.ForeColor = Theme.TextSecondary;
            quickInfo.BackColor = Theme.Surface;
            quickInfo.AutoSize = false;
            quickInfo.Location = new Point(0, 270);
            quickInfo.Size = new Size(740, 20);
            page.Controls.Add(quickInfo);

            _lstQuick = new ListBox();
            _lstQuick.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _lstQuick.Location = new Point(0, 294);
            _lstQuick.Size = new Size(620, 130);
            _lstQuick.HorizontalScrollbar = true;
            _lstQuick.IntegralHeight = false;
            for (int i = 0; i < _settings.QuickScanPaths.Count; i++) _lstQuick.Items.Add(_settings.QuickScanPaths[i]);
            page.Controls.Add(_lstQuick);

            AddFolderButtons(page, _lstQuick, 292);

            Label note = new Label();
            note.Text = "Consejo: evita vigilar carpetas con millones de archivos temporales, como la caché de un navegador.";
            note.Font = Theme.Ui(8.25f, FontStyle.Regular);
            note.ForeColor = Theme.TextMuted;
            note.BackColor = Theme.Surface;
            note.AutoSize = true;
            note.Location = new Point(0, 440);
            page.Controls.Add(note);
        }

        private void AddFolderButtons(TabPage page, ListBox list, int top)
        {
            RoundedButton add = new RoundedButton();
            add.Text = "Agregar…";
            add.Style = ButtonStyle.Secondary;
            add.BackColor = Theme.Surface;
            add.Size = new Size(108, 32);
            add.Location = new Point(632, top);
            add.Click += delegate
            {
                using (FolderBrowserDialog dialog = new FolderBrowserDialog())
                {
                    dialog.Description = "Selecciona una carpeta";
                    dialog.ShowNewFolderButton = false;
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    string full;
                    try { full = Path.GetFullPath(dialog.SelectedPath).TrimEnd('\\'); }
                    catch { return; }
                    for (int i = 0; i < list.Items.Count; i++)
                    {
                        if (string.Equals(list.Items[i].ToString(), full, StringComparison.OrdinalIgnoreCase)) return;
                    }
                    list.Items.Add(full);
                }
            };
            page.Controls.Add(add);

            RoundedButton remove = new RoundedButton();
            remove.Text = "Quitar";
            remove.Style = ButtonStyle.Ghost;
            remove.BackColor = Theme.Surface;
            remove.Size = new Size(108, 32);
            remove.Location = new Point(632, top + 40);
            remove.Click += delegate
            {
                if (list.SelectedIndex >= 0) list.Items.RemoveAt(list.SelectedIndex);
            };
            page.Controls.Add(remove);
        }

        private CheckBox _chkPua;
        private CheckBox _chkAntiRansomware;
        private CheckBox _chkSchedule;
        private ComboBox _cboScheduleDay;
        private NumericUpDown _numScheduleHour;
        private ListBox _lstExcluded;
        private TextBox _txtExtensions;
        private TextBox _txtSignatureUrls;
        private CheckBox _chkContextMenu;
        private ComboBox _cboLanguage;
        private NumericUpDown _numQuarantineDays;
        private NumericUpDown _numQuarantineMB;
        private NumericUpDown _numThreads;
        private CheckBox _chkLowPrivilege;
        private CheckBox _chkAllProfiles;
        private ListBox _lstCustomSignatures;

        private CheckBox MakeOption(string text, bool value, int top)
        {
            CheckBox box = new CheckBox();
            box.Text = text;
            box.Checked = value;
            box.Font = Theme.Ui(9f, FontStyle.Regular);
            box.ForeColor = Theme.TextPrimary;
            box.BackColor = Theme.Surface;
            box.AutoSize = true;
            box.Location = new Point(0, top);
            return box;
        }

        private static Label Hint(string text, int top, int height)
        {
            Label label = new Label();
            label.Text = text;
            label.Font = Theme.Ui(8.5f, FontStyle.Regular);
            label.ForeColor = Theme.TextSecondary;
            label.BackColor = Theme.Surface;
            label.AutoSize = false;
            label.Location = new Point(0, top);
            label.Size = new Size(740, height);
            return label;
        }

        private void BuildAdvancedTab(TabPage page)
        {
            // --- Detección
            page.Controls.Add(SectionLabel("Detección", 0));
            _chkPua = MakeOption("Detectar aplicaciones potencialmente no deseadas (PUA: adware, toolbars, mineros…).",
                _settings.DetectPua, 28);
            page.Controls.Add(_chkPua);
            page.Controls.Add(Hint("Puede producir más falsos positivos. Las firmas y reglas YARA importadas se cargan junto a las oficiales.", 52, 20));

            // Todo lo que sigue se desplaza hacia abajo para dejar sitio a la casilla.
            _chkAntiRansomware = MakeOption("Protección anti-ransomware (archivos trampa): corta el programa que intente cifrarlos.",
                _settings.AntiRansomwareEnabled, 80);
            page.Controls.Add(_chkAntiRansomware);
            int shiftFrom = page.Controls.Count;

            // --- Análisis programado
            page.Controls.Add(SectionLabel("Análisis programado", 86));
            _chkSchedule = MakeOption("Ejecutar un análisis rápido automáticamente (lo hace el servicio residente):",
                _settings.ScheduledScanEnabled, 114);
            page.Controls.Add(_chkSchedule);

            _cboScheduleDay = new ComboBox();
            _cboScheduleDay.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboScheduleDay.Font = Theme.Ui(9f, FontStyle.Regular);
            _cboScheduleDay.Items.AddRange(new object[] { "Todos los días", "Lunes", "Martes", "Miércoles", "Jueves", "Viernes", "Sábado", "Domingo" });
            _cboScheduleDay.SelectedIndex = Math.Max(0, Math.Min(7, _settings.ScheduledScanDay));
            _cboScheduleDay.Location = new Point(20, 142);
            _cboScheduleDay.Width = 160;
            page.Controls.Add(_cboScheduleDay);

            Label at = new Label();
            at.Text = "a las";
            at.Font = Theme.Ui(9f, FontStyle.Regular);
            at.BackColor = Theme.Surface;
            at.AutoSize = true;
            at.Location = new Point(190, 145);
            page.Controls.Add(at);

            _numScheduleHour = new NumericUpDown();
            _numScheduleHour.Minimum = 0;
            _numScheduleHour.Maximum = 23;
            _numScheduleHour.Value = Math.Max(0, Math.Min(23, _settings.ScheduledScanHour));
            _numScheduleHour.Font = Theme.Ui(9f, FontStyle.Regular);
            _numScheduleHour.Location = new Point(230, 142);
            _numScheduleHour.Width = 60;
            page.Controls.Add(_numScheduleHour);

            Label hoursLabel = new Label();
            hoursLabel.Text = ":00 h (si el equipo estaba apagado, se hace en las 6 horas siguientes)";
            hoursLabel.Font = Theme.Ui(8.5f, FontStyle.Regular);
            hoursLabel.ForeColor = Theme.TextSecondary;
            hoursLabel.BackColor = Theme.Surface;
            hoursLabel.AutoSize = true;
            hoursLabel.Location = new Point(296, 145);
            page.Controls.Add(hoursLabel);

            // --- Exclusiones
            page.Controls.Add(SectionLabel("Exclusiones", 182));
            page.Controls.Add(Hint("Carpetas que no se analizan (ni en tiempo real, ni en los análisis). Úsalas con cuidado.", 208, 20));
            _lstExcluded = new ListBox();
            _lstExcluded.Font = Theme.Ui(9f, FontStyle.Regular);
            _lstExcluded.Location = new Point(0, 232);
            _lstExcluded.Size = new Size(620, 84);
            _lstExcluded.IntegralHeight = false;
            for (int i = 0; i < _settings.ExcludedPaths.Count; i++) _lstExcluded.Items.Add(_settings.ExcludedPaths[i]);
            page.Controls.Add(_lstExcluded);
            AddFolderButtons(page, _lstExcluded, 232);

            Label extLabel = new Label();
            extLabel.Text = "Extensiones excluidas (separadas por comas, p. ej. .iso, .vhdx):";
            extLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            extLabel.BackColor = Theme.Surface;
            extLabel.AutoSize = true;
            extLabel.Location = new Point(0, 326);
            page.Controls.Add(extLabel);
            _txtExtensions = new TextBox();
            _txtExtensions.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtExtensions.Location = new Point(0, 348);
            _txtExtensions.Width = 620;
            _txtExtensions.Text = string.Join(", ", _settings.ExcludedExtensions.ToArray());
            page.Controls.Add(_txtExtensions);

            // --- Firmas adicionales
            page.Controls.Add(SectionLabel("Firmas adicionales", 388));
            page.Controls.Add(Hint("URL https de bases de firmas de terceros (una por línea, terminadas en .ndb, .hdb, .ldb, .yar…). " +
                "freshclam las descarga junto a las oficiales. Usa solo fuentes de confianza.", 414, 34));
            _txtSignatureUrls = new TextBox();
            _txtSignatureUrls.Multiline = true;
            _txtSignatureUrls.ScrollBars = ScrollBars.Vertical;
            _txtSignatureUrls.Font = Theme.Ui(9f, FontStyle.Regular);
            _txtSignatureUrls.Location = new Point(0, 452);
            _txtSignatureUrls.Size = new Size(620, 60);
            _txtSignatureUrls.Text = string.Join("\r\n", _settings.ExtraSignatureUrls.ToArray());
            page.Controls.Add(_txtSignatureUrls);

            Label customLabel = new Label();
            customLabel.Text = "Archivos de firmas o reglas YARA importados:";
            customLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            customLabel.BackColor = Theme.Surface;
            customLabel.AutoSize = true;
            customLabel.Location = new Point(0, 522);
            page.Controls.Add(customLabel);
            _lstCustomSignatures = new ListBox();
            _lstCustomSignatures.Font = Theme.Ui(9f, FontStyle.Regular);
            _lstCustomSignatures.Location = new Point(0, 544);
            _lstCustomSignatures.Size = new Size(620, 64);
            _lstCustomSignatures.IntegralHeight = false;
            page.Controls.Add(_lstCustomSignatures);
            ReloadCustomSignatures();

            RoundedButton import = new RoundedButton();
            import.Text = "Importar…";
            import.Style = ButtonStyle.Secondary;
            import.BackColor = Theme.Surface;
            import.Size = new Size(108, 32);
            import.Location = new Point(632, 544);
            import.Click += delegate
            {
                using (OpenFileDialog dialog = new OpenFileDialog())
                {
                    dialog.Filter = "Firmas ClamAV y reglas YARA|*.ndb;*.hdb;*.hsb;*.ldb;*.cdb;*.yar;*.yara;*.ign2;*.fp;*.sfp;*.mdb;*.msb|Todos (*.*)|*.*";
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    string error;
                    if (!CustomSignatures.Import(dialog.FileName, out error))
                        Msg.Show(this, error, "Importar firmas", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    else
                    {
                        ReloadCustomSignatures();
                        ReloadEngineSignatures();
                    }
                }
            };
            page.Controls.Add(import);

            RoundedButton removeSig = new RoundedButton();
            removeSig.Text = "Quitar";
            removeSig.Style = ButtonStyle.Ghost;
            removeSig.BackColor = Theme.Surface;
            removeSig.Size = new Size(108, 32);
            removeSig.Location = new Point(632, 580);
            removeSig.Click += delegate
            {
                if (_lstCustomSignatures.SelectedIndex < 0) return;
                string error;
                if (!CustomSignatures.Remove(_lstCustomSignatures.SelectedItem.ToString(), out error))
                    Msg.Show(this, error, "Quitar firmas", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                ReloadCustomSignatures();
                ReloadEngineSignatures();
            };
            page.Controls.Add(removeSig);

            // --- Integración
            page.Controls.Add(SectionLabel("Integración con Windows", 624));
            _chkContextMenu = MakeOption("Añadir «Analizar con ClamGuard» al menú contextual del Explorador (archivos, carpetas y unidades).",
                _settings.ContextMenuEnabled, 652);
            page.Controls.Add(_chkContextMenu);
            page.Controls.Add(Hint("Como ClamGuard necesita permisos de administrador, Windows pedirá confirmación (UAC) si la ventana no está abierta.", 676, 20));

            // El nombre de cada idioma se escribe en ese idioma y no se traduce.
            Label languageLabel = new Label();
            languageLabel.Text = "Idioma / Language:";
            languageLabel.Font = Theme.Ui(9f, FontStyle.Regular);
            languageLabel.BackColor = Theme.Surface;
            languageLabel.AutoSize = true;
            languageLabel.Location = new Point(0, 714);
            page.Controls.Add(languageLabel);

            _cboLanguage = new ComboBox();
            _cboLanguage.DropDownStyle = ComboBoxStyle.DropDown;
            _cboLanguage.Font = Theme.Ui(9f, FontStyle.Regular);
            _cboLanguage.Items.AddRange(new object[] { "Español", "English" });
            _cboLanguage.SelectedIndex = string.Equals(_settings.Language, L10n.English, StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            _cboLanguage.DropDownStyle = ComboBoxStyle.DropDownList;
            _cboLanguage.Location = new Point(140, 710);
            _cboLanguage.Width = 140;
            page.Controls.Add(_cboLanguage);

            // --- Residente y cuarentena
            page.Controls.Add(SectionLabel("Residente y cuarentena", 752));
            _chkAllProfiles = MakeOption("Vigilar también Escritorio, Descargas, Documentos y temporal de todos los usuarios del equipo.",
                _settings.MonitorAllProfiles, 780);
            page.Controls.Add(_chkAllProfiles);
            _chkLowPrivilege = MakeOption("Ejecutar el motor con una cuenta de pocos privilegios (LocalService) en lugar de SYSTEM (recomendado).",
                _settings.ClamdLowPrivilege, 806);
            page.Controls.Add(_chkLowPrivilege);
            // El arranque con Windows es obligatorio: se muestra marcado y sin
            // poder desactivarlo (ClamGuard lo vuelve a registrar en cada apertura).
            CheckBox trayLogon = MakeOption("Iniciar ClamGuard automáticamente con Windows, en la bandeja (sin aviso de UAC).",
                true, 832);
            trayLogon.Enabled = false;
            page.Controls.Add(trayLogon);

            _numThreads = AddNumber(page, "Hilos de análisis del residente:", 1, 8, _settings.ScanThreads, 866, string.Empty);
            _numQuarantineDays = AddNumber(page, "Borrar de la cuarentena tras:", 0, 3650, _settings.QuarantineMaxDays, 898,
                "días (0 = nunca)");
            _numQuarantineMB = AddNumber(page, "Espacio máximo de la cuarentena:", 100, 102400, _settings.QuarantineMaxTotalMB, 930,
                "MB (se borran los más antiguos)");

            RoundedButton allowed = new RoundedButton();
            allowed.Text = "Archivos marcados como seguros…";
            allowed.Style = ButtonStyle.Secondary;
            allowed.BackColor = Theme.Surface;
            allowed.Size = new Size(250, 32);
            allowed.Location = new Point(0, 964);
            allowed.Click += delegate
            {
                using (AllowListDialog dialog = new AllowListDialog()) dialog.ShowDialog(this);
            };
            page.Controls.Add(allowed);

            Panel spacer = new Panel();
            spacer.Location = new Point(0, 1010);
            spacer.Size = new Size(10, 10);
            spacer.BackColor = Theme.Surface;
            page.Controls.Add(spacer);

            const int antiRansomwareRowHeight = 30;
            for (int i = shiftFrom; i < page.Controls.Count; i++)
                page.Controls[i].Top += antiRansomwareRowHeight;
        }

        private static NumericUpDown AddNumber(TabPage page, string label, int min, int max, int value, int top, string unit)
        {
            Label text = new Label();
            text.Text = label;
            text.Font = Theme.Ui(9f, FontStyle.Regular);
            text.BackColor = Theme.Surface;
            text.AutoSize = true;
            text.Location = new Point(0, top + 3);
            page.Controls.Add(text);

            NumericUpDown number = new NumericUpDown();
            number.Minimum = min;
            number.Maximum = max;
            number.Value = Math.Max(min, Math.Min(max, value));
            number.Font = Theme.Ui(9f, FontStyle.Regular);
            number.Location = new Point(260, top);
            number.Width = 90;
            page.Controls.Add(number);

            if (!string.IsNullOrEmpty(unit))
            {
                Label unitLabel = new Label();
                unitLabel.Text = unit;
                unitLabel.Font = Theme.Ui(8.5f, FontStyle.Regular);
                unitLabel.ForeColor = Theme.TextSecondary;
                unitLabel.BackColor = Theme.Surface;
                unitLabel.AutoSize = true;
                unitLabel.Location = new Point(358, top + 3);
                page.Controls.Add(unitLabel);
            }
            return number;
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

        private void BuildMaintenanceTab(TabPage page)
        {
            Label serviceLabel = SectionLabel("Servicio residente", 0);
            page.Controls.Add(serviceLabel);

            _lblServiceState = new Label();
            _lblServiceState.Font = Theme.Ui(9f, FontStyle.Regular);
            _lblServiceState.ForeColor = Theme.TextSecondary;
            _lblServiceState.BackColor = Theme.Surface;
            _lblServiceState.AutoSize = false;
            _lblServiceState.Location = new Point(0, 30);
            _lblServiceState.Size = new Size(740, 24);
            page.Controls.Add(_lblServiceState);
            UpdateServiceState();

            RoundedButton start = new RoundedButton();
            start.Text = "Iniciar";
            start.Style = ButtonStyle.Secondary;
            start.BackColor = Theme.Surface;
            start.Size = new Size(100, 34);
            start.Location = new Point(0, 62);
            start.Click += delegate { ServiceAction(true); };
            page.Controls.Add(start);

            RoundedButton stop = new RoundedButton();
            stop.Text = "Detener";
            stop.Style = ButtonStyle.Secondary;
            stop.BackColor = Theme.Surface;
            stop.Size = new Size(100, 34);
            stop.Location = new Point(110, 62);
            stop.Click += delegate { ServiceAction(false); };
            page.Controls.Add(stop);

            RoundedButton refresh = new RoundedButton();
            refresh.Text = "Actualizar estado";
            refresh.Style = ButtonStyle.Ghost;
            refresh.BackColor = Theme.Surface;
            refresh.Size = new Size(132, 34);
            refresh.Location = new Point(220, 62);
            refresh.Click += delegate { UpdateServiceState(); };
            page.Controls.Add(refresh);

            page.Controls.Add(Divider(122));

            Label maintenance = SectionLabel("Datos y registros", 142);
            page.Controls.Add(maintenance);

            RoundedButton logs = new RoundedButton();
            logs.Text = "Abrir registros";
            logs.Style = ButtonStyle.Secondary;
            logs.BackColor = Theme.Surface;
            logs.Size = new Size(140, 34);
            logs.Location = new Point(0, 172);
            logs.Click += delegate { ShowDataFolder(AppPaths.LogsDir); };
            page.Controls.Add(logs);

            RoundedButton data = new RoundedButton();
            data.Text = "Abrir carpeta de datos";
            data.Style = ButtonStyle.Secondary;
            data.BackColor = Theme.Surface;
            data.Size = new Size(170, 34);
            data.Location = new Point(150, 172);
            data.Click += delegate { ShowDataFolder(AppPaths.DataDir); };
            page.Controls.Add(data);

            RoundedButton quarantine = new RoundedButton();
            quarantine.Text = "Abrir cuarentena";
            quarantine.Style = ButtonStyle.Secondary;
            quarantine.BackColor = Theme.Surface;
            quarantine.Size = new Size(150, 34);
            quarantine.Location = new Point(330, 172);
            quarantine.Click += delegate
            {
                using (QuarantineDialog dialog = new QuarantineDialog()) dialog.ShowDialog(this);
            };
            page.Controls.Add(quarantine);

            page.Controls.Add(Divider(230));

            Label danger = SectionLabel("Desinstalación", 250);
            page.Controls.Add(danger);

            Label dangerInfo = new Label();
            dangerInfo.Text = "«Desinstalar servicio residente» solo detiene la protección y quita el arranque automático.\n" +
                "Para borrar también el motor ClamAV, las firmas, los registros, la configuración y la cuarentena, " +
                "usa «Desinstalar ClamGuard por completo…».";
            dangerInfo.Font = Theme.Ui(8.5f, FontStyle.Regular);
            dangerInfo.ForeColor = Theme.TextSecondary;
            dangerInfo.BackColor = Theme.Surface;
            dangerInfo.AutoSize = false;
            dangerInfo.Location = new Point(0, 274);
            dangerInfo.Size = new Size(740, 60);
            page.Controls.Add(dangerInfo);

            RoundedButton uninstall = new RoundedButton();
            uninstall.Text = "Desinstalar servicio residente";
            uninstall.Style = ButtonStyle.Secondary;
            uninstall.BackColor = Theme.Surface;
            uninstall.Size = new Size(220, 36);
            uninstall.Location = new Point(0, 342);
            uninstall.Click += Uninstall_Click;
            page.Controls.Add(uninstall);

            RoundedButton fullUninstall = new RoundedButton();
            fullUninstall.Text = "Desinstalar ClamGuard por completo…";
            fullUninstall.Style = ButtonStyle.Danger;
            fullUninstall.BackColor = Theme.Surface;
            fullUninstall.Size = new Size(300, 36);
            fullUninstall.Location = new Point(232, 342);
            fullUninstall.Click += FullUninstall_Click;
            page.Controls.Add(fullUninstall);

            Label fullUninstallInfo = new Label();
            fullUninstallInfo.Text = "La desinstalación completa elimina el programa, el motor ClamAV, los datos y la cuarentena.";
            fullUninstallInfo.Font = Theme.Ui(8.25f, FontStyle.Regular);
            fullUninstallInfo.ForeColor = Theme.TextMuted;
            fullUninstallInfo.BackColor = Theme.Surface;
            fullUninstallInfo.AutoSize = false;
            fullUninstallInfo.Location = new Point(0, 388);
            fullUninstallInfo.Size = new Size(740, 20);
            page.Controls.Add(fullUninstallInfo);
        }

        private void FullUninstall_Click(object sender, EventArgs e)
        {
            _requestUninstall = true;
            DialogResult = DialogResult.Cancel;
            Close();
        }

        private static Label SectionLabel(string text, int top)
        {
            Label label = new Label();
            label.Text = text;
            label.Font = Theme.Ui(10f, FontStyle.Bold);
            label.ForeColor = Theme.TextPrimary;
            label.BackColor = Theme.Surface;
            label.AutoSize = true;
            label.Location = new Point(0, top);
            return label;
        }

        private static Panel Divider(int top)
        {
            Panel panel = new Panel();
            panel.BackColor = Theme.Border;
            panel.Location = new Point(0, top);
            panel.Size = new Size(740, 1);
            // Sin anclaje a la derecha: la pestaña crece después de crearse y la línea
            // acababa midiendo más que la ventana.
            panel.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            return panel;
        }

        private void UpdateEngineInfo()
        {
            string dir = AppPaths.FindClamAvDirectory(_txtClamDir.Text);
            if (dir == null)
            {
                _lblEngineInfo.Text = "No se detecta una instalación válida de ClamAV.";
                _lblEngineInfo.ForeColor = Theme.Warning;
            }
            else
            {
                EngineInfo info = ClamAv.QueryEngine(_settings);
                _lblEngineInfo.Text = "Detectado: " + dir +
                    (string.IsNullOrEmpty(info.Version) ? string.Empty : "  ·  versión " + info.Version);
                _lblEngineInfo.ForeColor = Theme.Success;
            }
        }

        private void UpdateServiceState()
        {
            if (_lblServiceState == null) return;
            ResidentState state = ResidentService.GetState();
            _lblServiceState.Text = "Estado actual: " + ResidentService.DescribeState(state) +
                (state == ResidentState.NotInstalled ? "  ·  se instala desde la ventana principal." : string.Empty);
            _lblServiceState.ForeColor = state == ResidentState.Running ? Theme.Success : Theme.TextSecondary;
        }

        // Arrancar el servicio puede tardar hasta 2 minutos: se hace fuera del hilo
        // de la interfaz para que la ventana no deje de responder.
        private async void ServiceAction(bool start)
        {
            UseWaitCursor = true;
            Enabled = false;
            string error = string.Empty;
            bool ok = false;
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
            if (IsDisposed) return;
            Enabled = true;
            UseWaitCursor = false;
            if (!ok && !string.IsNullOrEmpty(error))
                Msg.Show(this, error, "Servicio residente", MessageBoxButtons.OK, MessageBoxIcon.Error);
            UpdateServiceState();
        }

        private async void Uninstall_Click(object sender, EventArgs e)
        {
            if (ResidentService.GetState() == ResidentState.NotInstalled)
            {
                Msg.Show(this, "El servicio residente no está instalado.", "Desinstalar",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult confirm = Msg.Show(this,
                "Se detendrá y eliminará el servicio residente de ClamGuard.\n\n" +
                "Se volverá a activar automáticamente la próxima vez que se abra ClamGuard o al iniciar sesión.\n\n¿Continuar?",
                "Desinstalar protección residente", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            UseWaitCursor = true;
            Enabled = false;
            string error = string.Empty;
            bool ok = false;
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
            if (IsDisposed) return;
            Enabled = true;
            UseWaitCursor = false;
            if (!ok)
                Msg.Show(this, error, "Desinstalar", MessageBoxButtons.OK, MessageBoxIcon.Error);
            UpdateServiceState();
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
                using (DataFolderDialog dialog = new DataFolderDialog(path)) dialog.ShowDialog(this);
            }
            catch (Exception ex)
            {
                Msg.Show(this, ex.Message, "Abrir carpeta", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void Save_Click(object sender, EventArgs e)
        {
            string dir = AppPaths.NormalizeDirectory(_txtClamDir.Text);
            if (!string.IsNullOrEmpty(_txtClamDir.Text) && !AppPaths.IsValidClamAvDir(dir, false))
            {
                DialogResult answer = Msg.Show(this,
                    "La carpeta indicada no contiene clamscan.exe ni freshclam.exe.\n\n¿Guardar de todos modos?",
                    "Ruta de ClamAV", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                if (answer != DialogResult.Yes) return;
            }
            else if (dir != null && !AppPaths.IsTrustedClamAvDir(dir))
            {
                Msg.Show(this,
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
            _settings.OnAccessEnabled = _chkOnAccess.Checked;
            _settings.ScanRemovableDrives = _chkRemovable.Checked;
            _settings.MaxScanFileSizeMB = (int)_numMaxFile.Value;
            _settings.QuarantineAction = _cboAction.SelectedIndex == 1 ? "delete" : "quarantine";
            _settings.UpdateIntervalHours = (int)_numInterval.Value;
            _settings.ClamdPort = (int)_numPort.Value;

            _settings.DetectPua = _chkPua.Checked;
            _settings.AntiRansomwareEnabled = _chkAntiRansomware.Checked;
            _settings.ScheduledScanEnabled = _chkSchedule.Checked;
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
                Msg.Show(this, "Se ignoran estas URL porque no son https o no terminan en una extensión de firmas:\n\n" +
                    string.Join("\n", rejected.ToArray()), "Firmas adicionales", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            _settings.ExtraSignatureUrls = urls;

            bool menuChanged = _settings.ContextMenuEnabled != _chkContextMenu.Checked;
            _settings.ContextMenuEnabled = _chkContextMenu.Checked;
            if (menuChanged)
            {
                string menuError;
                if (!ExplorerMenu.Apply(_settings.ContextMenuEnabled, out menuError))
                    Msg.Show(this, "No se pudo cambiar el menú contextual: " + menuError, "Configuración",
                        MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }

            _settings.MonitorAllProfiles = _chkAllProfiles.Checked;
            _settings.ClamdLowPrivilege = _chkLowPrivilege.Checked;
            _settings.ScanThreads = (int)_numThreads.Value;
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
                // Se muestra en los dos idiomas porque aún no se ha aplicado el nuevo.
                MessageBox.Show(this,
                    "Reinicia ClamGuard para aplicar el nuevo idioma.\n\nRestart ClamGuard to apply the new language.",
                    "ClamGuard", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }

            DialogResult = DialogResult.OK;
            Close();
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
    }
}
