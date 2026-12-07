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
    /// <summary>
    /// Configuración de ClamGuard.
    /// </summary>
    /// <summary>
    /// Desinstalación completa: programa, servicio, motor ClamAV, datos,
    /// registros y cuarentena.
    /// </summary>
    public sealed class UninstallDialog : Form
    {
        private readonly AppSettings _settings;
        private readonly string _engineDir;
        private readonly string _productCode;
        private CheckBox _chkService;
        private CheckBox _chkEngine;
        private CheckBox _chkData;
        private CheckBox _chkQuarantine;
        private CheckBox _chkAppFiles;
        private Label _lblFootprint;
        private Label _lblStage;
        private ProgressBarEx _bar;
        private RoundedButton _btnCancel;
        private RoundedButton _btnUninstall;
        private bool _engineAvailable;
        private bool _running;
        private bool _completed;

        public UninstallDialog(AppSettings settings)
        {
            _settings = settings == null ? AppSettings.Load() : settings;
            _engineDir = AppPaths.FindClamAvDirectory(_settings.ClamAvDirectory);
            _productCode = Uninstaller.FindClamAvProductCode();
            BuildUi();
        }

        public bool Completed { get { return _completed; } }

        private void BuildUi()
        {
            Text = "Desinstalar ClamGuard";
            ClientSize = new Size(720, 630);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);

            IconBadge badge = new IconBadge();
            badge.Glyph = Theme.GlyphWarning;
            badge.BadgeColor = Theme.DangerSoft;
            badge.GlyphColor = Theme.Danger;
            badge.BackColor = Theme.Surface;
            badge.Size = new Size(44, 44);
            badge.Location = new Point(24, 20);
            Controls.Add(badge);

            Label title = new Label();
            title.Text = "Desinstalar ClamGuard";
            title.Font = Theme.Ui(14f, FontStyle.Bold);
            title.ForeColor = Theme.TextPrimary;
            title.BackColor = Theme.Surface;
            title.AutoSize = true;
            title.Location = new Point(82, 16);
            Controls.Add(title);

            Label subtitle = new Label();
            subtitle.Text = "Elimina el programa, el motor ClamAV y los archivos que deja en el equipo.";
            subtitle.Font = Theme.Ui(8.75f, FontStyle.Regular);
            subtitle.ForeColor = Theme.TextSecondary;
            subtitle.BackColor = Theme.Surface;
            subtitle.AutoSize = true;
            subtitle.Location = new Point(84, 44);
            Controls.Add(subtitle);

            CardPanel warning = new CardPanel();
            warning.FillColor = Theme.DangerSoft;
            warning.BorderColor = Theme.DangerBorder;
            warning.BackColor = Theme.Surface;
            warning.CornerRadius = 10;
            warning.Location = new Point(24, 86);
            warning.Size = new Size(672, 82);
            Controls.Add(warning);

            Label warningTitle = new Label();
            warningTitle.Text = "Esta acción no se puede deshacer";
            warningTitle.Font = Theme.Ui(9.5f, FontStyle.Bold);
            warningTitle.ForeColor = Theme.Danger;
            warningTitle.BackColor = Theme.DangerSoft;
            warningTitle.AutoSize = true;
            warningTitle.Location = new Point(16, 12);
            warning.Controls.Add(warningTitle);

            Label warningText = new Label();
            warningText.Text = "La cuarentena puede contener archivos maliciosos. Si necesitas conservarlos, " +
                "restáuralos antes de continuar. La eliminación de la cuarentena es permanente.";
            warningText.Font = Theme.Ui(8.5f, FontStyle.Regular);
            warningText.ForeColor = Theme.TextSecondary;
            warningText.BackColor = Theme.DangerSoft;
            warningText.AutoSize = false;
            warningText.Location = new Point(16, 34);
            warningText.Size = new Size(640, 40);
            warning.Controls.Add(warningText);

            Label section = new Label();
            section.Text = "Qué se eliminará";
            section.Font = Theme.Ui(10f, FontStyle.Bold);
            section.ForeColor = Theme.TextPrimary;
            section.BackColor = Theme.Surface;
            section.AutoSize = true;
            section.Location = new Point(24, 184);
            Controls.Add(section);

            bool serviceInstalled = ResidentService.IsInstalled();
            _chkService = MakeCheck(
                serviceInstalled
                    ? "Servicio residente: detenerlo y quitar el arranque automático (obligatorio)."
                    : "Servicio residente: no está instalado (se omite).",
                212, true);
            _chkService.Checked = true;
            _chkService.Enabled = false;
            Controls.Add(_chkService);

            _engineAvailable = !string.IsNullOrEmpty(_productCode) ||
                !string.IsNullOrEmpty(_engineDir);
            _chkEngine = MakeCheck(
                _engineAvailable
                    ? "Motor ClamAV: desinstalarlo con su instalador oficial (MSI)."
                    : "Motor ClamAV: no se detectó una instalación.",
                240, _engineAvailable);
            Controls.Add(_chkEngine);

            _chkData = MakeCheck(
                "Registros, firmas, configuración, descargas y carpeta de datos.",
                268, true);
            Controls.Add(_chkData);

            int quarantineCount = Uninstaller.QuarantineCount();
            _chkQuarantine = MakeCheck(
                "Cuarentena: " + quarantineCount + " archivo(s) cifrado(s).",
                296, true);
            Controls.Add(_chkQuarantine);

            _chkAppFiles = MakeCheck(
                "Archivos del programa: ClamGuard.exe, README y paquete ZIP.",
                324, true);
            Controls.Add(_chkAppFiles);

            _lblFootprint = new Label();
            _lblFootprint.Font = Theme.Ui(8.5f, FontStyle.Regular);
            _lblFootprint.ForeColor = Theme.TextMuted;
            _lblFootprint.BackColor = Theme.Surface;
            _lblFootprint.AutoSize = false;
            _lblFootprint.Location = new Point(24, 360);
            _lblFootprint.Size = new Size(672, 52);
            Controls.Add(_lblFootprint);
            UpdateFootprint();

            _lblStage = new Label();
            _lblStage.Text = "Preparando…";
            _lblStage.Font = Theme.Ui(9.25f, FontStyle.Bold);
            _lblStage.ForeColor = Theme.TextPrimary;
            _lblStage.BackColor = Theme.Surface;
            _lblStage.AutoSize = false;
            _lblStage.Location = new Point(24, 426);
            _lblStage.Size = new Size(672, 22);
            _lblStage.Visible = false;
            Controls.Add(_lblStage);

            _bar = new ProgressBarEx();
            _bar.BackColor = Theme.Surface;
            _bar.Location = new Point(24, 452);
            _bar.Size = new Size(672, 8);
            _bar.IsIndeterminate = true;
            _bar.Visible = false;
            Controls.Add(_bar);

            Label note = new Label();
            note.Text = "Al continuar se cerrará ClamGuard. Los archivos que estén en uso se " +
                "borrarán mediante un proceso auxiliar después del cierre.";
            note.Font = Theme.Ui(8.5f, FontStyle.Regular);
            note.ForeColor = Theme.TextMuted;
            note.BackColor = Theme.Surface;
            note.AutoSize = false;
            note.Location = new Point(24, 476);
            note.Size = new Size(672, 40);
            Controls.Add(note);

            _btnCancel = new RoundedButton();
            _btnCancel.Text = "Cancelar";
            _btnCancel.Style = ButtonStyle.Secondary;
            _btnCancel.BackColor = Theme.Surface;
            _btnCancel.Size = new Size(104, 38);
            _btnCancel.Location = new Point(424, 552);
            _btnCancel.Click += delegate { Close(); };
            Controls.Add(_btnCancel);

            _btnUninstall = new RoundedButton();
            _btnUninstall.Text = "Desinstalar todo";
            _btnUninstall.Style = ButtonStyle.Danger;
            _btnUninstall.BackColor = Theme.Surface;
            _btnUninstall.Size = new Size(168, 38);
            _btnUninstall.Location = new Point(528, 552);
            _btnUninstall.Click += Uninstall_Click;
            Controls.Add(_btnUninstall);

            CancelButton = _btnCancel;
        }

        private CheckBox MakeCheck(string text, int top, bool enabled)
        {
            CheckBox box = new CheckBox();
            box.Text = text;
            box.Font = Theme.Ui(9f, FontStyle.Regular);
            box.ForeColor = enabled ? Theme.TextPrimary : Theme.TextMuted;
            box.BackColor = Theme.Surface;
            box.AutoSize = false;
            box.Size = new Size(672, 24);
            box.Location = new Point(24, top);
            box.Checked = enabled;
            box.Enabled = enabled;
            return box;
        }

        private void UpdateFootprint()
        {
            long dataSize = Uninstaller.DirectorySize(AppPaths.DataDir);
            long appSize = Uninstaller.EstimateAppSize();
            long engineSize = _engineDir == null ? 0 : Uninstaller.DirectorySize(_engineDir);
            int quarantine = Uninstaller.QuarantineCount();

            string engineText = _engineDir == null
                ? "no detectado"
                : _engineDir + (engineSize > 0 ? " (" + ClamAv.FormatBytes(engineSize) + ")" : string.Empty);

            _lblFootprint.Text =
                "Datos: " + ClamAv.FormatBytes(dataSize) +
                "  ·  Cuarentena: " + quarantine + " archivo(s)" +
                "  ·  Programa: " + ClamAv.FormatBytes(appSize) + Environment.NewLine +
                "Motor: " + engineText;

            if (Uninstaller.IsTestMode)
                _lblFootprint.Text += Environment.NewLine +
                    "Modo de prueba: no se modificarán el servicio, Windows Defender, el motor ni los archivos del programa.";
            else if (Uninstaller.IsDevelopmentTree())
                _lblFootprint.Text += Environment.NewLine +
                    "Carpeta de desarrollo detectada: los archivos del programa no se borrarán automáticamente.";
        }

        private async void Uninstall_Click(object sender, EventArgs e)
        {
            if (_running) return;

            UninstallOptions options = new UninstallOptions();
            options.RemoveService = true;
            options.RemoveEngine = _chkEngine.Checked;
            options.RemoveData = _chkData.Checked;
            options.RemoveQuarantine = _chkQuarantine.Checked;
            options.RemoveAppFiles = _chkAppFiles.Checked;

            string message = "Se eliminarán los elementos seleccionados y ClamGuard se cerrará.\n\n";
            if (options.RemoveQuarantine && Uninstaller.QuarantineCount() > 0)
                message += "La cuarentena contiene archivos cifrados que se borrarán de forma permanente.\n\n";
            if (options.RemoveEngine)
                message += "Si ClamAV ya estaba instalado antes de ClamGuard, también se desinstalará.\n\n";
            message += "¿Deseas continuar?";

            DialogResult confirm = Msg.Show(this, message, "Confirmar desinstalación",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            _running = true;
            SetRunning(true);

            UninstallReport report = null;
            try
            {
                Progress<UninstallProgress> progress = new Progress<UninstallProgress>(OnProgress);
                report = await Task.Run(delegate
                {
                    return Uninstaller.Run(options, _settings, progress, CancellationToken.None,
                        new Action<LogLevel, string>(Log));
                });
            }
            catch (Exception ex)
            {
                report = new UninstallReport();
                report.AddError("Error inesperado: " + ex.Message);
            }

            SetRunning(false);
            _running = false;

            string text = report == null
                ? "No se pudo completar la desinstalación."
                : report.ToMessage();
            Msg.Show(this, text,
                report != null && report.Success ? "Desinstalación completada" : "Desinstalación con avisos",
                MessageBoxButtons.OK,
                report != null && report.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);

            _completed = report != null && report.Errors.Count == 0;
            DialogResult = _completed ? DialogResult.OK : DialogResult.Cancel;
            Close();
        }

        private void SetRunning(bool running)
        {
            _chkEngine.Enabled = !running && _engineAvailable;
            _chkData.Enabled = !running;
            _chkQuarantine.Enabled = !running;
            _chkAppFiles.Enabled = !running;
            _btnCancel.Enabled = !running;
            _btnUninstall.Enabled = !running;
            _lblStage.Visible = running;
            _bar.Visible = running;
            Cursor = running ? Cursors.WaitCursor : Cursors.Default;
            if (running) _bar.IsIndeterminate = true;
        }

        private void OnProgress(UninstallProgress value)
        {
            if (value == null || IsDisposed) return;
            if (!string.IsNullOrEmpty(value.Stage)) _lblStage.Text = value.Stage;
            _bar.IsIndeterminate = value.Indeterminate;
            if (!value.Indeterminate) _bar.Value = value.Percent;
        }

        private void Log(LogLevel level, string message)
        {
            try { AppLog.Write(level, message); } catch { }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_running)
            {
                e.Cancel = true;
                return;
            }
            base.OnFormClosing(e);
        }
    }
}
