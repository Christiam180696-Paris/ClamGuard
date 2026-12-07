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
    /// Búsqueda de Indicadores de Compromiso (IOC) en formato STIX2.
    /// </summary>
    public sealed class IocDialog : Form
    {
        private ListBox _results;
        private Label _lblStatus;
        private ProgressBarEx _bar;
        private RoundedButton _btnUpdate;
        private RoundedButton _btnScan;
        private RoundedButton _btnCancel;
        private CancellationTokenSource _cts;
        private bool _running;

        public IocDialog()
        {
            BuildUi();
        }

        private void BuildUi()
        {
            Text = "Indicadores de compromiso (IOC)";
            ClientSize = new Size(820, 620);
            FormBorderStyle = FormBorderStyle.Sizable;
            MinimumSize = new Size(700, 500);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);

            Label title = new Label();
            title.Text = "Indicadores de compromiso (IOC)";
            title.Font = Theme.Ui(14f, FontStyle.Bold);
            title.ForeColor = Theme.TextPrimary;
            title.BackColor = Theme.Surface;
            title.AutoSize = true;
            title.Location = new Point(24, 16);
            Controls.Add(title);

            Label subtitle = new Label();
            subtitle.Text = "Descarga la base pública de IOCs (STIX2) y busca coincidencias en procesos, archivos, dominios y registro.";
            subtitle.Font = Theme.Ui(8.75f, FontStyle.Regular);
            subtitle.ForeColor = Theme.TextSecondary;
            subtitle.BackColor = Theme.Surface;
            subtitle.AutoSize = false;
            subtitle.Location = new Point(24, 44);
            subtitle.Size = new Size(772, 20);
            subtitle.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(subtitle);

            Label concept = new Label();
            concept.Text = "Los Indicadores de Compromiso (IOC) son patrones (hashes, nombres de archivo, dominios, procesos) asociados a malware o spyware conocido. " +
                "ClamGuard descarga listas públicas (STIX2), las actualiza y las compara con tu equipo para detectar posibles infecciones que un antivirus tradicional puede pasar por alto.";
            concept.Font = Theme.Ui(8.5f, FontStyle.Regular);
            concept.ForeColor = Theme.TextMuted;
            concept.BackColor = Theme.Surface;
            concept.AutoSize = false;
            concept.Location = new Point(24, 68);
            concept.Size = new Size(772, 48);
            concept.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(concept);

            Label info = new Label();
            info.Text = "IOCs disponibles localmente: " + IocStore.LocalIndicatorCount();
            info.Font = Theme.Ui(9f, FontStyle.Regular);
            info.ForeColor = Theme.TextMuted;
            info.BackColor = Theme.Surface;
            info.AutoSize = true;
            info.Location = new Point(24, 122);
            Controls.Add(info);

            _lblStatus = new Label();
            _lblStatus.Text = "Listo.";
            _lblStatus.Font = Theme.Ui(9f, FontStyle.Regular);
            _lblStatus.ForeColor = Theme.TextSecondary;
            _lblStatus.BackColor = Theme.Surface;
            _lblStatus.AutoSize = false;
            _lblStatus.Location = new Point(24, 146);
            _lblStatus.Size = new Size(772, 20);
            Controls.Add(_lblStatus);

            _bar = new ProgressBarEx();
            _bar.BackColor = Theme.Surface;
            _bar.Location = new Point(24, 170);
            _bar.Size = new Size(772, 8);
            _bar.IsIndeterminate = true;
            _bar.Visible = false;
            Controls.Add(_bar);

            _btnUpdate = new RoundedButton();
            _btnUpdate.Text = "Actualizar IOCs";
            _btnUpdate.Style = ButtonStyle.Primary;
            _btnUpdate.BackColor = Theme.Surface;
            _btnUpdate.Size = new Size(150, 34);
            _btnUpdate.Location = new Point(24, 188);
            _btnUpdate.Click += Update_Click;
            Controls.Add(_btnUpdate);

            _btnScan = new RoundedButton();
            _btnScan.Text = "Buscar en el equipo";
            _btnScan.Style = ButtonStyle.Secondary;
            _btnScan.BackColor = Theme.Surface;
            _btnScan.Size = new Size(170, 34);
            _btnScan.Location = new Point(186, 188);
            _btnScan.Click += Scan_Click;
            Controls.Add(_btnScan);

            _btnCancel = new RoundedButton();
            _btnCancel.Text = "Detener búsqueda";
            _btnCancel.Style = ButtonStyle.Secondary;
            _btnCancel.BackColor = Theme.Surface;
            _btnCancel.Size = new Size(170, 34);
            _btnCancel.Location = new Point(368, 188);
            _btnCancel.Click += Cancel_Click;
            _btnCancel.Enabled = false;
            Controls.Add(_btnCancel);

            _results = new ListBox();
            _results.Font = Theme.Ui(8.5f, FontStyle.Regular);
            _results.Location = new Point(24, 234);
            _results.Size = new Size(772, 346);
            _results.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(_results);

            Label note = new Label();
            note.Text = "La búsqueda revisa los procesos en ejecución, los archivos del Escritorio, Documentos, Temp e Inicio, la caché DNS y las claves de inicio del registro.";
            note.Font = Theme.Ui(8.25f, FontStyle.Regular);
            note.ForeColor = Theme.TextMuted;
            note.BackColor = Theme.Surface;
            note.AutoSize = false;
            note.Location = new Point(24, 586);
            note.Size = new Size(772, 30);
            note.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(note);
        }

        private async void Update_Click(object sender, EventArgs e)
        {
            if (_running) return;
            _running = true;
            SetRunning(true);
            _lblStatus.Text = "Descargando IOCs...";
            _results.Items.Clear();
            int downloaded = 0;
            try
            {
                Progress<IocProgress> progress = new Progress<IocProgress>(OnProgress);
                downloaded = await Task.Run(delegate
                {
                    return IocStore.DownloadAll(progress, CancellationToken.None,
                        new Action<LogLevel, string>(Log));
                });
            }
            catch (Exception ex)
            {
                Msg.Show(this, ex.Message, "Actualizar IOCs", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            SetRunning(false);
            _running = false;
            _lblStatus.Text = "Descarga completada: " + downloaded + " archivo(s). IOCs disponibles: " + IocStore.LocalIndicatorCount();
        }

        private async void Scan_Click(object sender, EventArgs e)
        {
            if (_running) return;
            if (IocStore.LocalIndicatorCount() == 0)
            {
                Msg.Show(this, "No hay IOCs descargados. Pulsa «Actualizar IOCs» primero.",
                    "Buscar IOCs", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            _running = true;
            _cts = new CancellationTokenSource();
            SetRunning(true);
            _lblStatus.Text = "Buscando IOCs...";
            _results.Items.Clear();
            List<IocMatch> matches = null;
            try
            {
                Progress<IocProgress> progress = new Progress<IocProgress>(OnProgress);
                matches = await Task.Run(delegate
                {
                    return IocStore.Search(progress, _cts.Token,
                        new Action<LogLevel, string>(Log), null);
                });
            }
            catch (Exception ex)
            {
                if (!(_cts != null && _cts.IsCancellationRequested))
                    Msg.Show(this, ex.Message, "Buscar IOCs", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            SetRunning(false);
            _running = false;
            _btnCancel.Enabled = false;

            if (matches != null)
            {
                if (matches.Count == 0)
                {
                    _results.Items.Add("No se encontraron indicadores de compromiso.");
                }
                else
                {
                    for (int i = 0; i < matches.Count; i++)
                    {
                        IocMatch m = matches[i];
                        _results.Items.Add("[" + m.Type + "] " + m.Indicator + " -> " + m.Location +
                            (string.IsNullOrEmpty(m.Source) ? string.Empty : " (" + m.Source + ")"));
                    }
                }
                _lblStatus.Text = "Búsqueda completada: " + (matches == null ? 0 : matches.Count) + " coincidencia(s).";
            }
            else if (_cts != null && _cts.IsCancellationRequested)
            {
                _lblStatus.Text = "Búsqueda cancelada por el usuario.";
                _results.Items.Add("Búsqueda cancelada.");
            }

            if (_cts != null) { _cts.Dispose(); _cts = null; }
        }

        private void Cancel_Click(object sender, EventArgs e)
        {
            try
            {
                if (_cts != null) _cts.Cancel();
            }
            catch { }
        }

        private void SetRunning(bool running)
        {
            _btnUpdate.Enabled = !running;
            _btnScan.Enabled = !running;
            _btnCancel.Enabled = running;
            _bar.Visible = running;
            Cursor = running ? Cursors.WaitCursor : Cursors.Default;
            if (running) _bar.IsIndeterminate = true;
        }

        private void OnProgress(IocProgress value)
        {
            if (value == null || IsDisposed) return;
            string text = value.Stage;
            if (!string.IsNullOrEmpty(value.CurrentItem))
                text = text + " - " + value.CurrentItem;
            if (!string.IsNullOrEmpty(text)) _lblStatus.Text = text;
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
