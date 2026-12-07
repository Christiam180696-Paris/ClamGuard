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
    /// Ventana modal con el progreso de la descarga e instalación de ClamAV.
    /// </summary>
    public sealed class InstallDialog : Form
    {
        private readonly CancellationTokenSource _cts;
        private readonly Progress<InstallProgress> _progress;
        private ProgressBarEx _bar;
        private Label _lblStage;
        private Label _lblBytes;
        private RoundedButton _btnCancel;
        private bool _completed;

        public InstallDialog()
        {
            _cts = new CancellationTokenSource();
            _progress = new Progress<InstallProgress>(OnProgress);
            BuildUi();
        }

        public Progress<InstallProgress> Progress { get { return _progress; } }
        public CancellationToken Token { get { return _cts.Token; } }

        private void BuildUi()
        {
            Text = "Instalar ClamAV";
            ClientSize = new Size(540, 238);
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
            badge.Glyph = Theme.GlyphDownload;
            badge.BadgeColor = Theme.AccentSoft;
            badge.GlyphColor = Theme.Accent;
            badge.BackColor = Theme.Surface;
            badge.Size = new Size(44, 44);
            badge.Location = new Point(24, 22);
            Controls.Add(badge);

            Label title = new Label();
            title.Text = "Instalando ClamAV";
            title.Font = Theme.Ui(14f, FontStyle.Bold);
            title.ForeColor = Theme.TextPrimary;
            title.BackColor = Theme.Surface;
            title.AutoSize = true;
            title.Location = new Point(82, 20);
            Controls.Add(title);

            Label subtitle = new Label();
            subtitle.Text = "Se descarga el motor oficial de Cisco Talos y las firmas de virus.";
            subtitle.Font = Theme.Ui(8.75f, FontStyle.Regular);
            subtitle.ForeColor = Theme.TextSecondary;
            subtitle.BackColor = Theme.Surface;
            subtitle.AutoSize = true;
            subtitle.Location = new Point(84, 48);
            Controls.Add(subtitle);

            _lblStage = new Label();
            _lblStage.Text = "Preparando…";
            _lblStage.Font = Theme.Ui(9.25f, FontStyle.Bold);
            _lblStage.ForeColor = Theme.TextPrimary;
            _lblStage.BackColor = Theme.Surface;
            _lblStage.AutoSize = false;
            _lblStage.Location = new Point(26, 96);
            _lblStage.Size = new Size(488, 22);
            Controls.Add(_lblStage);

            _bar = new ProgressBarEx();
            _bar.BackColor = Theme.Surface;
            _bar.Location = new Point(26, 124);
            _bar.Size = new Size(488, 8);
            _bar.IsIndeterminate = true;
            Controls.Add(_bar);

            _lblBytes = new Label();
            _lblBytes.Text = string.Empty;
            _lblBytes.Font = Theme.Ui(8.5f, FontStyle.Regular);
            _lblBytes.ForeColor = Theme.TextMuted;
            _lblBytes.BackColor = Theme.Surface;
            _lblBytes.AutoSize = false;
            _lblBytes.Location = new Point(26, 140);
            _lblBytes.Size = new Size(360, 20);
            Controls.Add(_lblBytes);

            _btnCancel = new RoundedButton();
            _btnCancel.Text = "Cancelar";
            _btnCancel.Style = ButtonStyle.Secondary;
            _btnCancel.BackColor = Theme.Surface;
            _btnCancel.Size = new Size(104, 36);
            _btnCancel.Location = new Point(412, 180);
            _btnCancel.Click += delegate
            {
                _btnCancel.Enabled = false;
                _lblStage.Text = "Cancelando…";
                try { _cts.Cancel(); } catch { }
            };
            Controls.Add(_btnCancel);
            CancelButton = null;
        }

        private void OnProgress(InstallProgress value)
        {
            if (value == null || IsDisposed) return;
            if (!string.IsNullOrEmpty(value.Stage)) _lblStage.Text = value.Stage;
            _bar.IsIndeterminate = value.Indeterminate;
            if (!value.Indeterminate) _bar.Value = value.Percent;

            if (value.BytesTotal > 0)
            {
                _lblBytes.Text = string.Format("{0} de {1}  ({2}%)",
                    ClamAv.FormatBytes(value.BytesReceived),
                    ClamAv.FormatBytes(value.BytesTotal),
                    Math.Min(100, (int)(value.BytesReceived * 100 / value.BytesTotal)));
            }
            else
            {
                _lblBytes.Text = string.Empty;
            }
        }

        public void MarkCompleted()
        {
            _completed = true;
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_completed)
            {
                try { _cts.Cancel(); } catch { }
                e.Cancel = true;
                _btnCancel.Enabled = false;
                _lblStage.Text = "Cancelando… espera a que termine la operación en curso.";
                return;
            }
            try { _cts.Dispose(); } catch { }
            base.OnFormClosing(e);
        }
    }
}
