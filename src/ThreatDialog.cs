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
    /// Diálogo con las amenazas encontradas en un análisis manual.
    /// </summary>
    public sealed class ThreatDialog : Form
    {
        private readonly ScanResult _result;
        private readonly AppSettings _settings;
        private readonly Action<LogLevel, string> _log;
        private ListView _list;

        public ThreatDialog(ScanResult result, AppSettings settings, Action<LogLevel, string> log)
        {
            _result = result;
            _settings = settings;
            _log = log;
            BuildUi();
        }

        private void BuildUi()
        {
            Text = "Amenazas detectadas";
            ClientSize = new Size(840, 500);
            MinimumSize = new Size(700, 420);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            IconBadge badge = new IconBadge();
            badge.Glyph = Theme.GlyphWarning;
            badge.BadgeColor = Theme.DangerSoft;
            badge.GlyphColor = Theme.Danger;
            badge.BackColor = Theme.Surface;
            badge.Size = new Size(46, 46);
            badge.Location = new Point(24, 20);
            Controls.Add(badge);

            Label title = new Label();
            title.Text = "Se encontraron " + _result.Threats.Count + " amenaza(s)";
            title.Font = Theme.Ui(14f, FontStyle.Bold);
            title.ForeColor = Theme.TextPrimary;
            title.BackColor = Theme.Surface;
            title.AutoSize = true;
            title.Location = new Point(84, 18);
            Controls.Add(title);

            Label subtitle = new Label();
            subtitle.Text = "Elige cómo tratar los archivos detectados. La cuarentena permite restaurarlos si es un falso positivo.";
            subtitle.Font = Theme.Ui(8.75f, FontStyle.Regular);
            subtitle.ForeColor = Theme.TextSecondary;
            subtitle.BackColor = Theme.Surface;
            subtitle.AutoSize = false;
            subtitle.Location = new Point(86, 46);
            subtitle.Size = new Size(720, 22);
            Controls.Add(subtitle);

            _list = new ListView();
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.GridLines = false;
            _list.HideSelection = false;
            _list.BorderStyle = BorderStyle.FixedSingle;
            _list.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _list.BackColor = Color.White;
            _list.ForeColor = Theme.TextPrimary;
            _list.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _list.Location = new Point(24, 84);
            _list.Size = new Size(792, 320);
            _list.Columns.Add("Archivo", 560);
            _list.Columns.Add("Firma detectada", 210);
            for (int i = 0; i < _result.Threats.Count; i++)
            {
                ScanThreat threat = _result.Threats[i];
                ListViewItem item = new ListViewItem(threat.Path);
                item.SubItems.Add(threat.Signature);
                _list.Items.Add(item);
            }
            Controls.Add(_list);

            Label note = new Label();
            note.Text = "Los archivos en cuarentena se guardan cifrados y no pueden ejecutarse.";
            note.Font = Theme.Ui(8.25f, FontStyle.Regular);
            note.ForeColor = Theme.TextMuted;
            note.BackColor = Theme.Surface;
            note.AutoSize = true;
            note.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            note.Location = new Point(24, 418);
            Controls.Add(note);

            Panel buttons = new Panel();
            buttons.Dock = DockStyle.Bottom;
            buttons.Height = 64;
            buttons.BackColor = Theme.Surface;
            Controls.Add(buttons);
            buttons.BringToFront();

            RoundedButton close = new RoundedButton();
            close.Text = "Cerrar";
            close.Style = ButtonStyle.Secondary;
            close.BackColor = Theme.Surface;
            close.Size = new Size(96, 36);
            close.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            close.Location = new Point(buttons.Width - 96 - 24, 14);
            close.Click += delegate { Close(); };
            buttons.Controls.Add(close);

            RoundedButton delete = new RoundedButton();
            delete.Text = "Eliminar";
            delete.Style = ButtonStyle.Danger;
            delete.BackColor = Theme.Surface;
            delete.Size = new Size(110, 36);
            delete.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            delete.Location = new Point(close.Left - 110 - 10, 14);
            delete.Click += DeleteAll_Click;
            buttons.Controls.Add(delete);

            RoundedButton quarantine = new RoundedButton();
            quarantine.Text = "Poner en cuarentena";
            quarantine.Style = ButtonStyle.Primary;
            quarantine.BackColor = Theme.Surface;
            quarantine.Size = new Size(176, 36);
            quarantine.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            quarantine.Location = new Point(delete.Left - 176 - 10, 14);
            quarantine.Click += QuarantineAll_Click;
            buttons.Controls.Add(quarantine);

            buttons.Resize += delegate
            {
                close.Left = buttons.Width - close.Width - 24;
                delete.Left = close.Left - delete.Width - 10;
                quarantine.Left = delete.Left - quarantine.Width - 10;
            };
        }

        private void QuarantineAll_Click(object sender, EventArgs e)
        {
            int ok = 0;
            int failed = 0;
            Cursor = Cursors.WaitCursor;
            try
            {
                for (int i = 0; i < _result.Threats.Count; i++)
                {
                    ScanThreat threat = _result.Threats[i];
                    QuarantineResult result = QuarantineStore.QuarantineFile(threat.Path, threat.Signature);
                    if (result.Success)
                    {
                        ok++;
                        if (_log != null) _log(LogLevel.Ok, "En cuarentena: " + threat.Path);
                    }
                    else
                    {
                        failed++;
                        if (_log != null) _log(LogLevel.Error, "No se pudo poner en cuarentena " + threat.Path + ": " + result.Error);
                    }
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }

            string message = ok + " archivo(s) en cuarentena.";
            if (failed > 0) message += "\n" + failed + " archivo(s) no se pudieron mover. Revisa el registro.";
            Msg.Show(this, message, "Cuarentena", MessageBoxButtons.OK,
                failed > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            if (failed == 0) DialogResult = DialogResult.OK;
            Close();
        }

        private void DeleteAll_Click(object sender, EventArgs e)
        {
            DialogResult confirm = Msg.Show(this,
                "Se eliminarán definitivamente " + _result.Threats.Count + " archivo(s). Esta acción no se puede deshacer.\n\n¿Continuar?",
                "Eliminar amenazas", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            int ok = 0;
            int failed = 0;
            Cursor = Cursors.WaitCursor;
            try
            {
                for (int i = 0; i < _result.Threats.Count; i++)
                {
                    ScanThreat threat = _result.Threats[i];
                    bool scheduled;
                    string error;
                    bool deleted = QuarantineStore.DeleteFilePermanently(threat.Path, threat.Signature, out scheduled, out error);
                    if (deleted)
                    {
                        ok++;
                        if (_log != null) _log(LogLevel.Ok, (scheduled ? "Se eliminará al reiniciar: " : "Eliminado: ") + threat.Path);
                    }
                    else
                    {
                        failed++;
                        if (_log != null) _log(LogLevel.Error, "No se pudo eliminar " + threat.Path + ": " + error);
                    }
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }

            string message = ok + " archivo(s) eliminados.";
            if (failed > 0) message += "\n" + failed + " archivo(s) no se pudieron eliminar. Revisa el registro.";
            Msg.Show(this, message, "Eliminar amenazas", MessageBoxButtons.OK,
                failed > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            if (failed == 0) DialogResult = DialogResult.OK;
            Close();
        }
    }
}
