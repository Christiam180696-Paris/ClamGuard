using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Muestra un informe de texto (por ejemplo, el autodiagnóstico) con
    /// opción de copiarlo.
    /// </summary>
    public sealed class TextReportDialog : Form
    {
        public TextReportDialog(string title, string text)
        {
            Text = title;
            ClientSize = new Size(760, 480);
            MinimumSize = new Size(560, 360);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            TextBox box = new TextBox();
            box.Multiline = true;
            box.ReadOnly = true;
            box.ScrollBars = ScrollBars.Both;
            box.WordWrap = false;
            box.Font = new Font("Consolas", 9.5f, FontStyle.Regular, GraphicsUnit.Point);
            box.BackColor = Color.White;
            box.Text = (text ?? string.Empty).Replace("\r\n", "\n").Replace("\n", "\r\n");
            box.Dock = DockStyle.Fill;
            Controls.Add(box);

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 60;
            bottom.BackColor = Theme.Surface;
            Controls.Add(bottom);
            bottom.BringToFront();
            box.BringToFront();

            RoundedButton close = new RoundedButton();
            close.Text = "Cerrar";
            close.Style = ButtonStyle.Primary;
            close.BackColor = Theme.Surface;
            close.Size = new Size(100, 36);
            close.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            close.Click += delegate { Close(); };
            bottom.Controls.Add(close);

            RoundedButton copy = new RoundedButton();
            copy.Text = "Copiar";
            copy.Style = ButtonStyle.Secondary;
            copy.BackColor = Theme.Surface;
            copy.Size = new Size(100, 36);
            copy.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            copy.Click += delegate
            {
                try { Clipboard.SetText(box.Text); } catch { }
            };
            bottom.Controls.Add(copy);

            // Se coloca también al crearse: el panel ya tiene su tamaño definitivo y
            // el evento Resize no vuelve a saltar (los botones quedaban amontonados).
            EventHandler place = delegate
            {
                close.Location = new Point(bottom.Width - close.Width - 18, 12);
                copy.Location = new Point(close.Left - copy.Width - 8, 12);
            };
            bottom.Resize += place;
            place(null, EventArgs.Empty);
            CancelButton = close;
            Shown += delegate { box.SelectionStart = 0; box.SelectionLength = 0; };
        }
    }

    /// <summary>
    /// Historial de amenazas detectadas, con exportación a CSV o HTML y
    /// consulta opcional del hash en VirusTotal.
    /// </summary>
    public sealed class HistoryDialog : Form
    {
        private ListView _list;
        private Label _subtitle;
        private List<ThreatRecord> _records = new List<ThreatRecord>();

        public HistoryDialog()
        {
            BuildUi();
            LoadRecords();
        }

        private void BuildUi()
        {
            Text = "Historial de amenazas";
            ClientSize = new Size(980, 560);
            MinimumSize = new Size(760, 420);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            Label title = new Label();
            title.Text = "Historial de amenazas";
            title.Font = Theme.Ui(14f, FontStyle.Bold);
            title.ForeColor = Theme.TextPrimary;
            title.BackColor = Theme.Surface;
            title.AutoSize = true;
            title.Location = new Point(24, 16);
            Controls.Add(title);

            _subtitle = new Label();
            _subtitle.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _subtitle.ForeColor = Theme.TextSecondary;
            _subtitle.BackColor = Theme.Surface;
            _subtitle.AutoSize = true;
            _subtitle.Location = new Point(26, 46);
            Controls.Add(_subtitle);

            _list = new ListView();
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.HideSelection = false;
            _list.BorderStyle = BorderStyle.FixedSingle;
            _list.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _list.BackColor = Color.White;
            _list.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _list.Location = new Point(24, 74);
            _list.Size = new Size(932, 410);
            _list.Columns.Add("Fecha", 130);
            _list.Columns.Add("Amenaza", 200);
            _list.Columns.Add("Acción", 170);
            _list.Columns.Add("Ruta", 420);
            Controls.Add(_list);

            Panel buttons = new Panel();
            buttons.Dock = DockStyle.Bottom;
            buttons.Height = 64;
            buttons.BackColor = Theme.Surface;
            Controls.Add(buttons);
            buttons.BringToFront();

            RoundedButton close = MakeButton("Cerrar", ButtonStyle.Secondary, 96);
            close.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            close.Click += delegate { Close(); };
            buttons.Controls.Add(close);

            RoundedButton csv = MakeButton("Exportar CSV", ButtonStyle.Secondary, 120);
            csv.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            csv.Click += delegate { Export(false); };
            buttons.Controls.Add(csv);

            RoundedButton html = MakeButton("Exportar HTML", ButtonStyle.Primary, 130);
            html.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            html.Click += delegate { Export(true); };
            buttons.Controls.Add(html);

            RoundedButton vt = MakeButton("Ver en VirusTotal", ButtonStyle.Ghost, 160);
            vt.Location = new Point(24, 14);
            vt.Click += delegate { OpenVirusTotal(); };
            buttons.Controls.Add(vt);

            EventHandler place = delegate
            {
                close.Location = new Point(buttons.Width - close.Width - 24, 14);
                csv.Location = new Point(close.Left - csv.Width - 10, 14);
                html.Location = new Point(csv.Left - html.Width - 10, 14);
            };
            buttons.Resize += place;
            place(null, EventArgs.Empty);
            CancelButton = close;
        }

        private static RoundedButton MakeButton(string text, ButtonStyle style, int width)
        {
            RoundedButton b = new RoundedButton();
            b.Text = text;
            b.Style = style;
            b.BackColor = Theme.Surface;
            b.Size = new Size(width, 36);
            return b;
        }

        private void LoadRecords()
        {
            _records = ThreatHistory.Load();
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                for (int i = 0; i < _records.Count; i++)
                {
                    ThreatRecord r = _records[i];
                    ListViewItem item = new ListViewItem(r.LocalText);
                    item.SubItems.Add(string.IsNullOrEmpty(r.Threat) ? "-" : r.Threat);
                    item.SubItems.Add(r.Action);
                    item.SubItems.Add(r.Path);
                    item.Tag = r;
                    _list.Items.Add(item);
                }
            }
            finally
            {
                _list.EndUpdate();
            }
            _subtitle.Text = _records.Count == 0
                ? "Todavía no se ha registrado ninguna amenaza."
                : _records.Count + " registro(s). Se guardan en " + AppPaths.ThreatHistoryFile;
        }

        private void Export(bool html)
        {
            if (_records.Count == 0)
            {
                Msg.Show(this, "No hay registros que exportar.", "Historial", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.Filter = html ? "Página web (*.html)|*.html" : "CSV (*.csv)|*.csv";
                dialog.FileName = "ClamGuard-informe-" + DateTime.Now.ToString("yyyyMMdd-HHmm") + (html ? ".html" : ".csv");
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    if (html) ThreatHistory.ExportHtml(_records, dialog.FileName);
                    else ThreatHistory.ExportCsv(_records, dialog.FileName);
                    SafeShell.SelectFile(dialog.FileName);
                }
                catch (Exception ex)
                {
                    Msg.Show(this, "No se pudo exportar: " + ex.Message, "Historial", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void OpenVirusTotal()
        {
            if (_list.SelectedItems.Count == 0) return;
            ThreatRecord r = _list.SelectedItems[0].Tag as ThreatRecord;
            string url = r == null ? null : ThreatHistory.VirusTotalUrl(r.Sha256);
            if (url == null)
            {
                Msg.Show(this, "Este registro no tiene huella SHA-256 (solo se guarda al poner el archivo en cuarentena).",
                    "VirusTotal", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (Msg.Show(this, "Se abrirá VirusTotal en el navegador para consultar la huella:\n\n" + r.Sha256 +
                "\n\nSolo se envía la huella, no el archivo. ¿Continuar?", "VirusTotal",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
            {
                SafeShell.OpenUrl(url);
            }
        }
    }
}
