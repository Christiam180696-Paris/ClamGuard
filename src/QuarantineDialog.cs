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
    /// Gestor de archivos en cuarentena.
    /// </summary>
    public sealed class QuarantineDialog : Form
    {
        private ListView _list;
        private Label _empty;
        private Label _subtitle;

        public QuarantineDialog()
        {
            BuildUi();
            LoadEntries();
        }

        private void BuildUi()
        {
            Text = "Cuarentena";
            ClientSize = new Size(920, 560);
            MinimumSize = new Size(760, 440);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            IconBadge badge = new IconBadge();
            badge.Glyph = Theme.GlyphLock;
            badge.BadgeColor = Theme.AccentSoft;
            badge.GlyphColor = Theme.Accent;
            badge.BackColor = Theme.Surface;
            badge.Size = new Size(44, 44);
            badge.Location = new Point(24, 20);
            Controls.Add(badge);

            Label title = new Label();
            title.Text = "Archivos en cuarentena";
            title.Font = Theme.Ui(14f, FontStyle.Bold);
            title.ForeColor = Theme.TextPrimary;
            title.BackColor = Theme.Surface;
            title.AutoSize = true;
            title.Location = new Point(82, 18);
            Controls.Add(title);

            _subtitle = new Label();
            _subtitle.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _subtitle.ForeColor = Theme.TextSecondary;
            _subtitle.BackColor = Theme.Surface;
            _subtitle.AutoSize = true;
            _subtitle.Location = new Point(84, 46);
            Controls.Add(_subtitle);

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
            _list.Location = new Point(24, 82);
            _list.Size = new Size(872, 392);
            _list.Columns.Add("Fecha", 118);
            _list.Columns.Add("Amenaza", 210);
            _list.Columns.Add("Archivo original", 440);
            _list.Columns.Add("Tamaño", 80, HorizontalAlignment.Right);
            Controls.Add(_list);

            _empty = new Label();
            _empty.Text = "No hay archivos en cuarentena.";
            _empty.Font = Theme.Ui(10f, FontStyle.Regular);
            _empty.ForeColor = Theme.TextMuted;
            _empty.BackColor = Color.White;
            _empty.TextAlign = ContentAlignment.MiddleCenter;
            _empty.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _empty.Location = new Point(25, 83);
            _empty.Size = new Size(870, 390);
            _empty.Visible = false;
            Controls.Add(_empty);
            _empty.BringToFront();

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
            close.Location = new Point(ClientSize.Width - 96 - 24, 14);
            close.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            close.Click += delegate { Close(); };
            buttons.Controls.Add(close);

            RoundedButton restore = new RoundedButton();
            restore.Text = "Restaurar";
            restore.Style = ButtonStyle.Secondary;
            restore.BackColor = Theme.Surface;
            restore.Size = new Size(110, 36);
            restore.Location = new Point(close.Left - 110 - 10, 14);
            restore.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            restore.Click += Restore_Click;
            buttons.Controls.Add(restore);

            RoundedButton delete = new RoundedButton();
            delete.Text = "Eliminar";
            delete.Style = ButtonStyle.Danger;
            delete.BackColor = Theme.Surface;
            delete.Size = new Size(110, 36);
            delete.Location = new Point(restore.Left - 110 - 10, 14);
            delete.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            delete.Click += Delete_Click;
            buttons.Controls.Add(delete);

            RoundedButton refresh = new RoundedButton();
            refresh.Text = "Actualizar";
            refresh.Style = ButtonStyle.Ghost;
            refresh.BackColor = Theme.Surface;
            refresh.Size = new Size(100, 36);
            refresh.Location = new Point(24, 14);
            refresh.Click += delegate { LoadEntries(); };
            buttons.Controls.Add(refresh);

            RoundedButton virusTotal = new RoundedButton();
            virusTotal.Text = "Ver en VirusTotal";
            virusTotal.Style = ButtonStyle.Ghost;
            virusTotal.BackColor = Theme.Surface;
            virusTotal.Size = new Size(140, 36);
            virusTotal.Location = new Point(refresh.Right + 8, 14);
            virusTotal.Click += delegate
            {
                QuarantineEntry entry = SelectedEntry();
                if (entry == null) return;
                string url = ThreatHistory.VirusTotalUrl(entry.Sha256);
                if (url == null) return;
                if (Msg.Show(this,
                    "Se abrirá VirusTotal en el navegador para consultar la huella SHA-256 del archivo:\n\n" + entry.Sha256 +
                    "\n\nSolo se envía la huella, no el archivo. ¿Continuar?",
                    "VirusTotal", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
                {
                    SafeShell.OpenUrl(url);
                }
            };
            buttons.Controls.Add(virusTotal);

            buttons.Resize += delegate
            {
                close.Left = buttons.Width - close.Width - 24;
                restore.Left = close.Left - restore.Width - 10;
                delete.Left = restore.Left - delete.Width - 10;
            };

            _list.DoubleClick += delegate { Restore_Click(null, EventArgs.Empty); };
        }

        private void LoadEntries()
        {
            List<QuarantineEntry> entries = QuarantineStore.List();
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                for (int i = 0; i < entries.Count; i++)
                {
                    QuarantineEntry entry = entries[i];
                    ListViewItem item = new ListViewItem(entry.DateText);
                    item.SubItems.Add(entry.ThreatName);
                    item.SubItems.Add(entry.OriginalPath);
                    item.SubItems.Add(entry.SizeText);
                    item.Tag = entry;
                    _list.Items.Add(item);
                }
            }
            finally
            {
                _list.EndUpdate();
            }

            _subtitle.Text = entries.Count == 0
                ? "Ningún archivo aislado."
                : entries.Count + " archivo(s) aislado(s). Los archivos están cifrados en disco.";
            _empty.Visible = entries.Count == 0;
        }

        private QuarantineEntry SelectedEntry()
        {
            if (_list.SelectedItems.Count == 0) return null;
            return _list.SelectedItems[0].Tag as QuarantineEntry;
        }

        private async void Restore_Click(object sender, EventArgs e)
        {
            QuarantineEntry entry = SelectedEntry();
            if (entry == null)
            {
                Msg.Show(this, "Selecciona un archivo de la lista.", "Cuarentena",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult confirm = Msg.Show(this,
                "Se restaurará el archivo a:\n" + entry.OriginalPath + "\n\n" +
                "Si se trata de un falso positivo, quizá debas excluirlo del análisis. ¿Continuar?",
                "Restaurar archivo", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            // Si es un falso positivo, se puede marcar como seguro para que el
            // residente no lo vuelva a poner en cuarentena nada más restaurarlo.
            bool allow = Msg.Show(this,
                "¿Marcar este archivo como seguro?\n\nSi lo marcas, ClamGuard no volverá a actuar sobre este archivo " +
                "exacto (por su huella SHA-256) aunque el motor lo detecte. Hazlo solo si estás seguro de que es un falso positivo.",
                "Restaurar archivo", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            if (allow) AllowList.Add(entry.Sha256, entry.ThreatName + " " + entry.OriginalPath);

            string error = null;
            Enabled = false;
            bool ok = await System.Threading.Tasks.Task.Run(delegate { return QuarantineStore.Restore(entry, false, out error); });
            if (!ok && error != null && error.IndexOf("Ya existe", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                DialogResult overwrite = Msg.Show(this,
                    "Ya existe un archivo en la ruta original. ¿Sobrescribirlo?",
                    "Restaurar archivo", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                if (overwrite == DialogResult.Yes)
                    ok = await System.Threading.Tasks.Task.Run(delegate { return QuarantineStore.Restore(entry, true, out error); });
            }
            if (IsDisposed) return;
            Enabled = true;

            if (ok)
            {
                Msg.Show(this, "Archivo restaurado correctamente.", "Cuarentena",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                LoadEntries();
            }
            else
            {
                Msg.Show(this, error, "Restaurar archivo", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void Delete_Click(object sender, EventArgs e)
        {
            QuarantineEntry entry = SelectedEntry();
            if (entry == null)
            {
                Msg.Show(this, "Selecciona un archivo de la lista.", "Cuarentena",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult confirm = Msg.Show(this,
                "Se eliminará permanentemente la copia en cuarentena de:\n" + entry.OriginalPath + "\n\n¿Continuar?",
                "Eliminar de la cuarentena", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (confirm != DialogResult.Yes) return;

            string error;
            if (QuarantineStore.DeleteEntry(entry, out error))
            {
                LoadEntries();
            }
            else
            {
                Msg.Show(this, error, "Cuarentena", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }
    }
}
