using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Archivos marcados como seguros (falsos positivos) por su SHA-256.
    /// </summary>
    public sealed class AllowListDialog : Form
    {
        private readonly ListBox _list;

        public AllowListDialog()
        {
            Text = "Archivos marcados como seguros";
            ClientSize = new Size(760, 420);
            MinimumSize = new Size(560, 320);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            Label hint = new Label();
            hint.Text = "ClamGuard no actúa sobre estos archivos exactos aunque el motor los detecte. " +
                "Quita los que ya no necesites.";
            hint.Dock = DockStyle.Top;
            hint.Height = 40;
            hint.Padding = new Padding(12, 12, 12, 0);
            hint.ForeColor = Theme.TextSecondary;
            hint.BackColor = Theme.Surface;

            _list = new ListBox();
            _list.Dock = DockStyle.Fill;
            _list.Font = new Font("Consolas", 9f, FontStyle.Regular, GraphicsUnit.Point);
            _list.IntegralHeight = false;

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 60;
            bottom.BackColor = Theme.Surface;

            RoundedButton close = new RoundedButton();
            close.Text = "Cerrar";
            close.Style = ButtonStyle.Primary;
            close.BackColor = Theme.Surface;
            close.Size = new Size(100, 36);
            close.Click += delegate { Close(); };
            bottom.Controls.Add(close);

            RoundedButton remove = new RoundedButton();
            remove.Text = "Quitar";
            remove.Style = ButtonStyle.Danger;
            remove.BackColor = Theme.Surface;
            remove.Size = new Size(100, 36);
            remove.Click += delegate
            {
                if (_list.SelectedItem == null) return;
                string line = _list.SelectedItem.ToString();
                int space = line.IndexOf(' ');
                AllowList.Remove(space > 0 ? line.Substring(0, space) : line);
                Reload();
            };
            bottom.Controls.Add(remove);

            bottom.Resize += delegate
            {
                close.Location = new Point(bottom.Width - close.Width - 16, 12);
                remove.Location = new Point(close.Left - remove.Width - 8, 12);
            };

            Controls.Add(_list);
            Controls.Add(bottom);
            Controls.Add(hint);
            CancelButton = close;
            Reload();
        }

        private void Reload()
        {
            _list.Items.Clear();
            try
            {
                if (!File.Exists(AppPaths.AllowListFile)) return;
                foreach (string line in File.ReadAllLines(AppPaths.AllowListFile))
                    if (line.Trim().Length > 0) _list.Items.Add(line.Trim());
            }
            catch
            {
            }
        }
    }
}
