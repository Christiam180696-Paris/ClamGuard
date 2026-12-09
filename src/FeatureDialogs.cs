using System;
using System.Drawing;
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
}
