using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Interruptor de dos estados (activado / desactivado).
    /// </summary>
    public class ToggleSwitch : Control
    {
        private bool _checked;

        public event EventHandler CheckedChanged;

        public ToggleSwitch()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.Selectable |
                ControlStyles.ResizeRedraw, true);
            TabStop = true;
            BackColor = Theme.Surface;
            Cursor = Cursors.Hand;
            Size = DefaultSize;
        }

        public bool Checked
        {
            get { return _checked; }
            set
            {
                if (_checked == value) return;
                _checked = value;
                Invalidate();
                EventHandler handler = CheckedChanged;
                if (handler != null) handler(this, EventArgs.Empty);
            }
        }

        public void Toggle()
        {
            if (!Enabled) return;
            Checked = !_checked;
        }

        protected override Size DefaultSize
        {
            get
            {
                double scale = DeviceDpi / 96.0;
                return new Size((int)Math.Round(44 * scale), (int)Math.Round(24 * scale));
            }
        }

        protected override void OnClick(EventArgs e)
        {
            Toggle();
            base.OnClick(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Space)
            {
                Toggle();
                e.Handled = true;
            }
            base.OnKeyDown(e);
        }

        protected override void OnEnabledChanged(EventArgs e)
        {
            Invalidate();
            base.OnEnabledChanged(e);
        }

        protected override void OnGotFocus(EventArgs e)
        {
            Invalidate();
            base.OnGotFocus(e);
        }

        protected override void OnLostFocus(EventArgs e)
        {
            Invalidate();
            base.OnLostFocus(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(BackColor);

            // La pista deja 2 px libres alrededor para el anillo de foco, que
            // tiene que dibujarse dentro del area del control.
            Rectangle track = new Rectangle(2, 2, Width - 5, Height - 5);
            if (track.Width <= 0 || track.Height <= 0) return;

            Color trackColor = _checked ? Theme.Accent : Theme.BorderStrong;
            if (!Enabled) trackColor = Color.FromArgb(120, trackColor);

            using (GraphicsPath path = Theme.RoundedRect(track, track.Height / 2))
            using (SolidBrush brush = new SolidBrush(trackColor))
                g.FillPath(brush, path);

            int margin = Math.Max(2, track.Height / 8);
            int diameter = track.Height - margin * 2;
            int x = _checked ? track.Right - margin - diameter : track.X + margin;
            Rectangle knob = new Rectangle(x, track.Y + margin, diameter, diameter);
            using (SolidBrush brush = new SolidBrush(Enabled ? Color.White : Color.FromArgb(235, 255, 255, 255)))
                g.FillEllipse(brush, knob);

            if (Focused && ShowFocusCues)
            {
                Rectangle focus = new Rectangle(0, 0, Width - 1, Height - 1);
                using (GraphicsPath path = Theme.RoundedRect(focus, focus.Height / 2))
                using (Pen pen = new Pen(Theme.AccentBorder, 2))
                    g.DrawPath(pen, path);
            }
        }
    }

    /// <summary>
    /// Fila de ajuste: titulo y descripcion a la izquierda, control a la derecha.
    /// </summary>
    public class SettingRow : Panel
    {
        private bool _showSeparator = true;

        public Label TitleLabel { get; private set; }
        public Label DescriptionLabel { get; private set; }
        public Control Editor { get; private set; }

        public SettingRow(string title, string description, Control editor)
        {
            SetStyle(ControlStyles.ResizeRedraw, true);
            BackColor = Theme.Surface;

            TitleLabel = new Label();
            TitleLabel.AutoSize = false;
            TitleLabel.Text = title;
            TitleLabel.Font = Theme.Ui(9.5f, FontStyle.Bold);
            TitleLabel.ForeColor = Theme.TextPrimary;
            TitleLabel.BackColor = Color.Transparent;

            DescriptionLabel = new Label();
            DescriptionLabel.AutoSize = false;
            DescriptionLabel.Text = description;
            DescriptionLabel.Font = Theme.Ui(8.5f, FontStyle.Regular);
            DescriptionLabel.ForeColor = Theme.TextSecondary;
            DescriptionLabel.BackColor = Color.Transparent;

            Editor = editor;
            Controls.Add(TitleLabel);
            Controls.Add(DescriptionLabel);
            Controls.Add(Editor);
            // Con un interruptor, pulsar el titulo o la descripcion lo cambia (como en Windows).
            TitleLabel.Click += OnTextClick;
            DescriptionLabel.Click += OnTextClick;
            Height = 64;
        }

        private void OnTextClick(object sender, EventArgs e)
        {
            ToggleSwitch toggle = Editor as ToggleSwitch;
            if (toggle != null && toggle.Enabled) toggle.Toggle();
        }

        /// <summary>Dibuja la linea inferior; la tarjeta la quita en la ultima fila.</summary>
        public bool ShowSeparator
        {
            get { return _showSeparator; }
            set { _showSeparator = value; Invalidate(); }
        }

        private int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private int TextWidth(int totalWidth)
        {
            return Math.Max(40, totalWidth - Px(16) * 2 - Editor.Width - Px(16));
        }

        private static int MeasureHeight(Label label, int width)
        {
            if (string.IsNullOrEmpty(label.Text)) return 0;
            return TextRenderer.MeasureText(label.Text, label.Font, new Size(width, int.MaxValue),
                TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix).Height;
        }

        private int ContentHeight(int totalWidth)
        {
            int textWidth = TextWidth(totalWidth);
            int text = MeasureHeight(TitleLabel, textWidth) + MeasureHeight(DescriptionLabel, textWidth);
            return Math.Max(text, Editor.Height) + Px(14) * 2;
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
            return new Size(width, ContentHeight(width));
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            int pad = Px(16);
            int vpad = Px(14);
            int textWidth = TextWidth(Width);
            int titleHeight = MeasureHeight(TitleLabel, textWidth);
            int descHeight = MeasureHeight(DescriptionLabel, textWidth);
            int height = ContentHeight(Width);
            if (Height != height) Height = height;

            int textTop = Math.Max(vpad, (height - titleHeight - descHeight) / 2);
            TitleLabel.SetBounds(pad, textTop, textWidth, titleHeight);
            DescriptionLabel.SetBounds(pad, textTop + titleHeight, textWidth, descHeight);
            Editor.Location = new Point(Width - pad - Editor.Width, (height - Editor.Height) / 2);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            if (!_showSeparator) return;
            using (Pen pen = new Pen(Theme.Border))
                e.Graphics.DrawLine(pen, Px(16), Height - 1, Width - Px(16), Height - 1);
        }
    }

    /// <summary>
    /// Tarjeta con titulo, descripcion y una lista de filas de ajuste.
    /// </summary>
    public class SectionCard : CardPanel
    {
        private readonly Label _title;
        private readonly Label _description;

        public TableLayoutPanel Body { get; private set; }

        public SectionCard(string title, string description)
        {
            FillColor = Theme.Surface;
            BackColor = Theme.Background;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Dock = DockStyle.Top;

            _title = new Label();
            _title.AutoSize = false;
            _title.Text = title;
            _title.Font = Theme.Ui(11f, FontStyle.Bold);
            _title.ForeColor = Theme.TextPrimary;
            _title.BackColor = Color.Transparent;

            _description = new Label();
            _description.AutoSize = false;
            _description.Text = description;
            _description.Font = Theme.Ui(9f, FontStyle.Regular);
            _description.ForeColor = Theme.TextSecondary;
            _description.BackColor = Color.Transparent;

            Body = new TableLayoutPanel();
            Body.ColumnCount = 1;
            Body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            Body.AutoSize = true;
            Body.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Body.Dock = DockStyle.Top;
            Body.BackColor = Color.Transparent;
            Body.Margin = Padding.Empty;

            Controls.Add(Body);
            Controls.Add(_title);
            Controls.Add(_description);
            Padding = new Padding(1, HeaderHeight(Width), 1, 1);
        }

        public string Title
        {
            get { return _title.Text; }
            set { _title.Text = value; PerformLayout(); }
        }

        public string Description
        {
            get { return _description.Text; }
            set { _description.Text = value; PerformLayout(); }
        }

        public void AddRow(Control row)
        {
            if (Body.Controls.Count > 0)
            {
                SettingRow previous = Body.Controls[Body.Controls.Count - 1] as SettingRow;
                if (previous != null) previous.ShowSeparator = true;
            }
            SettingRow added = row as SettingRow;
            if (added != null) added.ShowSeparator = false;
            row.Dock = DockStyle.Fill;
            row.Margin = Padding.Empty;
            Body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            Body.RowCount = Body.RowStyles.Count;
            Body.Controls.Add(row, 0, Body.RowStyles.Count - 1);
            PerformLayout();
        }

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

        private int HeaderHeight(int totalWidth)
        {
            if (_title == null) return Px(16);
            int width = totalWidth - Px(20) * 2;
            int desc = Measure(_description, width);
            return Px(16) + Measure(_title, width) + (desc > 0 ? Px(2) + desc : 0) + Px(12);
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
            int body = Body.GetPreferredSize(new Size(Math.Max(1, width - 2), 0)).Height;
            return new Size(width, HeaderHeight(width) + body + 1);
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            int pad = Px(20);
            int width = Width - pad * 2;
            int header = HeaderHeight(Width);
            if (Padding.Top != header) Padding = new Padding(1, header, 1, 1);
            int height = GetPreferredSize(new Size(Width, 0)).Height;
            if (Height != height) Height = height;
            int titleHeight = Measure(_title, width);
            int descHeight = Measure(_description, width);
            _title.SetBounds(pad, Px(16), Math.Max(40, width), titleHeight);
            _description.SetBounds(pad, Px(16) + titleHeight + Px(2), Math.Max(40, width), descHeight);
            base.OnLayout(levent);
        }
    }

    /// <summary>
    /// La rueda del raton sobre un control sin foco desplaza el contenedor en
    /// lugar de cambiar su valor: asi no se cambia un ajuste sin querer al
    /// desplazar una pagina larga.
    /// </summary>
    internal static class WheelGuard
    {
        public const int WM_MOUSEWHEEL = 0x020A;

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        /// <summary>Contenedor con scroll mas cercano (null si no hay).</summary>
        public static ScrollableControl ScrollParent(Control control)
        {
            for (Control p = control == null ? null : control.Parent; p != null; p = p.Parent)
            {
                ScrollableControl scrollable = p as ScrollableControl;
                if (scrollable != null && scrollable.AutoScroll) return scrollable;
            }
            return null;
        }

        /// <summary>Envia la rueda al contenedor con scroll; si no lo hay, se ignora.</summary>
        public static void Forward(Control control, ref Message m)
        {
            ScrollableControl target = ScrollParent(control);
            if (target != null && target.IsHandleCreated) SendMessage(target.Handle, m.Msg, m.WParam, m.LParam);
            m.Result = IntPtr.Zero;
        }
    }

    /// <summary>Lista desplegable que solo cambia con la rueda si tiene el foco o esta abierta.</summary>
    public class WheelSafeComboBox : ComboBox
    {
        public bool AcceptsWheel { get { return Focused || DroppedDown; } }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WheelGuard.WM_MOUSEWHEEL && !AcceptsWheel)
            {
                WheelGuard.Forward(this, ref m);
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            if (!AcceptsWheel)
            {
                HandledMouseEventArgs handled = e as HandledMouseEventArgs;
                if (handled != null) handled.Handled = true;
                return;
            }
            base.OnMouseWheel(e);
        }
    }

    /// <summary>
    /// Campo numerico que solo cambia con la rueda si tiene el foco, y que deja
    /// leer lo que se esta escribiendo sin confirmarlo (PendingValue).
    /// </summary>
    public class WheelSafeNumericUpDown : NumericUpDown
    {
        public bool AcceptsWheel { get { return ContainsFocus; } }

        /// <summary>
        /// Valor escrito aunque aun no se haya confirmado (limitado al rango); si el
        /// texto no es un numero, el ultimo valor confirmado. No cambia el texto.
        /// </summary>
        public decimal PendingValue
        {
            get
            {
                if (!UserEdit) return Value;
                decimal typed;
                if (decimal.TryParse(Text, System.Globalization.NumberStyles.Number,
                    System.Globalization.CultureInfo.CurrentCulture, out typed))
                    return Math.Max(Minimum, Math.Min(Maximum, typed));
                // Value confirmaria el texto (y lo reescribiria) si UserEdit es true.
                UserEdit = false;
                try { return Value; }
                finally { UserEdit = true; }
            }
        }

        /// <summary>Fija el valor (limitado al rango) y descarta lo escrito sin confirmar.</summary>
        public void Reset(decimal value)
        {
            UserEdit = false;
            Value = Math.Max(Minimum, Math.Min(Maximum, value));
            UpdateEditText();
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WheelGuard.WM_MOUSEWHEEL && !AcceptsWheel)
            {
                WheelGuard.Forward(this, ref m);
                return;
            }
            base.WndProc(ref m);
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            if (!AcceptsWheel)
            {
                HandledMouseEventArgs handled = e as HandledMouseEventArgs;
                if (handled != null) handled.Handled = true;
                return;
            }
            base.OnMouseWheel(e);
        }
    }
}
