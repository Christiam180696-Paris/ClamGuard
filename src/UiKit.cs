using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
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
            // Transparente: la tarjeta pinta su fondo y su borde redondeado tambien bajo
            // la ultima fila (con fondo opaco se tapaban las esquinas inferiores).
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
            BackColor = Color.Transparent;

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

        /// <summary>
        /// Alto minimo de la tarjeta (0, ninguno): para igualar dos tarjetas
        /// puestas una al lado de la otra.
        /// </summary>
        public int MinimumCardHeight { get; set; }

        /// <summary>Alto que necesita el contenido de la tarjeta con ese ancho.</summary>
        public int ContentHeight(int width)
        {
            int body = Body.GetPreferredSize(new Size(Math.Max(1, width - 2), 0)).Height;
            return HeaderHeight(width) + body + 1;
        }

        public override Size GetPreferredSize(Size proposedSize)
        {
            int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
            return new Size(width, Math.Max(MinimumCardHeight, ContentHeight(width)));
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

    /// <summary>
    /// Lista en detalles con el estilo de la aplicacion: sin borde, cabeceras
    /// planas, filas de 32 px logicos, seleccion suave y un texto centrado
    /// (EmptyText) cuando no hay elementos.
    /// </summary>
    public class StyledListView : ListView
    {
        private const int WM_PAINT = 0x000F;
        private const int WM_PRINT = 0x0317;
        private const int WM_PRINTCLIENT = 0x0318;
        private const int LVM_GETHEADER = 0x101F;
        private const int HDM_GETITEMCOUNT = 0x1200;
        private const int HDM_GETITEMRECT = 0x1207;

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, ref RECT lParam);

        [DllImport("user32.dll")]
        private static extern bool GetClientRect(IntPtr hWnd, out RECT rect);

        private readonly ImageList _rowHeight;
        private readonly Font _headerFont;
        private string _emptyText = string.Empty;
        private string _emptyGlyph = string.Empty;
        private Color _emptyGlyphColor = Theme.Success;
        private Color _emptyGlyphBack = Theme.SuccessSoft;
        private bool _emptyShown;
        private ListViewItem _hot;
        private HeaderSkin _headerSkin;

        public StyledListView()
        {
            View = View.Details;
            FullRowSelect = true;
            BorderStyle = BorderStyle.None;
            HideSelection = false;
            OwnerDraw = true;
            DoubleBuffered = true;
            BackColor = Theme.Surface;
            ForeColor = Theme.TextPrimary;
            Font = Theme.Ui(9f, FontStyle.Regular);
            _headerFont = Theme.Ui(9f, FontStyle.Bold);
            // La altura de fila de un ListView la marca la lista de imagenes pequenas.
            _rowHeight = new ImageList();
            _rowHeight.ImageSize = new Size(1, Px(32));
            SmallImageList = _rowHeight;
        }

        /// <summary>Texto que se muestra centrado cuando la lista no tiene elementos.</summary>
        public string EmptyText
        {
            get { return _emptyText; }
            set { _emptyText = value ?? string.Empty; Invalidate(); }
        }

        /// <summary>Icono (Segoe MDL2) en un circulo sobre EmptyText; vacio, sin icono.</summary>
        public string EmptyGlyph
        {
            get { return _emptyGlyph; }
            set { _emptyGlyph = value ?? string.Empty; Invalidate(); }
        }

        public Color EmptyGlyphColor
        {
            get { return _emptyGlyphColor; }
            set { _emptyGlyphColor = value; Invalidate(); }
        }

        public Color EmptyGlyphBack
        {
            get { return _emptyGlyphBack; }
            set { _emptyGlyphBack = value; Invalidate(); }
        }

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_headerSkin != null) _headerSkin.ReleaseHandle();
                _headerSkin = null;
                _rowHeight.Dispose();
                _headerFont.Dispose();
            }
            base.Dispose(disposing);
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            IntPtr header = SendMessage(Handle, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
            if (header != IntPtr.Zero)
            {
                _headerSkin = new HeaderSkin(this);
                _headerSkin.AssignHandle(header);
            }
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            if (_headerSkin != null) _headerSkin.ReleaseHandle();
            _headerSkin = null;
            base.OnHandleDestroyed(e);
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            if (Items.Count == 0) Invalidate();
        }

        private static TextFormatFlags Align(HorizontalAlignment align)
        {
            TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix;
            if (align == HorizontalAlignment.Right) flags |= TextFormatFlags.Right;
            else if (align == HorizontalAlignment.Center) flags |= TextFormatFlags.HorizontalCenter;
            return flags;
        }

        private void PaintHeaderBackground(Graphics g, Rectangle bounds)
        {
            using (SolidBrush brush = new SolidBrush(Theme.Surface)) g.FillRectangle(brush, bounds);
            using (Pen pen = new Pen(Theme.Border))
                g.DrawLine(pen, bounds.Left, bounds.Bottom - 1, bounds.Right, bounds.Bottom - 1);
        }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
        {
            PaintHeaderBackground(e.Graphics, e.Bounds);
            Rectangle text = new Rectangle(e.Bounds.X + Px(8), e.Bounds.Y, Math.Max(0, e.Bounds.Width - Px(16)), e.Bounds.Height);
            HorizontalAlignment align = e.Header != null ? e.Header.TextAlign : HorizontalAlignment.Left;
            string caption = e.Header != null ? e.Header.Text : string.Empty;
            TextRenderer.DrawText(e.Graphics, caption, _headerFont, text, Theme.TextSecondary, Align(align));
        }

        protected override void OnDrawItem(DrawListViewItemEventArgs e)
        {
            // Fondo de toda la fila; el texto lo pone OnDrawSubItem.
            Color back = e.Item.Selected ? Theme.AccentSoft : e.Item.BackColor;
            using (SolidBrush brush = new SolidBrush(back)) e.Graphics.FillRectangle(brush, e.Bounds);
            using (Pen pen = new Pen(Theme.Border))
                e.Graphics.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
        }

        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            Rectangle bounds = e.Bounds;
            // La subcelda 0 recibe el ancho de toda la fila: se limita a su columna.
            if (e.ColumnIndex == 0 && e.Header != null) bounds.Width = e.Header.Width;
            bool selected = e.Item.Selected;
            bool itemStyle = e.Item.UseItemStyleForSubItems || e.SubItem == null;
            Color back = selected ? Theme.AccentSoft : (itemStyle ? e.Item.BackColor : e.SubItem.BackColor);
            Color fore = selected ? Theme.TextPrimary : (itemStyle ? e.Item.ForeColor : e.SubItem.ForeColor);
            Font font = itemStyle ? e.Item.Font : e.SubItem.Font;
            using (SolidBrush brush = new SolidBrush(back)) e.Graphics.FillRectangle(brush, bounds);
            using (Pen pen = new Pen(Theme.Border))
                e.Graphics.DrawLine(pen, bounds.Left, bounds.Bottom - 1, bounds.Right, bounds.Bottom - 1);
            int textLeft = bounds.X + Px(8);
            if (CheckBoxes && e.ColumnIndex == 0) textLeft = PaintCheckBox(e.Graphics, e.Item, e.ItemIndex, bounds) + Px(10);
            Rectangle text = new Rectangle(textLeft, bounds.Y, Math.Max(0, bounds.Right - Px(8) - textLeft), bounds.Height - 1);
            HorizontalAlignment align = e.Header != null ? e.Header.TextAlign : HorizontalAlignment.Left;
            string value = e.SubItem != null ? e.SubItem.Text : e.Item.Text;
            TextRenderer.DrawText(e.Graphics, value, font ?? Font, text, fore, Align(align));
        }

        /// <summary>
        /// Casilla con el estilo de la aplicacion (con CheckBoxes): se dibuja donde
        /// la lista tiene la suya, a la izquierda del icono, para que el clic y la
        /// barra espaciadora la marquen como siempre. Devuelve su borde derecho.
        /// </summary>
        private int PaintCheckBox(Graphics g, ListViewItem item, int index, Rectangle bounds)
        {
            int size = Px(16);
            int left = bounds.X + Px(8);
            int right = left + size;
            try
            {
                Rectangle icon = GetItemRect(index, ItemBoundsPortion.Icon);
                // La casilla nativa ocupa el hueco entre el inicio de la fila y el icono.
                if (icon.Left - bounds.X >= size)
                {
                    left = bounds.X + (icon.Left - bounds.X - size) / 2;
                    right = Math.Max(left + size, icon.Right);
                }
            }
            catch (ArgumentException) { }
            Rectangle box = new Rectangle(left, bounds.Y + (bounds.Height - size) / 2, size, size);
            bool on = item.Checked;
            Color fill = on ? (Enabled ? Theme.Accent : Theme.TextMuted) : Theme.Surface;
            Color border = on ? fill : (Enabled ? Theme.BorderStrong : Theme.Border);
            SmoothingMode smoothing = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (GraphicsPath path = Theme.RoundedRect(new Rectangle(box.X, box.Y, box.Width - 1, box.Height - 1), Px(4)))
            {
                using (SolidBrush brush = new SolidBrush(fill)) g.FillPath(brush, path);
                using (Pen pen = new Pen(border, Math.Max(1f, Px(1)))) g.DrawPath(pen, path);
            }
            g.SmoothingMode = smoothing;
            if (on)
            {
                using (Font check = new Font(Theme.IconFontName, size * 0.62f, FontStyle.Regular, GraphicsUnit.Pixel))
                {
                    TextRenderer.DrawText(g, Theme.GlyphCheck, check, box, Color.White, TextFormatFlags.HorizontalCenter |
                        TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
                }
            }
            return Math.Max(box.Right, right);
        }

        protected override void OnItemChecked(ItemCheckedEventArgs e)
        {
            base.OnItemChecked(e);
            if (e.Item != null && e.Item.ListView == this) Invalidate(e.Item.Bounds);
        }

        // Con FullRowSelect y dibujo propio, al pasar el raton la lista repinta
        // solo la primera celda: se repinta la fila entera para no dejar restos.
        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            ListViewItem item = GetItemAt(e.X, e.Y);
            if (item == _hot) return;
            if (_hot != null && _hot.ListView == this) Invalidate(_hot.Bounds);
            _hot = item;
            if (item != null) Invalidate(item.Bounds);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hot != null && _hot.ListView == this) Invalidate(_hot.Bounds);
            _hot = null;
        }

        protected override void OnItemSelectionChanged(ListViewItemSelectionChangedEventArgs e)
        {
            base.OnItemSelectionChanged(e);
            if (e.Item != null && e.Item.ListView == this) Invalidate(e.Item.Bounds);
        }

        protected override void WndProc(ref Message m)
        {
            base.WndProc(ref m);
            if (m.Msg == WM_PRINTCLIENT && m.WParam != IntPtr.Zero && Items.Count == 0 && _emptyText.Length > 0)
            {
                // DrawToBitmap (capturas) pinta por WM_PRINTCLIENT, no por WM_PAINT.
                using (Graphics g = Graphics.FromHdc(m.WParam)) PaintEmptyText(g);
                return;
            }
            if (m.Msg != WM_PAINT || !IsHandleCreated) return;
            if (Items.Count == 0 && _emptyText.Length > 0)
            {
                using (Graphics g = CreateGraphics()) PaintEmptyText(g);
                _emptyShown = true;
            }
            else if (_emptyShown)
            {
                // Al anadir el primer elemento la lista solo repinta su fila: se borra el aviso.
                _emptyShown = false;
                Invalidate();
            }
        }

        private int HeaderHeight()
        {
            if (HeaderStyle == ColumnHeaderStyle.None || Columns.Count == 0) return 0;
            IntPtr header = SendMessage(Handle, LVM_GETHEADER, IntPtr.Zero, IntPtr.Zero);
            if (header == IntPtr.Zero) return 0;
            RECT rect;
            if (!GetClientRect(header, out rect)) return 0;
            return Math.Max(0, rect.Bottom - rect.Top);
        }

        private void PaintEmptyText(Graphics g)
        {
            int top = HeaderHeight();
            Rectangle area = new Rectangle(Px(16), top + Px(16), ClientSize.Width - Px(32), ClientSize.Height - top - Px(32));
            if (area.Width <= 0 || area.Height <= 0) return;
            TextFormatFlags flags = TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter |
                TextFormatFlags.WordBreak | TextFormatFlags.NoPrefix;
            int circle = Px(56);
            int gap = Px(14);
            int textHeight = TextRenderer.MeasureText(g, _emptyText, Font, new Size(area.Width, int.MaxValue), flags).Height;
            if (_emptyGlyph.Length > 0 && area.Height >= circle + gap + textHeight)
            {
                // Icono y texto, centrados juntos.
                int badgeTop = area.Top + (area.Height - circle - gap - textHeight) / 2;
                Rectangle badge = new Rectangle(area.Left + (area.Width - circle) / 2, badgeTop, circle, circle);
                SmoothingMode smoothing = g.SmoothingMode;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (SolidBrush brush = new SolidBrush(_emptyGlyphBack)) g.FillEllipse(brush, badge);
                g.SmoothingMode = smoothing;
                using (Font icon = new Font(Theme.IconFontName, circle * 0.42f, FontStyle.Regular, GraphicsUnit.Pixel))
                {
                    TextRenderer.DrawText(g, _emptyGlyph, icon, badge, _emptyGlyphColor,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine |
                        TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
                }
                area = new Rectangle(area.Left, badge.Bottom + gap, area.Width, textHeight);
            }
            TextRenderer.DrawText(g, _emptyText, Font, area, Theme.TextSecondary, flags);
        }

        /// <summary>
        /// La zona de la cabecera a la derecha de la ultima columna la pinta el
        /// tema del sistema: se repinta plana como el resto.
        /// </summary>
        private sealed class HeaderSkin : NativeWindow
        {
            private readonly StyledListView _owner;

            public HeaderSkin(StyledListView owner)
            {
                _owner = owner;
            }

            protected override void WndProc(ref Message m)
            {
                base.WndProc(ref m);
                if (Handle == IntPtr.Zero) return;
                if (m.Msg == WM_PAINT)
                {
                    using (Graphics g = Graphics.FromHwnd(Handle)) PaintRest(g);
                }
                else if ((m.Msg == WM_PRINT || m.Msg == WM_PRINTCLIENT) && m.WParam != IntPtr.Zero)
                {
                    using (Graphics g = Graphics.FromHdc(m.WParam)) PaintRest(g);
                }
            }

            private void PaintRest(Graphics g)
            {
                RECT client;
                if (!GetClientRect(Handle, out client)) return;
                int count = (int)SendMessage(Handle, HDM_GETITEMCOUNT, IntPtr.Zero, IntPtr.Zero);
                int right = 0;
                for (int i = 0; i < count; i++)
                {
                    RECT item = new RECT();
                    if (SendMessage(Handle, HDM_GETITEMRECT, (IntPtr)i, ref item) != IntPtr.Zero)
                        right = Math.Max(right, item.Right);
                }
                if (right >= client.Right) return;
                Rectangle rest = new Rectangle(right, 0, client.Right - right, client.Bottom - client.Top);
                _owner.PaintHeaderBackground(g, rest);
            }
        }
    }

    /// <summary>
    /// Tarjeta de resumen de una pagina: icono, titulo, detalle, una pildora de
    /// estado y, a la derecha, los botones de la pagina (Actions).
    /// </summary>
    public class SummaryCard : CardPanel
    {
        private readonly IconBadge _badge;
        private readonly Label _title;
        private readonly Label _detail;
        private readonly StatusPill _pill;
        private readonly FlowLayoutPanel _actions;
        private bool _layingOut;

        public SummaryCard(string glyph, Color badge, Color glyphColor)
        {
            FillColor = Theme.Surface;
            BackColor = Theme.Background;
            Dock = DockStyle.Top;

            _badge = new IconBadge();
            _badge.Glyph = glyph;
            _badge.BadgeColor = badge;
            _badge.GlyphColor = glyphColor;
            _badge.BackColor = Theme.Surface;

            _title = new Label();
            _title.AutoSize = false;
            _title.AutoEllipsis = true;
            _title.Font = Theme.Ui(13f, FontStyle.Bold);
            _title.ForeColor = Theme.TextPrimary;
            _title.BackColor = Theme.Surface;
            _title.TextAlign = ContentAlignment.MiddleLeft;

            _detail = new Label();
            _detail.AutoSize = false;
            _detail.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _detail.ForeColor = Theme.TextSecondary;
            _detail.BackColor = Theme.Surface;

            _pill = new StatusPill();
            _pill.BackColor = Theme.Surface;
            _pill.Visible = false;
            _pill.TextChanged += delegate { PerformLayout(); };

            _actions = new FlowLayoutPanel();
            _actions.AutoSize = true;
            _actions.AutoSizeMode = AutoSizeMode.GrowAndShrink;
            _actions.WrapContents = false;
            _actions.FlowDirection = FlowDirection.LeftToRight;
            _actions.BackColor = Theme.Surface;
            _actions.Margin = Padding.Empty;
            _actions.Padding = Padding.Empty;
            _actions.ControlAdded += delegate { PerformLayout(); };
            _actions.ControlRemoved += delegate { PerformLayout(); };

            Controls.Add(_badge);
            Controls.Add(_title);
            Controls.Add(_pill);
            Controls.Add(_detail);
            Controls.Add(_actions);
            Height = Px(96);
        }

        public string Title
        {
            get { return _title.Text; }
            set { _title.Text = value ?? string.Empty; PerformLayout(); }
        }

        public string Detail
        {
            get { return _detail.Text; }
            set { _detail.Text = value ?? string.Empty; PerformLayout(); }
        }

        /// <summary>Pildora de estado junto al titulo; se oculta si no tiene texto.</summary>
        public StatusPill Pill { get { return _pill; } }

        /// <summary>Botones de la pagina, alineados a la derecha.</summary>
        public FlowLayoutPanel Actions { get { return _actions; } }

        /// <summary>Icono de la tarjeta (para cambiar icono o colores segun el estado).</summary>
        public IconBadge Badge { get { return _badge; } }

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private static int MeasureHeight(Label label, int width, bool wrap)
        {
            if (string.IsNullOrEmpty(label.Text)) return 0;
            TextFormatFlags flags = TextFormatFlags.NoPrefix | (wrap ? TextFormatFlags.WordBreak : TextFormatFlags.SingleLine);
            return TextRenderer.MeasureText(label.Text, label.Font, new Size(Math.Max(40, width), int.MaxValue), flags).Height;
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            if (_layingOut) return;
            _layingOut = true;
            try { LayoutContent(); }
            finally { _layingOut = false; }
        }

        private void LayoutContent()
        {
            int pad = Px(20);
            int gap = Px(16);
            int badgeSize = Px(48);
            int width = Width;
            _badge.SetBounds(pad, pad, badgeSize, badgeSize);

            bool hasActions = _actions.Controls.Count > 0;
            _actions.Visible = hasActions;
            Size actionsSize = hasActions ? _actions.GetPreferredSize(Size.Empty) : Size.Empty;
            int textLeft = pad + badgeSize + gap;
            int textRight = width - pad;
            // Si la tarjeta es estrecha, los botones bajan debajo del texto.
            bool actionsBelow = hasActions && textRight - actionsSize.Width - gap - textLeft < Px(260);
            if (hasActions && !actionsBelow) textRight -= actionsSize.Width + gap;
            int textWidth = Math.Max(40, textRight - textLeft);

            bool hasPill = _pill.Text.Length > 0;
            if (_pill.Visible != hasPill) _pill.Visible = hasPill;
            int pillHeight = Px(24);
            if (_pill.Height != pillHeight) _pill.Height = pillHeight;
            int pillSpace = hasPill ? _pill.Width + Px(10) : 0;

            int titleHeight = Math.Max(MeasureHeight(_title, textWidth, false), hasPill ? pillHeight : 0);
            int titleNeeded = string.IsNullOrEmpty(_title.Text) ? 0 :
                TextRenderer.MeasureText(_title.Text, _title.Font, Size.Empty, TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine).Width + Px(4);
            int titleWidth = Math.Max(0, Math.Min(titleNeeded, textWidth - pillSpace));
            int detailHeight = MeasureHeight(_detail, textWidth, true);
            int textHeight = titleHeight + (detailHeight > 0 ? Px(4) + detailHeight : 0);

            int contentHeight = Math.Max(badgeSize, textHeight);
            if (hasActions && !actionsBelow) contentHeight = Math.Max(contentHeight, actionsSize.Height);
            int textTop = pad + (contentHeight - textHeight) / 2;
            _title.SetBounds(textLeft, textTop, titleWidth, titleHeight);
            if (hasPill) _pill.Location = new Point(textLeft + titleWidth + Px(10), textTop + (titleHeight - pillHeight) / 2);
            _detail.SetBounds(textLeft, textTop + titleHeight + Px(4), textWidth, detailHeight);
            _badge.Top = pad + (contentHeight - badgeSize) / 2;

            int height = pad + contentHeight + pad;
            if (hasActions)
            {
                if (actionsBelow)
                {
                    _actions.Location = new Point(textLeft, pad + contentHeight + Px(12));
                    height = _actions.Bottom + pad;
                }
                else
                {
                    _actions.Location = new Point(width - pad - actionsSize.Width, pad + (contentHeight - actionsSize.Height) / 2);
                }
            }
            if (Height != height) Height = height;
        }
    }
}
