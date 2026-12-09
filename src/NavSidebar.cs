using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Text;
using System.Windows.Forms;

namespace ClamGuard
{
    public sealed class NavEventArgs : EventArgs
    {
        public string Key { get; private set; }
        public bool IsPage { get; private set; }

        public NavEventArgs(string key, bool isPage)
        {
            Key = key;
            IsPage = isPage;
        }
    }

    /// <summary>Entrada del menu lateral: icono + texto, con estado seleccionado y hover.</summary>
    public sealed class NavItem : Control
    {
        private bool _selected;
        private bool _hover;

        public string Key { get; private set; }
        public string Glyph { get; private set; }
        public bool IsPage { get; private set; }

        public NavItem(string key, string glyph, string text, bool isPage)
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw |
                ControlStyles.Selectable, true);
            Key = key;
            Glyph = glyph;
            IsPage = isPage;
            Text = text;
            BackColor = Theme.Surface;
            Cursor = Cursors.Hand;
            Height = 40;
        }

        public bool Selected
        {
            get { return _selected; }
            set { if (_selected == value) return; _selected = value; Invalidate(); }
        }

        private int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space) { OnClick(EventArgs.Empty); e.Handled = true; }
            base.OnKeyDown(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            Color back = _selected ? Theme.AccentSoft : (_hover ? Theme.Background : Theme.Surface);
            Color fore = _selected ? Theme.Accent : Theme.TextSecondary;
            g.Clear(back);
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            if (_selected)
            {
                using (SolidBrush bar = new SolidBrush(Theme.Accent))
                    g.FillRectangle(bar, 0, 0, Px(3), Height);
            }
            Rectangle iconBox = new Rectangle(Px(16), 0, Px(24), Height);
            Rectangle textBox = new Rectangle(Px(48), 0, Math.Max(1, Width - Px(48) - Px(8)), Height);
            StringFormat center = new StringFormat(StringFormat.GenericTypographic);
            center.Alignment = StringAlignment.Center;
            center.LineAlignment = StringAlignment.Center;
            StringFormat left = new StringFormat(StringFormat.GenericTypographic);
            left.LineAlignment = StringAlignment.Center;
            left.Trimming = StringTrimming.EllipsisCharacter;
            left.FormatFlags |= StringFormatFlags.NoWrap;
            using (center)
            using (left)
            using (Font icon = Theme.Icon(12f))
            using (Font font = Theme.Ui(9.5f, _selected ? FontStyle.Bold : FontStyle.Regular))
            using (SolidBrush brush = new SolidBrush(fore))
            {
                g.DrawString(Glyph, icon, brush, iconBox, center);
                g.DrawString(Text, font, brush, textBox, left);
            }
        }
    }

    /// <summary>Menu lateral de la ventana principal.</summary>
    public sealed class NavSidebar : Panel
    {
        private readonly List<NavItem> _top = new List<NavItem>();
        private readonly List<NavItem> _bottom = new List<NavItem>();
        private readonly IconBadge _logo = new IconBadge();
        private readonly Label _title = new Label();
        private readonly Label _activityText = new Label();
        private readonly ProgressBarEx _activityBar = new ProgressBarEx();
        private bool _separator;
        private string _selectedKey;

        public event EventHandler<NavEventArgs> ItemClicked;

        public NavSidebar()
        {
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.OptimizedDoubleBuffer, true);
            Dock = DockStyle.Left;
            BackColor = Theme.Surface;
            // Sin Px: el escalado automatico de la ventana ya lo multiplica por el DPI.
            Width = 220;

            _logo.Glyph = Theme.GlyphShield;
            _logo.BackColor = Theme.Surface;
            _title.Text = "ClamGuard";
            _title.Font = Theme.Ui(13f, FontStyle.Bold);
            _title.ForeColor = Theme.TextPrimary;
            _title.BackColor = Theme.Surface;
            _title.AutoSize = false;
            _title.TextAlign = ContentAlignment.MiddleLeft;
            _activityText.Font = Theme.Ui(8.5f, FontStyle.Regular);
            _activityText.ForeColor = Theme.TextSecondary;
            _activityText.BackColor = Theme.Surface;
            _activityText.AutoSize = false;
            _activityText.AutoEllipsis = true;
            _activityText.Visible = false;
            _activityBar.Visible = false;
            Controls.Add(_logo);
            Controls.Add(_title);
            Controls.Add(_activityText);
            Controls.Add(_activityBar);
        }

        private int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        public string SelectedKey { get { return _selectedKey; } }

        /// <summary>Texto de la actividad en curso (vacio si no hay ninguna).</summary>
        public string ActivityText { get { return _activityText.Text; } }

        public NavItem AddItem(string key, string glyph, string text, bool isPage)
        {
            NavItem item = new NavItem(key, glyph, text, isPage);
            item.Click += delegate { RaiseClicked(item); };
            (_separator ? _bottom : _top).Add(item);
            Controls.Add(item);
            PerformLayout();
            return item;
        }

        public void AddSeparator()
        {
            _separator = true;
        }

        public void Select(string key)
        {
            NavItem target = Find(key);
            if (target == null || !target.IsPage) return;
            _selectedKey = key;
            foreach (NavItem item in _top) item.Selected = item == target;
            foreach (NavItem item in _bottom) item.Selected = item == target;
        }

        public void PerformClick(string key)
        {
            NavItem item = Find(key);
            if (item != null) RaiseClicked(item);
        }

        public void SetActivity(string text, int percent)
        {
            bool show = !string.IsNullOrEmpty(text);
            _activityText.Text = text ?? "";
            _activityBar.IsIndeterminate = show && percent < 0;
            if (show && percent >= 0) _activityBar.Value = percent;
            _activityText.Visible = show;
            _activityBar.Visible = show;
            PerformLayout();
        }

        private NavItem Find(string key)
        {
            foreach (NavItem item in _top) if (item.Key == key) return item;
            foreach (NavItem item in _bottom) if (item.Key == key) return item;
            return null;
        }

        private void RaiseClicked(NavItem item)
        {
            EventHandler<NavEventArgs> handler = ItemClicked;
            if (handler != null) handler(this, new NavEventArgs(item.Key, item.IsPage));
        }

        protected override void OnDpiChangedAfterParent(EventArgs e)
        {
            base.OnDpiChangedAfterParent(e);
            Width = Px(220);
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            int w = ClientSize.Width - 1; // deja sitio al borde derecho
            int itemH = Px(40);
            int pad = Px(16);

            _logo.SetBounds(pad, Px(20), Px(36), Px(36));
            _title.SetBounds(pad + Px(36) + Px(10), Px(20), Math.Max(1, w - pad - Px(46) - pad), Px(36));

            int y = Px(76);
            foreach (NavItem item in _top)
            {
                item.SetBounds(0, y, w, itemH);
                y += itemH;
            }

            int bottom = ClientSize.Height - Px(8);
            for (int i = _bottom.Count - 1; i >= 0; i--)
            {
                bottom -= itemH;
                _bottom[i].SetBounds(0, bottom, w, itemH);
            }

            if (_activityBar.Visible)
            {
                bottom -= Px(6);
                _activityBar.SetBounds(pad, bottom - Px(8), Math.Max(1, w - pad * 2), Px(8));
                bottom -= Px(8) + Px(4);
                _activityText.SetBounds(pad, bottom - Px(18), Math.Max(1, w - pad * 2), Px(18));
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (Pen pen = new Pen(Theme.Border))
                e.Graphics.DrawLine(pen, ClientSize.Width - 1, 0, ClientSize.Width - 1, ClientSize.Height);
        }
    }
}
