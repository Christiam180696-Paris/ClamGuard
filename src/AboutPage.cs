using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina Acerca de: tarjeta de presentacion (version, descripcion y autor),
    /// tarjeta de enlaces y tarjetas de licencia y creditos y de convivencia con
    /// Windows. Sustituye a la antigua ventana «Acerca de ClamGuard» con los
    /// mismos textos y enlaces.
    /// </summary>
    public sealed class AboutPage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int TwoColumnWidth = 820;

        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly List<SectionCard> _cards = new List<SectionCard>();
        private readonly List<LinkLabel> _links = new List<LinkLabel>();
        private bool _layingOut;
        private bool _relayoutPending;
        // La distribucion en curso es el reintento: no se programa otro.
        private bool _inRelayout;

        /// <summary>Abre una direccion web (por defecto, en el navegador). Tambien para pruebas.</summary>
        public Action<string> OpenUrl;

        public AboutPage()
        {
            OpenUrl = delegate(string url) { SafeShell.OpenUrl(url); };
            Title = "Acerca de";
            Subtitle = L10n.T("ClamGuard {0} · protección antivirus con el motor ClamAV", AppPaths.ProductVersion);
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphShield, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "ClamGuard";
            _summary.Dock = DockStyle.None;
            _summary.Pill.SetState(L10n.T("Versión {0}", AppPaths.ProductVersion), Theme.AccentSoft, Theme.Accent, Theme.AccentBorder);
            _summary.Detail = L10n.T("Interfaz y protección residente para el motor antivirus ClamAV.") + "\n" +
                L10n.T("Creado por David Casas M") + "\n" +
                L10n.T("Continuado por Christiam: una readaptación más completa sobre la base de David Casas, con funciones nuevas y mejoradas, y con Windows Defender y ClamGuard funcionando juntos para reforzar la seguridad.");
            _summary.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _scroll.Controls.Add(_summary);

            SectionCard links = NewCard("Enlaces", "Sigue el proyecto y a su autor.");
            AddRows(links, new InfoRow[]
            {
                LinkRow(Theme.GlyphCode, "GitHub", "https://github.com/davidcasascompetenciadigital-prog"),
                LinkRow(Theme.GlyphVideo, "YouTube", "https://www.youtube.com/@Competencia_Digital"),
                LinkRow(Theme.GlyphPlay, "Twitch", "https://www.twitch.tv/davidcasasm")
            });

            SectionCard credits = NewCard("Licencia y créditos", string.Empty);
            AddRows(credits, new InfoRow[]
            {
                new InfoRow(Theme.GlyphDocument, "Licencia",
                    "Creative Commons Compartir-Igual-Mención. Software GRATUITO, sin garantía ni soporte adicional."),
                new InfoRow(Theme.GlyphShield, "Motor ClamAV",
                    "ClamAV es software libre de Cisco Talos. ClamGuard no incluye el motor ni las firmas: los descarga desde sus fuentes oficiales.")
            });

            SectionCard windows = NewCard("Convivencia con Windows", string.Empty);
            AddRows(windows, new InfoRow[]
            {
                new InfoRow(Theme.GlyphInfo, "Icono en el área de notificación",
                    "Mientras el residente está activo, ClamGuard muestra un icono en el área de notificación."),
                new InfoRow(Theme.GlyphLock, "Windows Defender",
                    "Windows Defender sigue protegiendo el equipo a la vez: ClamGuard solo excluye sus carpetas internas y sus programas para no analizarse dos veces.")
            });

            ResumeLayout(true);
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas
        // ------------------------------------------------------------------

        public SummaryCard Summary { get { return _summary; } }

        /// <summary>Enlaces de la pagina (GitHub, YouTube, Twitch).</summary>
        public IList<LinkLabel> LinkLabels { get { return _links.AsReadOnly(); } }

        public override bool HostScrolls { get { return false; } }

        public override void OnPageShown()
        {
            base.OnPageShown();
            // Ya con su tamano definitivo: el area desplazable se ajusta al contenido.
            _scroll.PerformLayout();
        }

        protected override void OnVisibleChanged(EventArgs e)
        {
            base.OnVisibleChanged(e);
            if (Visible) _scroll.PerformLayout();
        }

        // ------------------------------------------------------------------
        // Construccion
        // ------------------------------------------------------------------

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private SectionCard NewCard(string title, string description)
        {
            SectionCard card = new SectionCard(title, description);
            card.AutoSize = false;
            card.Dock = DockStyle.None;
            card.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _cards.Add(card);
            _scroll.Controls.Add(card);
            return card;
        }

        private void AddRows(SectionCard card, InfoRow[] rows)
        {
            for (int i = 0; i < rows.Length; i++)
            {
                rows[i].ShowSeparator = i < rows.Length - 1;
                rows[i].SizeNeeded += delegate { if (!_layingOut) _scroll.PerformLayout(); };
                card.AddRow(rows[i]);
            }
        }

        private InfoRow LinkRow(string glyph, string name, string url)
        {
            LinkLabel link = Links.Create(url, delegate
            {
                Action<string> open = OpenUrl;
                if (open != null) open(url);
            });
            link.AutoSize = false;
            link.AutoEllipsis = true;
            _links.Add(link);
            return new InfoRow(glyph, name, link);
        }

        // ------------------------------------------------------------------
        // Distribucion
        // ------------------------------------------------------------------

        /// <summary>
        /// Resumen arriba; debajo, Enlaces y Licencia y creditos lado a lado (con
        /// el mismo alto) si hay sitio, y Convivencia con Windows a todo el ancho.
        /// En una ventana estrecha, todas las tarjetas una debajo de otra.
        /// </summary>
        private void LayoutColumn()
        {
            if (_layingOut || _summary == null || _cards.Count < 3) return;
            _layingOut = true;
            try
            {
                int available = Math.Max(1, _scroll.ClientSize.Width);
                int width = Math.Min(Px(MaxColumnWidth), available);
                int x = Math.Max(0, (available - width) / 2);
                int y = _scroll.AutoScrollPosition.Y;
                int gap = Px(CardGap);
                if (_summary.Left != x || _summary.Top != y || _summary.Width != width)
                    _summary.SetBounds(x, y, width, _summary.Height);
                _summary.PerformLayout();
                y += _summary.Height + gap;

                SectionCard left = _cards[0];
                SectionCard right = _cards[1];
                if (width >= Px(TwoColumnWidth))
                {
                    int half = (width - gap) / 2;
                    int height = Math.Max(left.ContentHeight(half), right.ContentHeight(width - gap - half));
                    PlaceCard(left, x, y, half, height);
                    PlaceCard(right, x + half + gap, y, width - gap - half, height);
                    y += Math.Max(left.Height, right.Height) + gap;
                }
                else
                {
                    PlaceCard(left, x, y, width, 0);
                    y += left.Height + gap;
                    PlaceCard(right, x, y, width, 0);
                    y += right.Height + gap;
                }
                for (int i = 2; i < _cards.Count; i++)
                {
                    PlaceCard(_cards[i], x, y, width, 0);
                    y += _cards[i].Height + gap;
                }

                // Si las tarjetas cambian de tamano durante esta misma distribucion
                // (por ejemplo, de una columna a dos al crecer la ventana), el area
                // desplazable se queda con el alto anterior y aparece una barra sin
                // nada debajo: se vuelve a distribuir en cuanto termine esta. Solo un
                // reintento por distribucion: si tras el no cambia, no se insiste.
                int contentHeight = y - gap - _scroll.AutoScrollPosition.Y;
                if (_scroll.DisplayRectangle.Height > Math.Max(contentHeight, _scroll.ClientSize.Height) + 1 &&
                    _scroll.IsHandleCreated && !_relayoutPending && !_inRelayout)
                {
                    _relayoutPending = true;
                    _scroll.BeginInvoke((MethodInvoker)delegate
                    {
                        _relayoutPending = false;
                        if (_scroll.IsDisposed) return;
                        _inRelayout = true;
                        try { _scroll.PerformLayout(); }
                        finally { _inRelayout = false; }
                    });
                }
            }
            finally
            {
                _layingOut = false;
            }
        }

        private static void PlaceCard(SectionCard card, int x, int y, int width, int minHeight)
        {
            card.MinimumCardHeight = minHeight;
            if (card.Left != x || card.Top != y || card.Width != width)
                card.SetBounds(x, y, width, card.Height);
            card.PerformLayout();
        }

        /// <summary>
        /// Fila con un icono, un titulo y un texto (o un enlace) que se ajusta al
        /// ancho; opcionalmente con una linea de separacion debajo.
        /// </summary>
        private sealed class InfoRow : Panel
        {
            private readonly IconBadge _badge;
            private readonly Label _title;
            private readonly Control _body;
            private bool _separator;
            private bool _arranging;

            /// <summary>El texto cambio (por ejemplo, al traducirse) y la fila necesita otro alto.</summary>
            public event EventHandler SizeNeeded;

            public InfoRow(string glyph, string title, string text)
                : this(glyph, title, NewBody(text))
            {
            }

            public InfoRow(string glyph, string title, Control body)
            {
                SetStyle(ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor |
                    ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint, true);
                BackColor = Color.Transparent;

                _badge = new IconBadge();
                _badge.Glyph = glyph;
                _badge.BadgeColor = Theme.AccentSoft;
                _badge.GlyphColor = Theme.Accent;
                _badge.BackColor = Theme.Surface;
                _badge.CornerRadius = 8;

                _title = new Label();
                _title.AutoSize = false;
                _title.AutoEllipsis = true;
                _title.Text = title;
                _title.Font = Theme.Ui(9.5f, FontStyle.Bold);
                _title.ForeColor = Theme.TextPrimary;
                _title.BackColor = Theme.Surface;

                _body = body;
                _body.BackColor = Theme.Surface;

                Controls.Add(_badge);
                Controls.Add(_title);
                Controls.Add(_body);
                _title.TextChanged += delegate { OnTextsChanged(); };
                _body.TextChanged += delegate { OnTextsChanged(); };
                Height = 60;
            }

            public bool ShowSeparator
            {
                get { return _separator; }
                set { _separator = value; Invalidate(); }
            }

            private static Label NewBody(string text)
            {
                Label label = new Label();
                label.AutoSize = false;
                label.Text = text;
                label.Font = Theme.Ui(9f, FontStyle.Regular);
                label.ForeColor = Theme.TextSecondary;
                return label;
            }

            private static int Px(int value)
            {
                return (int)Math.Round(value * Theme.DpiScale);
            }

            private void OnTextsChanged()
            {
                PerformLayout();
                EventHandler handler = SizeNeeded;
                if (handler != null) handler(this, EventArgs.Empty);
            }

            private int TextLeft { get { return Px(20) + Px(36) + Px(14); } }

            private int BodyHeight(int textWidth)
            {
                if (string.IsNullOrEmpty(_body.Text)) return 0;
                bool wrap = !(_body is LinkLabel);
                TextFormatFlags flags = TextFormatFlags.NoPrefix | (wrap ? TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl : TextFormatFlags.SingleLine);
                return TextRenderer.MeasureText(_body.Text, _body.Font, new Size(Math.Max(40, textWidth), int.MaxValue), flags).Height;
            }

            private int Arrange(int width, bool apply)
            {
                int pad = Px(20);
                int badge = Px(36);
                int top = Px(12);
                int textLeft = TextLeft;
                int textWidth = Math.Max(Px(60), width - textLeft - pad);
                int titleHeight = TextRenderer.MeasureText("Ag", _title.Font).Height;
                int bodyHeight = BodyHeight(textWidth);
                int textHeight = titleHeight + (bodyHeight > 0 ? Px(2) + bodyHeight : 0);
                int content = Math.Max(badge, textHeight);
                if (apply)
                {
                    int textTop = top + (content - textHeight) / 2;
                    _badge.SetBounds(pad, top + (content - badge) / 2, badge, badge);
                    _title.SetBounds(textLeft, textTop, textWidth, titleHeight);
                    if (_body is LinkLabel)
                    {
                        // El enlace solo ocupa su texto: fuera de el no se pulsa.
                        int linkWidth = Math.Min(textWidth, TextRenderer.MeasureText(_body.Text, _body.Font).Width + Px(4));
                        _body.SetBounds(textLeft, textTop + titleHeight + Px(2), linkWidth, bodyHeight);
                    }
                    else
                    {
                        _body.SetBounds(textLeft, textTop + titleHeight + Px(2), textWidth, bodyHeight);
                    }
                }
                return top + content + top;
            }

            public override Size GetPreferredSize(Size proposedSize)
            {
                int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
                return new Size(width, Arrange(width, false));
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                if (_arranging) return;
                _arranging = true;
                try
                {
                    int height = Arrange(Width, true);
                    if (Height != height) Height = height;
                }
                finally
                {
                    _arranging = false;
                }
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                base.OnPaint(e);
                if (!_separator) return;
                using (Pen pen = new Pen(Theme.Border))
                    e.Graphics.DrawLine(pen, TextLeft, Height - 1, Width - Px(20), Height - 1);
            }
        }
    }
}
