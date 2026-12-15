using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina Cuarentena: resumen de los archivos aislados y una tarjeta con la
    /// lista, que ocupa el alto disponible, y sus acciones (Ver en VirusTotal,
    /// Restaurar, Eliminar). Sustituye al antiguo dialogo con la misma logica y
    /// los mismos avisos. Funciona tambien con una operacion en curso.
    /// </summary>
    public sealed class QuarantinePage : PageBase
    {
        private const int MaxColumnWidth = 1040;
        private const int CardGap = 16;
        private const int MinListHeight = 150;
        private const string Caption = "Cuarentena";

        private readonly Panel _scroll;
        private readonly SummaryCard _summary;
        private readonly SectionCard _card;
        private readonly LayoutRow _row;
        private readonly StyledListView _list;
        private readonly Label _selection;
        private readonly Label _hashIcon;
        private readonly Label _hash;
        private readonly RoundedButton _refresh;
        private readonly RoundedButton _virusTotal;
        private readonly RoundedButton _restore;
        private readonly RoundedButton _delete;
        private int _rowHeight;
        private bool _layingOut;
        private bool _working;
        private bool _shown;
        private bool _askDefaultYes;
        private readonly Font _selectedFont = Theme.Ui(9.5f, FontStyle.Bold);
        private readonly Font _hintFont = Theme.Ui(9f, FontStyle.Regular);

        /// <summary>
        /// Preguntas y avisos de la pagina (por defecto, Msg.Show). Tambien para
        /// pruebas: se sustituye para no abrir ventanas modales.
        /// </summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        /// <summary>
        /// Se llama tras restaurar o eliminar un archivo (la ventana principal
        /// actualiza su estado, como hacia al cerrar el antiguo dialogo).
        /// </summary>
        public Action QuarantineChanged;

        public QuarantinePage()
        {
            Ask = DefaultAsk;
            Title = "Cuarentena";
            Font = Theme.Ui(9f, FontStyle.Regular);

            SuspendLayout();

            _scroll = new Panel();
            _scroll.Dock = DockStyle.Fill;
            _scroll.AutoScroll = true;
            _scroll.BackColor = Theme.Background;
            _scroll.Layout += delegate { LayoutColumn(); };
            Controls.Add(_scroll);

            _summary = new SummaryCard(Theme.GlyphQuarantine, Theme.AccentSoft, Theme.Accent);
            _summary.Title = "Archivos en cuarentena";
            _summary.Dock = DockStyle.None;
            _refresh = NewButton("Actualizar", ButtonStyle.Secondary, 110);
            _refresh.Click += delegate { if (!_working) LoadEntries(); };
            _summary.Actions.Controls.Add(_refresh);
            _summary.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };
            _scroll.Controls.Add(_summary);

            _card = new SectionCard("Archivos aislados",
                "Selecciona un archivo para restaurarlo si es un falso positivo o para eliminarlo de forma permanente.");
            _card.AutoSize = false;
            _card.Dock = DockStyle.None;
            _card.SizeChanged += delegate { if (!_layingOut) _scroll.PerformLayout(); };

            _row = new LayoutRow(Arrange);
            _selection = NewLabel(string.Empty, 9.5f, FontStyle.Bold, Theme.TextPrimary);
            _virusTotal = NewButton("Ver en VirusTotal", ButtonStyle.Secondary, 150);
            _virusTotal.Click += VirusTotal_Click;
            _restore = NewButton("Restaurar", ButtonStyle.Secondary, 110);
            _restore.Click += Restore_Click;
            _delete = NewButton("Eliminar", ButtonStyle.Danger, 110);
            _delete.Click += Delete_Click;

            _list = new StyledListView();
            _list.MultiSelect = false;
            _list.EmptyGlyph = Theme.GlyphCheck;
            _list.Columns.Add("Fecha", Px(130));
            _list.Columns.Add("Amenaza", Px(240));
            _list.Columns.Add("Archivo original", Px(440));
            _list.Columns.Add("Tamaño", Px(90), HorizontalAlignment.Right);
            _list.SelectedIndexChanged += delegate { UpdateSelection(); };
            _list.DoubleClick += delegate { if (_restore.Enabled) Restore_Click(_list, EventArgs.Empty); };
            _list.KeyDown += delegate(object sender, KeyEventArgs e)
            {
                if (e.KeyCode == Keys.Delete && _delete.Enabled)
                {
                    e.Handled = true;
                    Delete_Click(_list, EventArgs.Empty);
                }
            };

            _hashIcon = new Label();
            _hashIcon.Font = Theme.Icon(10f);
            _hashIcon.Text = Theme.GlyphInfo;
            _hashIcon.ForeColor = Theme.TextMuted;
            _hashIcon.BackColor = Theme.Surface;
            _hashIcon.AutoSize = false;
            _hashIcon.TextAlign = ContentAlignment.MiddleCenter;
            _hash = NewLabel(string.Empty, 8.75f, FontStyle.Regular, Theme.TextSecondary);

            _row.Controls.Add(_selection);
            _row.Controls.Add(_virusTotal);
            _row.Controls.Add(_restore);
            _row.Controls.Add(_delete);
            _row.Controls.Add(_list);
            _row.Controls.Add(_hashIcon);
            _row.Controls.Add(_hash);
            _row.Ready = true;
            _card.AddRow(_row);
            _scroll.Controls.Add(_card);

            ShowEntries(new List<QuarantineEntry>());
            ResumeLayout(true);
        }

        // ------------------------------------------------------------------
        // Acceso para pruebas y para la ventana principal
        // ------------------------------------------------------------------

        public SummaryCard Summary { get { return _summary; } }
        public StyledListView List { get { return _list; } }
        public SectionCard ListCard { get { return _card; } }
        public RoundedButton RefreshButton { get { return _refresh; } }
        public RoundedButton VirusTotalButton { get { return _virusTotal; } }
        public RoundedButton RestoreButton { get { return _restore; } }
        public RoundedButton DeleteButton { get { return _delete; } }

        /// <summary>Se esta restaurando un archivo (la lista y las acciones esperan).</summary>
        public bool IsWorking { get { return _working; } }

        /// <summary>
        /// Una restauracion en marcha no se interrumpe: ni reinicio tras una
        /// actualizacion ni salida (antes lo impedia el dialogo modal).
        /// </summary>
        public override bool SafeToRestart { get { return base.SafeToRestart && !_working; } }

        public override bool BlocksExit { get { return base.BlocksExit || _working; } }

        public override bool HostScrolls { get { return false; } }

        /// <summary>Se vuelve a leer la cuarentena cada vez que se muestra la pagina.</summary>
        public override void OnPageShown()
        {
            base.OnPageShown();
            _shown = true;
            if (!_working) LoadEntries();
        }

        public override void OnPageHidden()
        {
            _shown = false;
            base.OnPageHidden();
        }

        /// <summary>
        /// La cuarentena no depende de la operacion en curso: no se deshabilita
        /// nada. Al terminar (por ejemplo, un analisis que puso archivos en
        /// cuarentena), si la pagina esta a la vista se vuelve a leer la lista.
        /// </summary>
        public override void SetAppBusy(bool busy)
        {
            bool finished = AppBusy && !busy;
            base.SetAppBusy(busy);
            UpdateButtons();
            if (finished && _shown && !_working && !IsDisposed) LoadEntries();
        }

        /// <summary>Vuelve a leer la lista (conserva la seleccion si el archivo sigue).</summary>
        public void RefreshEntries()
        {
            if (!_working) LoadEntries();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _selectedFont.Dispose();
                _hintFont.Dispose();
            }
            base.Dispose(disposing);
        }

        // ------------------------------------------------------------------
        // Construccion
        // ------------------------------------------------------------------

        private static int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private static RoundedButton NewButton(string text, ButtonStyle style, int minWidth)
        {
            RoundedButton button = new RoundedButton();
            button.Text = text;
            button.Style = style;
            button.BackColor = Theme.Surface;
            button.Font = Theme.Ui(9f, FontStyle.Bold);
            button.Size = new Size(minWidth, 34);
            button.Tag = minWidth;
            return button;
        }

        /// <summary>Ancho segun el texto (ya traducido) y alto fijo, en pixeles reales.</summary>
        private static void FitButton(RoundedButton button)
        {
            int min = button.Tag is int ? (int)button.Tag : 100;
            int width = Math.Max(Px(min), TextRenderer.MeasureText(button.Text, button.Font).Width + Px(32));
            int height = Px(34);
            if (button.Width != width || button.Height != height) button.Size = new Size(width, height);
        }

        private static Label NewLabel(string text, float size, FontStyle style, Color color)
        {
            Label label = new Label();
            label.Text = text;
            label.Font = Theme.Ui(size, style);
            label.ForeColor = color;
            label.BackColor = Theme.Surface;
            label.AutoSize = false;
            label.AutoEllipsis = true;
            label.TextAlign = ContentAlignment.MiddleLeft;
            return label;
        }

        // ------------------------------------------------------------------
        // Distribucion
        // ------------------------------------------------------------------

        private void LayoutColumn()
        {
            // Durante la construccion la tarjeta aun no existe.
            if (_layingOut || _card == null || _row == null) return;
            _layingOut = true;
            try
            {
                int available = Math.Max(1, _scroll.ClientSize.Width);
                int width = Math.Min(Px(MaxColumnWidth), available);
                int x = Math.Max(0, (available - width) / 2);
                int y = _scroll.AutoScrollPosition.Y;
                if (_summary.Left != x || _summary.Top != y || _summary.Width != width)
                    _summary.SetBounds(x, y, width, _summary.Height);
                _summary.PerformLayout();
                y += _summary.Height + Px(CardGap);

                // La tarjeta de la lista llega hasta abajo; si no cabe, la pagina se desplaza.
                if (_card.Left != x || _card.Top != y || _card.Width != width)
                    _card.SetBounds(x, y, width, _card.Height);
                _card.PerformLayout();
                int visibleTop = y - _scroll.AutoScrollPosition.Y;
                int cardTarget = _scroll.ClientSize.Height - visibleTop - 1;
                int rowTarget = Math.Max(MinRowHeight(), cardTarget - _card.Padding.Top - _card.Padding.Bottom);
                if (rowTarget != _rowHeight)
                {
                    _rowHeight = rowTarget;
                    _row.PerformLayout();
                    _card.PerformLayout();
                }
            }
            finally
            {
                _layingOut = false;
            }
        }

        private int MinRowHeight()
        {
            return Px(2) + Px(34) + Px(10) + Px(MinListHeight) + Px(8) + Px(24) + Px(14);
        }

        private int Arrange(int width, bool apply)
        {
            int pad = Px(20);
            int inner = Math.Max(Px(120), width - pad * 2);
            FitButton(_virusTotal);
            FitButton(_restore);
            FitButton(_delete);
            int gap = Px(8);
            int buttonsWidth = _virusTotal.Width + gap + _restore.Width + gap + _delete.Width;
            int y = Px(2);
            int lineHeight = _restore.Height;
            int height = Math.Max(_rowHeight, MinRowHeight());
            int detailsHeight = Px(24);
            int listTop = y + lineHeight + Px(10);
            int listHeight = Math.Max(Px(MinListHeight), height - listTop - Px(8) - detailsHeight - Px(14));
            if (apply)
            {
                _delete.Location = new Point(pad + inner - _delete.Width, y);
                _restore.Location = new Point(_delete.Left - gap - _restore.Width, y);
                _virusTotal.Location = new Point(_restore.Left - gap - _virusTotal.Width, y);
                _selection.SetBounds(pad, y, Math.Max(0, inner - buttonsWidth - Px(16)), lineHeight);
                _list.SetBounds(pad, listTop, inner, listHeight);
                FitColumns(inner);
                int detailsTop = listTop + listHeight + Px(8);
                _hashIcon.SetBounds(pad, detailsTop, Px(20), detailsHeight);
                _hash.SetBounds(pad + Px(24), detailsTop, Math.Max(0, inner - Px(24)), detailsHeight);
            }
            return listTop + listHeight + Px(8) + detailsHeight + Px(14);
        }

        /// <summary>Fecha y Tamaño fijos; Amenaza y Archivo original se reparten el resto.</summary>
        private void FitColumns(int width)
        {
            if (_list.Columns.Count < 4) return;
            // Se reserva la barra de desplazamiento solo si las filas no caben.
            bool scrolls = (_list.Items.Count + 1) * Px(32) > _list.Height;
            int available = Math.Max(Px(300), width - (scrolls ? SystemInformation.VerticalScrollBarWidth : 0) - Px(2));
            int date = Px(140);
            int size = Px(100);
            int rest = Math.Max(Px(200), available - date - size);
            int threat = Math.Max(Px(120), rest * 32 / 100);
            int path = Math.Max(Px(80), rest - threat);
            SetColumnWidth(0, date);
            SetColumnWidth(1, threat);
            SetColumnWidth(2, path);
            SetColumnWidth(3, size);
        }

        private void SetColumnWidth(int index, int width)
        {
            if (_list.Columns[index].Width != width) _list.Columns[index].Width = width;
        }

        // ------------------------------------------------------------------
        // Estado
        // ------------------------------------------------------------------

        private void LoadEntries()
        {
            ShowEntries(QuarantineStore.List());
        }

        private void ShowEntries(List<QuarantineEntry> entries)
        {
            QuarantineEntry previous = SelectedEntry();
            string selectedId = previous == null ? null : previous.Id;
            long total = 0;
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                for (int i = 0; i < entries.Count; i++)
                {
                    QuarantineEntry entry = entries[i];
                    total += Math.Max(0, entry.Size);
                    ListViewItem item = new ListViewItem(entry.DateText);
                    item.SubItems.Add(entry.ThreatName);
                    item.SubItems.Add(entry.OriginalPath);
                    item.SubItems.Add(entry.SizeText);
                    item.Tag = entry;
                    _list.Items.Add(item);
                    if (selectedId != null && string.Equals(entry.Id, selectedId, StringComparison.Ordinal))
                    {
                        item.Selected = true;
                        item.Focused = true;
                    }
                }
            }
            finally
            {
                _list.EndUpdate();
            }
            _list.EmptyText = L10n.T("No hay archivos en cuarentena.") + "\n" +
                L10n.T("Las amenazas que ClamGuard aísle aparecerán aquí.");

            int count = entries.Count;
            Subtitle = count == 0
                ? L10n.T("Ningún archivo aislado.")
                : count + L10n.T(" archivo(s) aislado(s). Los archivos están cifrados en disco.");
            if (count == 0)
            {
                _summary.Pill.SetState(L10n.T("Vacía"), Theme.SuccessSoft, Theme.Success, Theme.SuccessBorder);
                _summary.Badge.BadgeColor = Theme.SuccessSoft;
                _summary.Badge.GlyphColor = Theme.Success;
                _summary.Detail = L10n.T("Cuando ClamGuard aísle una amenaza, la guardará aquí cifrada para que no pueda ejecutarse.");
            }
            else
            {
                string pill = count == 1 ? L10n.T("1 elemento") : L10n.T("{0} elementos", count);
                _summary.Pill.SetState(pill, Theme.WarningSoft, Theme.Warning, Theme.WarningBorder);
                _summary.Badge.BadgeColor = Theme.AccentSoft;
                _summary.Badge.GlyphColor = Theme.Accent;
                string files = count == 1
                    ? L10n.T("1 archivo aislado · {0}", ClamAv.FormatBytes(total))
                    : L10n.T("{0} archivos aislados · {1}", count, ClamAv.FormatBytes(total));
                _summary.Detail = files + "\n" + L10n.T("Los archivos en cuarentena se guardan cifrados y no pueden ejecutarse.");
            }
            _summary.Badge.Invalidate();
            UpdateSelection();
            _row.PerformLayout();
        }

        private QuarantineEntry SelectedEntry()
        {
            if (_list.SelectedItems.Count == 0) return null;
            return _list.SelectedItems[0].Tag as QuarantineEntry;
        }

        private void UpdateSelection()
        {
            QuarantineEntry entry = SelectedEntry();
            if (entry == null)
            {
                _selection.Text = _list.Items.Count == 0 ? string.Empty : L10n.T("Ningún archivo seleccionado");
                _selection.ForeColor = Theme.TextSecondary;
                _selection.Font = _hintFont;
                _hash.Text = _list.Items.Count == 0 ? string.Empty : L10n.T("Selecciona un archivo para ver su huella SHA-256.");
            }
            else
            {
                string name = entry.OriginalPath ?? string.Empty;
                try { name = System.IO.Path.GetFileName(name); }
                catch (ArgumentException) { }
                _selection.Text = string.IsNullOrEmpty(name) ? entry.ThreatName : name;
                _selection.ForeColor = Theme.TextPrimary;
                _selection.Font = _selectedFont;
                _hash.Text = string.IsNullOrEmpty(entry.Sha256) ? L10n.T("Huella SHA-256: -") : "SHA-256: " + entry.Sha256.ToLowerInvariant();
            }
            _hashIcon.Visible = _hash.Text.Length > 0;
            UpdateButtons();
        }

        private void UpdateButtons()
        {
            if (_delete == null) return;
            QuarantineEntry entry = SelectedEntry();
            bool free = !_working;
            _refresh.Enabled = free;
            _list.Enabled = free;
            _restore.Enabled = free && entry != null;
            _delete.Enabled = free && entry != null;
            _virusTotal.Enabled = free && entry != null && ThreatHistory.VirusTotalUrl(entry.Sha256) != null;
        }

        private void SetWorking(bool working)
        {
            _working = working;
            UseWaitCursor = working;
            UpdateButtons();
        }

        // ------------------------------------------------------------------
        // Acciones (la misma logica que el antiguo dialogo)
        // ------------------------------------------------------------------

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            IWin32Window owner = FindForm();
            // Las preguntas Si/No proponen «No» por defecto, salvo la de VirusTotal (como el dialogo).
            if (buttons == MessageBoxButtons.YesNo && !_askDefaultYes)
                return Msg.Show(owner, text, caption, buttons, icon, MessageBoxDefaultButton.Button2);
            return Msg.Show(owner, text, caption, buttons, icon);
        }

        private DialogResult AskUser(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> ask = Ask;
            if (ask == null) ask = DefaultAsk;
            return ask(text, caption, buttons, icon);
        }

        private void RaiseChanged()
        {
            Action changed = QuarantineChanged;
            if (changed == null) return;
            try { changed(); }
            catch (Exception ex) { AppLog.Error("Cuarentena: al avisar del cambio: " + ex.Message); }
        }

        private void VirusTotal_Click(object sender, EventArgs e)
        {
            if (_working) return;
            QuarantineEntry entry = SelectedEntry();
            if (entry == null) return;
            string url = ThreatHistory.VirusTotalUrl(entry.Sha256);
            if (url == null) return;
            DialogResult answer;
            _askDefaultYes = true;
            try
            {
                answer = AskUser(
                    "Se abrirá VirusTotal en el navegador para consultar la huella SHA-256 del archivo:\n\n" + entry.Sha256 +
                    "\n\nSolo se envía la huella, no el archivo. ¿Continuar?",
                    "VirusTotal", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            }
            finally
            {
                _askDefaultYes = false;
            }
            if (answer == DialogResult.Yes) SafeShell.OpenUrl(url);
        }

        private async void Restore_Click(object sender, EventArgs e)
        {
            if (_working) return;
            QuarantineEntry entry = SelectedEntry();
            if (entry == null)
            {
                AskUser("Selecciona un archivo de la lista.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            bool programFiles = SecureFs.IsProgramFilesLocation(entry.OriginalPath);
            DialogResult confirm = AskUser(
                "Se restaurará el archivo a:\n" + entry.OriginalPath + "\n\n" +
                (programFiles ? "Está en Archivos de programa: solo se restaurará si tiene una firma digital válida.\n\n" : string.Empty) +
                "Si se trata de un falso positivo, quizá debas excluirlo del análisis. ¿Continuar?",
                "Restaurar archivo", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            // Si es un falso positivo, se puede marcar como seguro para que el
            // residente no lo vuelva a poner en cuarentena nada más restaurarlo.
            bool allow = AskUser(
                "¿Marcar este archivo como seguro?\n\nSi lo marcas, ClamGuard no volverá a actuar sobre este archivo " +
                "exacto (por su huella SHA-256) aunque el motor lo detecte. Hazlo solo si estás seguro de que es un falso positivo.",
                "Restaurar archivo", MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
            if (allow) AllowList.Add(entry.Sha256, entry.ThreatName + " " + entry.OriginalPath);

            string error = null;
            bool ok = false;
            SetWorking(true);
            try
            {
                ok = await Task.Run(delegate { return QuarantineStore.Restore(entry, false, programFiles, out error); });
                if (IsDisposed) return;
                if (!ok && error != null && error.IndexOf("Ya existe", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    DialogResult overwrite = AskUser("Ya existe un archivo en la ruta original. ¿Sobrescribirlo?",
                        "Restaurar archivo", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                    if (overwrite == DialogResult.Yes)
                        ok = await Task.Run(delegate { return QuarantineStore.Restore(entry, true, programFiles, out error); });
                }
            }
            catch (Exception ex)
            {
                ok = false;
                error = ex.Message;
            }
            finally
            {
                if (!IsDisposed) SetWorking(false);
            }
            if (IsDisposed) return;

            if (ok)
            {
                AskUser("Archivo restaurado correctamente.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                LoadEntries();
                RaiseChanged();
            }
            else
            {
                AskUser(string.IsNullOrEmpty(error) ? "Error" : error, "Restaurar archivo", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void Delete_Click(object sender, EventArgs e)
        {
            if (_working) return;
            QuarantineEntry entry = SelectedEntry();
            if (entry == null)
            {
                AskUser("Selecciona un archivo de la lista.", Caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            DialogResult confirm = AskUser(
                "Se eliminará permanentemente la copia en cuarentena de:\n" + entry.OriginalPath + "\n\n¿Continuar?",
                "Eliminar de la cuarentena", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            string error;
            if (QuarantineStore.DeleteEntry(entry, out error))
            {
                LoadEntries();
                RaiseChanged();
            }
            else
            {
                AskUser(string.IsNullOrEmpty(error) ? "Error" : error, Caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        /// <summary>
        /// Fila de la tarjeta que coloca sus controles con una funcion (ancho,
        /// aplicar) que devuelve la altura necesaria.
        /// </summary>
        private sealed class LayoutRow : Panel
        {
            private readonly Func<int, bool, int> _arrange;
            private bool _arranging;

            public LayoutRow(Func<int, bool, int> arrange)
            {
                _arrange = arrange;
                // Transparente: la tarjeta pinta su fondo y su borde redondeado bajo la fila.
                SetStyle(ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor |
                    ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint, true);
                BackColor = Color.Transparent;
                Height = 100;
            }

            public bool Ready { get; set; }

            public override Size GetPreferredSize(Size proposedSize)
            {
                if (!Ready) return new Size(proposedSize.Width, Height);
                int width = proposedSize.Width > 0 ? proposedSize.Width : Width;
                return new Size(width, _arrange(width, false));
            }

            protected override void OnLayout(LayoutEventArgs levent)
            {
                base.OnLayout(levent);
                if (_arranging || !Ready) return;
                _arranging = true;
                try
                {
                    int height = _arrange(Width, true);
                    if (Height != height) Height = height;
                }
                finally
                {
                    _arranging = false;
                }
                Invalidate();
            }
        }
    }
}
