using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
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

        /// <summary>
        /// Corte de los procesos de una amenaza al pulsar Cuarentena o Borrar (sustituible en
        /// las pruebas). Por defecto confirmado por el usuario: también corta las heurísticas
        /// y PUA firmadas, nunca lo protegido ni lo permitido.
        /// </summary>
        public Func<string, string, KillReport> StopProcesses = ProcessTerminator.StopConfirmed;

        private Dictionary<string, string> _detectionNotes;
        private readonly List<string> _actionNotes = new List<string>();
        private const int MaxNotesInSummary = 8;

        /// <summary>
        /// Notas del corte hecho al detectar (ruta -> nota): se muestran en la columna
        /// «Procesos». Si al actuar ya no queda nada que cortar, el historial lleva la nota de
        /// entonces.
        /// </summary>
        public Dictionary<string, string> DetectionNotes
        {
            get { return _detectionNotes; }
            set
            {
                _detectionNotes = value;
                RefreshStatus();
            }
        }

        /// <summary>Avisos y confirmaciones (sustituible en las pruebas).</summary>
        public Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> Ask;

        public ThreatDialog(ScanResult result, AppSettings settings, Action<LogLevel, string> log)
        {
            _result = result;
            _settings = settings;
            _log = log;
            Ask = DefaultAsk;
            BuildUi();
        }

        private DialogResult DefaultAsk(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            // Las confirmaciones (Sí/No) se abren con «No» seleccionado.
            MessageBoxDefaultButton def = buttons == MessageBoxButtons.YesNo
                ? MessageBoxDefaultButton.Button2 : MessageBoxDefaultButton.Button1;
            return Msg.Show(this, text, caption, buttons, icon, def);
        }

        private DialogResult AskUser(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            Func<string, string, MessageBoxButtons, MessageBoxIcon, DialogResult> ask = Ask;
            if (ask == null) ask = DefaultAsk;
            return ask(text, caption, buttons, icon);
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
            // La nota del corte puede no caber en la columna: se ve entera al pasar el ratón.
            _list.ShowItemToolTips = true;
            _list.BorderStyle = BorderStyle.FixedSingle;
            _list.Font = Theme.Ui(8.75f, FontStyle.Regular);
            _list.BackColor = Color.White;
            _list.ForeColor = Theme.TextPrimary;
            _list.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _list.Location = new Point(24, 84);
            _list.Size = new Size(792, 320);
            _list.Columns.Add("Archivo", 400);
            _list.Columns.Add("Firma detectada", 170);
            _list.Columns.Add("Procesos", 200);
            for (int i = 0; i < _result.Threats.Count; i++)
            {
                ScanThreat threat = _result.Threats[i];
                ListViewItem item = new ListViewItem(threat.Path);
                item.SubItems.Add(threat.Signature);
                item.SubItems.Add(string.Empty);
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
            QuarantineAll();
        }

        private void DeleteAll_Click(object sender, EventArgs e)
        {
            DeleteAll();
        }

        /// <summary>
        /// Cuarentena de todas las amenazas: por cada una, primero se cortan sus procesos y luego
        /// se pone en cuarentena (si está en uso, un reintento tras 2 s y queda pendiente).
        /// </summary>
        public void QuarantineAll()
        {
            int ok = 0;
            int pending = 0;
            int failed = 0;
            _actionNotes.Clear();
            Cursor = Cursors.WaitCursor;
            try
            {
                for (int i = 0; i < _result.Threats.Count; i++)
                {
                    ScanThreat threat = _result.Threats[i];
                    string note = StopBeforeAction(threat);
                    ThreatActionOutcome outcome = ThreatActions.QuarantineOrPend(threat.Path, threat.Signature, note, _log, true);
                    if (outcome == ThreatActionOutcome.Done) ok++;
                    else if (outcome == ThreatActionOutcome.Pending) pending++;
                    else if (outcome == ThreatActionOutcome.Failed) failed++;
                    if (outcome == ThreatActionOutcome.Done || outcome == ThreatActionOutcome.Pending)
                        StateStore.RecordThreat(FullPath(threat.Path), threat.Signature);
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }

            AskUser(WithStopNotes(QuarantineSummary(ok, pending, failed), _actionNotes), "Cuarentena", MessageBoxButtons.OK,
                failed > 0 || pending > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            if (failed == 0) DialogResult = DialogResult.OK;
            Close();
        }

        /// <summary>
        /// Borrado de todas las amenazas tras confirmarlo: por cada una, primero se cortan sus
        /// procesos y luego se elimina (si está en uso, un reintento tras 2 s y queda pendiente).
        /// </summary>
        public void DeleteAll()
        {
            DialogResult confirm = AskUser(
                "Se eliminarán definitivamente " + _result.Threats.Count + " archivo(s). Esta acción no se puede deshacer.\n\n¿Continuar?",
                "Eliminar amenazas", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (confirm != DialogResult.Yes) return;

            int ok = 0;
            int pending = 0;
            int failed = 0;
            _actionNotes.Clear();
            Cursor = Cursors.WaitCursor;
            try
            {
                for (int i = 0; i < _result.Threats.Count; i++)
                {
                    ScanThreat threat = _result.Threats[i];
                    string note = StopBeforeAction(threat);
                    ThreatActionOutcome outcome = ThreatActions.DeleteOrPend(threat.Path, threat.Signature, note, _log, true);
                    if (outcome == ThreatActionOutcome.Done) ok++;
                    else if (outcome == ThreatActionOutcome.Pending) pending++;
                    else if (outcome == ThreatActionOutcome.Failed) failed++;
                }
            }
            finally
            {
                Cursor = Cursors.Default;
            }

            AskUser(WithStopNotes(DeleteSummary(ok, pending, failed), _actionNotes), "Eliminar amenazas", MessageBoxButtons.OK,
                failed > 0 || pending > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
            if (failed == 0) DialogResult = DialogResult.OK;
            Close();
        }

        /// <summary>Aviso tras la cuarentena (en español; Msg lo traduce).</summary>
        public static string QuarantineSummary(int ok, int pending, int failed)
        {
            string message = ok + " archivo(s) en cuarentena.";
            if (pending > 0) message += "\n" + pending + " archivo(s) están en uso y se pondrán en cuarentena al reiniciar.";
            if (failed > 0) message += "\n" + failed + " archivo(s) no se pudieron mover. Revisa el registro.";
            return message;
        }

        /// <summary>Aviso tras el borrado (en español; Msg lo traduce).</summary>
        public static string DeleteSummary(int ok, int pending, int failed)
        {
            string message = ok + " archivo(s) eliminados.";
            if (pending > 0) message += "\n" + pending + " archivo(s) están en uso y se eliminarán al reiniciar.";
            if (failed > 0) message += "\n" + failed + " archivo(s) no se pudieron eliminar. Revisa el registro.";
            return message;
        }

        // Corta los procesos de la amenaza (el usuario eligió actuar). Devuelve la nota para el
        // historial: la de ahora o, si ya no quedaba nada, la del corte al detectarla.
        private string StopBeforeAction(ScanThreat threat)
        {
            string note = string.Empty;
            Func<string, string, KillReport> stop = StopProcesses;
            if (stop != null)
            {
                try
                {
                    KillReport report = stop(threat.Path, threat.Signature);
                    if (report != null && !string.IsNullOrEmpty(report.Note))
                    {
                        note = report.Note;
                        _actionNotes.Add(FileName(threat.Path) + ": " + note);
                        if (_log != null) _log(LogLevel.Info, "Corte de procesos (" + threat.Path + "): " + note);
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Warn("Corte de procesos: " + ex.Message);
                }
            }
            if (note.Length == 0 && _detectionNotes != null)
            {
                string earlier;
                if (_detectionNotes.TryGetValue(threat.Path, out earlier) && !string.IsNullOrEmpty(earlier)) note = earlier;
            }
            return note;
        }

        /// <summary>
        /// Añade al aviso final las notas del corte hecho al actuar («archivo: nota»), como
        /// mucho <see cref="MaxNotesInSummary"/>.
        /// </summary>
        public static string WithStopNotes(string summary, IList<string> notes)
        {
            if (notes == null || notes.Count == 0) return summary;
            StringBuilder text = new StringBuilder(summary);
            text.Append("\n");
            for (int i = 0; i < notes.Count && i < MaxNotesInSummary; i++) text.Append("\n").Append(notes[i]);
            if (notes.Count > MaxNotesInSummary) text.Append("\n…");
            return text.ToString();
        }

        /// <summary>Texto de la columna «Procesos» de la fila (para las pruebas).</summary>
        public string StatusOf(int index)
        {
            if (index < 0 || index >= _list.Items.Count) return null;
            return _list.Items[index].SubItems[2].Text;
        }

        // Columna «Procesos»: la nota del corte al detectar, traducida.
        private void RefreshStatus()
        {
            if (_list == null) return;
            for (int i = 0; i < _list.Items.Count && i < _result.Threats.Count; i++)
            {
                string note = null;
                if (_detectionNotes != null) _detectionNotes.TryGetValue(_result.Threats[i].Path ?? string.Empty, out note);
                string text = string.IsNullOrEmpty(note) ? string.Empty : L10n.Tr(note);
                _list.Items[i].SubItems[2].Text = text;
                _list.Items[i].ToolTipText = text;
            }
        }

        private static string FileName(string path)
        {
            try { return Path.GetFileName(path); }
            catch { return path; }
        }

        private static string FullPath(string path)
        {
            try { return Path.GetFullPath(path); }
            catch { return path; }
        }
    }
}
