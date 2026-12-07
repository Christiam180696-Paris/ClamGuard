using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Visor de la carpeta de datos de ClamGuard.
    ///
    /// La carpeta solo es accesible para SYSTEM y Administradores (protege la
    /// cuarentena y los registros con rutas de todos los usuarios), así que el
    /// Explorador de Windows, que se ejecuta con los permisos normales del
    /// usuario, no puede abrirla. ClamGuard sí, porque se ejecuta elevado: este
    /// visor muestra los archivos, permite leer los de texto y guardar una copia
    /// en otra carpeta (por ejemplo, para enviar un registro).
    /// </summary>
    public sealed class DataFolderDialog : Form
    {
        private const long MaxViewBytes = 4L * 1024 * 1024;
        private readonly string _root;
        private string _current;
        private readonly ListView _list;
        private readonly Label _path;

        public DataFolderDialog(string folder)
        {
            _root = AppPaths.DataDir;
            _current = AppPaths.IsUnder(folder, _root) && Directory.Exists(folder) ? folder : _root;

            Text = "Carpeta de datos de ClamGuard";
            ClientSize = new Size(900, 520);
            MinimumSize = new Size(640, 360);
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Surface;
            Font = Theme.Ui(9f, FontStyle.Regular);
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ShowInTaskbar = false;

            _path = new Label();
            _path.Dock = DockStyle.Top;
            _path.Height = 34;
            _path.Padding = new Padding(12, 10, 12, 0);
            _path.ForeColor = Theme.TextSecondary;
            _path.BackColor = Theme.Surface;
            _path.AutoEllipsis = true;
            _path.UseMnemonic = false;

            _list = new ListView();
            _list.Dock = DockStyle.Fill;
            _list.View = View.Details;
            _list.FullRowSelect = true;
            _list.HideSelection = false;
            _list.MultiSelect = false;
            _list.Columns.Add("Nombre", 420);
            _list.Columns.Add("Tamaño", 110, HorizontalAlignment.Right);
            _list.Columns.Add("Modificado", 160);
            _list.DoubleClick += delegate { OpenSelected(); };

            Panel bottom = new Panel();
            bottom.Dock = DockStyle.Bottom;
            bottom.Height = 60;
            bottom.BackColor = Theme.Surface;

            RoundedButton up = MakeButton("Subir", ButtonStyle.Ghost, 90);
            up.Location = new Point(12, 12);
            up.Click += delegate
            {
                if (string.Equals(_current.TrimEnd('\\'), _root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) return;
                string parent = Path.GetDirectoryName(_current);
                if (parent != null && AppPaths.IsUnder(parent, _root)) { _current = parent; Reload(); }
            };
            bottom.Controls.Add(up);

            RoundedButton open = MakeButton("Ver", ButtonStyle.Secondary, 90);
            open.Location = new Point(110, 12);
            open.Click += delegate { OpenSelected(); };
            bottom.Controls.Add(open);

            RoundedButton save = MakeButton("Guardar copia…", ButtonStyle.Secondary, 140);
            save.Location = new Point(208, 12);
            save.Click += delegate { SaveCopy(); };
            bottom.Controls.Add(save);

            RoundedButton close = MakeButton("Cerrar", ButtonStyle.Primary, 100);
            close.Click += delegate { Close(); };
            bottom.Controls.Add(close);
            bottom.Resize += delegate { close.Location = new Point(bottom.Width - close.Width - 16, 12); };

            Controls.Add(_list);
            Controls.Add(bottom);
            Controls.Add(_path);
            CancelButton = close;
            Reload();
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

        private void Reload()
        {
            _path.Text = _current;
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                DirectoryInfo dir = new DirectoryInfo(_current);
                foreach (DirectoryInfo sub in dir.GetDirectories())
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    ListViewItem item = new ListViewItem("[" + sub.Name + "]");
                    item.SubItems.Add(string.Empty);
                    item.SubItems.Add(sub.LastWriteTime.ToString("dd/MM/yyyy HH:mm"));
                    item.Tag = sub.FullName;
                    _list.Items.Add(item);
                }
                foreach (FileInfo file in dir.GetFiles())
                {
                    ListViewItem item = new ListViewItem(file.Name);
                    item.SubItems.Add(ClamAv.FormatBytes(file.Length));
                    item.SubItems.Add(file.LastWriteTime.ToString("dd/MM/yyyy HH:mm"));
                    item.Tag = file.FullName;
                    _list.Items.Add(item);
                }
            }
            catch (Exception ex)
            {
                Msg.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                _list.EndUpdate();
            }
        }

        private string SelectedPath()
        {
            if (_list.SelectedItems.Count == 0) return null;
            return _list.SelectedItems[0].Tag as string;
        }

        private static bool IsTextFile(string path)
        {
            string ext = Path.GetExtension(path).ToLowerInvariant();
            return ext == ".log" || ext == ".txt" || ext == ".csv" || ext == ".json" || ext == ".conf" || ext == ".1";
        }

        private void OpenSelected()
        {
            string path = SelectedPath();
            if (path == null) return;
            if (Directory.Exists(path))
            {
                _current = path;
                Reload();
                return;
            }
            if (!IsTextFile(path))
            {
                Msg.Show(this, "Este archivo no es de texto. Usa «Guardar copia…» si necesitas sacarlo de la carpeta.",
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    // De los archivos grandes se muestra solo el final (lo más reciente).
                    if (fs.Length > MaxViewBytes) fs.Seek(-MaxViewBytes, SeekOrigin.End);
                    using (StreamReader reader = new StreamReader(fs, Encoding.UTF8))
                    {
                        string text = reader.ReadToEnd();
                        if (fs.Length > MaxViewBytes)
                            text = L10n.Tr("(Se muestran solo los últimos 4 MB del archivo.)") + Environment.NewLine + text;
                        using (TextReportDialog dialog = new TextReportDialog(Path.GetFileName(path), text))
                            dialog.ShowDialog(this);
                    }
                }
            }
            catch (Exception ex)
            {
                Msg.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        /// <summary>
        /// Copia el archivo a una ubicación elegida por el usuario. La clave de la
        /// cuarentena no se puede copiar: con ella se descifraría la cuarentena.
        /// </summary>
        private void SaveCopy()
        {
            string path = SelectedPath();
            if (path == null || !File.Exists(path)) return;
            if (string.Equals(Path.GetFileName(path), "quarantine.key", StringComparison.OrdinalIgnoreCase) ||
                Path.GetFileName(path).StartsWith("quarantine.key", StringComparison.OrdinalIgnoreCase))
            {
                Msg.Show(this, "Por seguridad, la clave de la cuarentena no se puede copiar.", Text,
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            using (SaveFileDialog dialog = new SaveFileDialog())
            {
                dialog.FileName = Path.GetFileName(path);
                dialog.InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                try
                {
                    using (FileStream input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    using (FileStream output = new FileStream(dialog.FileName, FileMode.Create, FileAccess.Write, FileShare.None))
                        input.CopyTo(output);
                    SafeShell.SelectFile(dialog.FileName);
                }
                catch (Exception ex)
                {
                    Msg.Show(this, ex.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }
    }
}
