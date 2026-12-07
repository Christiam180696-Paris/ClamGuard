using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Traducción de la interfaz. El texto original del programa está en
    /// español; los archivos lang/*.json contienen pares
    /// "texto original": "traducción". Se traducen automáticamente las ventanas,
    /// menús y mensajes, incluidas las frases que el código compone por partes.
    /// Los registros en disco se mantienen en español.
    /// </summary>
    public static class L10n
    {
        public const string Spanish = "es-ES";
        public const string English = "en";

        private static readonly object Sync = new object();
        private static Dictionary<string, string> _strings = new Dictionary<string, string>(StringComparer.Ordinal);
        private static List<KeyValuePair<string, string>> _fragments = new List<KeyValuePair<string, string>>();
        private static string _language = Spanish;
        private static bool _hooked;

        private static readonly ConditionalWeakTable<object, object> Attached = new ConditionalWeakTable<object, object>();
        [ThreadStatic] private static bool _updating;

        public static string Language { get { return _language; } }

        public static bool IsSpanish
        {
            get { return string.Equals(_language, Spanish, StringComparison.OrdinalIgnoreCase); }
        }

        public static void Load(string language)
        {
            if (string.IsNullOrEmpty(language)) language = Spanish;
            Dictionary<string, string> strings = new Dictionary<string, string>(StringComparer.Ordinal);
            string json = ReadResource(language) ?? ReadFile(language);
            if (json != null)
            {
                try
                {
                    JavaScriptSerializer serializer = new JavaScriptSerializer();
                    serializer.MaxJsonLength = 16 * 1024 * 1024;
                    Dictionary<string, string> parsed = serializer.Deserialize<Dictionary<string, string>>(json);
                    if (parsed != null)
                    {
                        foreach (KeyValuePair<string, string> pair in parsed)
                        {
                            if (!string.IsNullOrEmpty(pair.Key) && pair.Value != null) strings[pair.Key] = pair.Value;
                        }
                    }
                }
                catch (Exception ex)
                {
                    AppLog.Warn("No se pudo leer el idioma " + language + ": " + ex.Message);
                }
            }

            // Las frases largas se aplican primero para que una corta no rompa
            // otra más larga que la contiene.
            List<KeyValuePair<string, string>> fragments = new List<KeyValuePair<string, string>>();
            foreach (KeyValuePair<string, string> pair in strings)
            {
                // Solo frases de varias palabras: una palabra suelta (por ejemplo
                // «Cuarentena») se traduce cuando es el texto completo, pero no
                // dentro de otro texto, donde podría ser parte de una ruta.
                if (pair.Key.Length >= 3 && pair.Key.Trim().IndexOf(' ') > 0 && HasLetter(pair.Key) &&
                    !string.Equals(pair.Key, pair.Value, StringComparison.Ordinal))
                    fragments.Add(pair);
            }
            fragments.Sort(delegate(KeyValuePair<string, string> a, KeyValuePair<string, string> b)
            {
                return b.Key.Length.CompareTo(a.Key.Length);
            });

            lock (Sync)
            {
                _language = language;
                _strings = strings;
                _fragments = fragments;
            }
        }

        private static string ReadResource(string language)
        {
            try
            {
                Assembly asm = typeof(L10n).Assembly;
                using (Stream s = asm.GetManifestResourceStream("ClamGuard.lang." + language + ".json"))
                {
                    if (s == null) return null;
                    using (StreamReader r = new StreamReader(s, Encoding.UTF8)) return r.ReadToEnd();
                }
            }
            catch
            {
                return null;
            }
        }

        private static string ReadFile(string language)
        {
            try
            {
                if (language.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || language.Contains("..")) return null;
                string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "lang", language + ".json");
                return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : null;
            }
            catch
            {
                return null;
            }
        }

        /// <summary>
        /// Traducción exacta de una clave o texto. Si no existe, devuelve el original.
        /// </summary>
        public static string T(string key)
        {
            if (string.IsNullOrEmpty(key)) return key;
            string val;
            lock (Sync)
            {
                if (_strings.TryGetValue(key, out val)) return val;
            }
            return key;
        }

        public static string T(string key, params object[] args)
        {
            string val = T(key);
            try { return string.Format(val, args); } catch { return val; }
        }

        /// <summary>
        /// Traduce un texto completo o compuesto: primero busca la frase entera
        /// y, si no existe, sustituye las partes conocidas respetando los límites
        /// de palabra. En español no hace nada.
        /// </summary>
        public static string Tr(string text)
        {
            if (string.IsNullOrEmpty(text)) return text;
            List<KeyValuePair<string, string>> fragments;
            lock (Sync)
            {
                if (IsSpanish) return text;
                string exact;
                if (_strings.TryGetValue(text, out exact)) return exact;
                string trimmed = text.Trim();
                if (trimmed.Length != text.Length && _strings.TryGetValue(trimmed, out exact))
                    return text.Replace(trimmed, exact);
                fragments = _fragments;
            }
            if (!LooksSpanish(text)) return text;

            string result = text;
            for (int i = 0; i < fragments.Count; i++)
            {
                string key = fragments[i].Key;
                if (key.Length > result.Length) continue;
                result = ReplaceWord(result, key, fragments[i].Value);
            }
            return result;
        }

        private static string ReplaceWord(string text, string key, string value)
        {
            int index = text.IndexOf(key, StringComparison.Ordinal);
            if (index < 0) return text;
            StringBuilder sb = null;
            int last = 0;
            while (index >= 0)
            {
                int end = index + key.Length;
                bool startOk = index == 0 || !char.IsLetterOrDigit(key[0]) || !char.IsLetterOrDigit(text[index - 1]);
                bool endOk = end == text.Length || !char.IsLetterOrDigit(key[key.Length - 1]) || !char.IsLetterOrDigit(text[end]);
                if (startOk && endOk)
                {
                    if (sb == null) sb = new StringBuilder(text.Length + 16);
                    sb.Append(text, last, index - last).Append(value);
                    last = end;
                    index = text.IndexOf(key, end, StringComparison.Ordinal);
                }
                else
                {
                    index = text.IndexOf(key, index + 1, StringComparison.Ordinal);
                }
            }
            if (sb == null) return text;
            sb.Append(text, last, text.Length - last);
            return sb.ToString();
        }

        private static bool HasLetter(string s)
        {
            for (int i = 0; i < s.Length; i++) if (char.IsLetter(s[i])) return true;
            return false;
        }

        private static bool LooksSpanish(string text)
        {
            // Evita recorrer el diccionario para rutas, números o textos ya traducidos.
            return HasLetter(text) && text.IndexOf(' ') >= 0 || text.IndexOfAny("áéíóúñÁÉÍÓÚÑ¿¡".ToCharArray()) >= 0 || text.Length < 40;
        }

        // ------------------------------------------------------------------
        // Traducción automática de ventanas
        // ------------------------------------------------------------------

        /// <summary>
        /// Traduce cada ventana que se abra (también los diálogos modales) y los
        /// textos que cambien después. Se llama una vez al iniciar la interfaz.
        /// </summary>
        public static void HookApplication()
        {
            if (_hooked) return;
            _hooked = true;
            Application.Idle += delegate
            {
                if (IsSpanish) return;
                FormCollection forms = Application.OpenForms;
                for (int i = 0; i < forms.Count; i++)
                {
                    Form form = forms[i];
                    object marker;
                    if (form == null || Attached.TryGetValue(form, out marker)) continue;
                    Apply(form);
                }
            };
        }

        /// <summary>
        /// Traduce un control y sus hijos, y vigila los cambios de texto.
        /// </summary>
        public static void Apply(Control control)
        {
            if (control == null || IsSpanish) return;
            if (control is TextBoxBase || control is NumericUpDown || control is DateTimePicker) return;

            object marker;
            bool first = !Attached.TryGetValue(control, out marker);
            if (first)
            {
                Attached.Add(control, true);
                control.TextChanged += OnControlTextChanged;
                control.ControlAdded += delegate(object sender, ControlEventArgs e) { Apply(e.Control); };
            }

            TranslateText(control);

            ComboBox combo = control as ComboBox;
            if (combo != null && combo.DropDownStyle == ComboBoxStyle.DropDownList)
            {
                for (int i = 0; i < combo.Items.Count; i++)
                {
                    string item = combo.Items[i] as string;
                    if (item == null) continue;
                    string translated = Tr(item);
                    if (!string.Equals(item, translated, StringComparison.Ordinal)) combo.Items[i] = translated;
                }
            }

            ListView list = control as ListView;
            if (list != null)
            {
                foreach (ColumnHeader column in list.Columns) column.Text = Tr(column.Text);
            }

            ToolStrip strip = control as ToolStrip;
            if (strip != null)
            {
                foreach (ToolStripItem item in strip.Items) ApplyItem(item);
            }

            if (control.ContextMenuStrip != null) Apply(control.ContextMenuStrip);

            foreach (Control child in control.Controls) Apply(child);
        }

        public static void ApplyItem(ToolStripItem item)
        {
            if (item == null || IsSpanish) return;
            object marker;
            if (!Attached.TryGetValue(item, out marker))
            {
                Attached.Add(item, true);
                item.TextChanged += delegate(object sender, EventArgs e)
                {
                    if (_updating) return;
                    ToolStripItem changed = (ToolStripItem)sender;
                    string translated = Tr(changed.Text);
                    if (!string.Equals(translated, changed.Text, StringComparison.Ordinal))
                    {
                        _updating = true;
                        try { changed.Text = translated; } finally { _updating = false; }
                    }
                };
            }
            item.Text = Tr(item.Text);
            item.ToolTipText = Tr(item.ToolTipText);
            ToolStripDropDownItem dropDown = item as ToolStripDropDownItem;
            if (dropDown != null)
            {
                foreach (ToolStripItem child in dropDown.DropDownItems) ApplyItem(child);
            }
        }

        private static void OnControlTextChanged(object sender, EventArgs e)
        {
            if (_updating) return;
            TranslateText(sender as Control);
        }

        private static void TranslateText(Control control)
        {
            if (control == null || control is TextBoxBase || control is ComboBox) return;
            string text = control.Text;
            string translated = Tr(text);
            if (string.Equals(text, translated, StringComparison.Ordinal)) return;
            _updating = true;
            try
            {
                LinkLabel link = control as LinkLabel;
                bool wholeLink = link != null && link.Links.Count == 1 && link.Links[0].Start == 0 &&
                    (link.Links[0].Length < 0 || link.Links[0].Length >= text.Length);
                control.Text = translated;
                if (wholeLink) link.LinkArea = new LinkArea(0, translated.Length);
            }
            finally { _updating = false; }
        }
    }

    /// <summary>
    /// MessageBox con traducción automática del texto y el título.
    /// </summary>
    public static class Msg
    {
        public static DialogResult Show(string text)
        {
            return MessageBox.Show(L10n.Tr(text));
        }

        public static DialogResult Show(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            return MessageBox.Show(L10n.Tr(text), L10n.Tr(caption), buttons, icon);
        }

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon)
        {
            return MessageBox.Show(owner, L10n.Tr(text), L10n.Tr(caption), buttons, icon);
        }

        public static DialogResult Show(IWin32Window owner, string text, string caption, MessageBoxButtons buttons,
            MessageBoxIcon icon, MessageBoxDefaultButton defaultButton)
        {
            return MessageBox.Show(owner, L10n.Tr(text), L10n.Tr(caption), buttons, icon, defaultButton);
        }

        public static DialogResult Show(string text, string caption, MessageBoxButtons buttons, MessageBoxIcon icon,
            MessageBoxDefaultButton defaultButton)
        {
            return MessageBox.Show(L10n.Tr(text), L10n.Tr(caption), buttons, icon, defaultButton);
        }
    }
}
