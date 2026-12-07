using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace ClamGuard
{
    public enum LogLevel
    {
        Info,
        Ok,
        Warn,
        Error,
        Threat
    }

    /// <summary>
    /// Registro en disco con rotación sencilla. Nunca lanza excepciones.
    /// El archivo se mantiene abierto (antes se abría, se consultaba su tamaño y
    /// se cerraba en cada línea) y se puede leer y rotar mientras tanto.
    /// </summary>
    public static class AppLog
    {
        private const long MaxBytes = 5 * 1024 * 1024;
        private static readonly object Sync = new object();
        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
        private static string _file;
        private static FileStream _stream;

        public static void Init(string component)
        {
            try
            {
                AppPaths.EnsureLayout();
                lock (Sync)
                {
                    CloseStream();
                    _file = Path.Combine(AppPaths.LogsDir, component + ".log");
                }
            }
            catch
            {
                _file = null;
            }
        }

        public static void Info(string message) { Write(LogLevel.Info, message); }
        public static void Ok(string message) { Write(LogLevel.Ok, message); }
        public static void Warn(string message) { Write(LogLevel.Warn, message); }
        public static void Error(string message) { Write(LogLevel.Error, message); }
        public static void Threat(string message) { Write(LogLevel.Threat, message); }

        private static string Tag(LogLevel level)
        {
            switch (level)
            {
                case LogLevel.Ok: return "OK";
                case LogLevel.Warn: return "AVISO";
                case LogLevel.Error: return "ERROR";
                case LogLevel.Threat: return "AMENAZA";
                default: return "INFO";
            }
        }

        private static string Format(LogLevel level, string message)
        {
            return string.Format("{0:yyyy-MM-dd HH:mm:ss} [{1}] {2}\r\n", DateTime.Now, Tag(level), Sanitize(message));
        }

        public static void Write(LogLevel level, string message)
        {
            WriteText(Format(level, message ?? string.Empty));
        }

        /// <summary>Escribe varias líneas con una sola operación de disco.</summary>
        public static void WriteMany(IList<KeyValuePair<LogLevel, string>> entries)
        {
            if (entries == null || entries.Count == 0) return;
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < entries.Count; i++) sb.Append(Format(entries[i].Key, entries[i].Value ?? string.Empty));
            WriteText(sb.ToString());
        }

        private static void WriteText(string text)
        {
            lock (Sync)
            {
                if (_file == null) return;
                try
                {
                    if (_stream == null)
                    {
                        _stream = new FileStream(_file, FileMode.Append, FileAccess.Write,
                            FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None);
                    }
                    if (_stream.Length > MaxBytes) Rotate();
                    byte[] bytes = Utf8.GetBytes(text);
                    _stream.Write(bytes, 0, bytes.Length);
                    _stream.Flush();
                }
                catch
                {
                    // El registro nunca debe tumbar la aplicación.
                    CloseStream();
                }
            }
        }

        private static void Rotate()
        {
            CloseStream();
            string old = _file + ".1";
            try { if (File.Exists(old)) File.Delete(old); } catch { }
            try { File.Move(_file, old); } catch { }
            _stream = new FileStream(_file, FileMode.Append, FileAccess.Write,
                FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.None);
        }

        private static void CloseStream()
        {
            if (_stream == null) return;
            try { _stream.Dispose(); } catch { }
            _stream = null;
        }

        public static string Sanitize(string text)
        {
            if (text == null) return string.Empty;
            text = text.Replace("\r", " ").Replace("\n", " ").Replace("\0", " ");
            if (text.Length > 4000) text = text.Substring(0, 4000) + "...";
            return text.Trim();
        }
    }
}
