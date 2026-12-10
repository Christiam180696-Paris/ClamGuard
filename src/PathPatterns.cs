using System;
using System.Collections.Generic;

namespace ClamGuard
{
    /// <summary>
    /// Comparador de rutas por segmentos (separados por «\»), sin distinguir
    /// mayúsculas. «*» vale exactamente un segmento. Un patrón que coincide con
    /// el principio de la ruta también cuenta: excluye todo lo que hay dentro.
    /// Un patrón que empieza por «!» es una excepción: lo que coincide con él
    /// no se excluye aunque lo cubra otro patrón (por ejemplo, los adjuntos de
    /// Outlook dentro de INetCache).
    /// </summary>
    public static class PathPatterns
    {
        public const string ExceptionPrefix = "!";

        public static bool Matches(string path, string pattern)
        {
            string[] p = Split(path);
            string[] q = Split(pattern);
            if (p.Length == 0 || q.Length == 0 || q.Length > p.Length) return false;
            return PrefixMatches(p, q, q.Length, false);
        }

        /// <summary>
        /// Indica si el patrón puede coincidir con algo que está dentro de la
        /// carpeta (sin ser la carpeta misma): sirve para no recorrer de más.
        /// </summary>
        public static bool CouldMatchBelow(string directory, string pattern)
        {
            string[] p = Split(directory);
            string[] q = Split(pattern);
            if (p.Length == 0 || q.Length <= p.Length) return false;
            return PrefixMatches(q, p, p.Length, true);
        }

        public static bool IsExcluded(string path, IList<string> patterns)
        {
            if (string.IsNullOrEmpty(path) || patterns == null) return false;
            bool excluded = false;
            for (int i = 0; i < patterns.Count; i++)
            {
                string pattern = patterns[i];
                if (string.IsNullOrEmpty(pattern)) continue;
                if (IsException(pattern))
                {
                    if (Matches(path, pattern.Substring(ExceptionPrefix.Length))) return false;
                }
                else if (!excluded && Matches(path, pattern))
                {
                    excluded = true;
                }
            }
            return excluded;
        }

        public static bool IsException(string pattern)
        {
            return pattern != null && pattern.StartsWith(ExceptionPrefix, StringComparison.Ordinal);
        }

        /// <summary>
        /// Compara los primeros <paramref name="count"/> segmentos. Con
        /// <paramref name="wildcardInFirst"/>, el «*» está en el primer arreglo.
        /// </summary>
        private static bool PrefixMatches(string[] a, string[] b, int count, bool wildcardInFirst)
        {
            for (int i = 0; i < count; i++)
            {
                string wildcard = wildcardInFirst ? a[i] : b[i];
                string literal = wildcardInFirst ? b[i] : a[i];
                if (wildcard == "*") continue;
                if (!string.Equals(wildcard, literal, StringComparison.OrdinalIgnoreCase)) return false;
            }
            return true;
        }

        private static string[] Split(string value)
        {
            if (string.IsNullOrEmpty(value)) return new string[0];
            return value.Replace('/', '\\').Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
        }
    }
}
