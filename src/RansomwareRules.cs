using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace ClamGuard
{
    // Que le ha pasado a una trampa respecto a su estado esperado.
    public enum TrapChange
    {
        Unchanged,
        Modified,
        Renamed,
        Deleted
    }

    public enum TrapDecision
    {
        Ignore,
        RecreateQuietly,
        Alarm,
        // Borrado con poca actividad todavia: se decide al cerrar la ventana (+10 s).
        Defer
    }

    // Reglas puras de decision: no leen el reloj ni tocan el disco.
    public static class RansomwareRules
    {
        // Archivos distintos cambiados o renombrados alrededor de un borrado de trampa
        // a partir de los cuales el borrado se considera sospechoso.
        public const int DeleteActivityThreshold = 5;

        public static TrapDecision Decide(TrapChange change, int recentActivity)
        {
            switch (change)
            {
                case TrapChange.Modified:
                case TrapChange.Renamed:
                    return TrapDecision.Alarm;
                case TrapChange.Deleted:
                    return recentActivity >= DeleteActivityThreshold
                        ? TrapDecision.Alarm
                        : TrapDecision.RecreateQuietly;
                default:
                    return TrapDecision.Ignore;
            }
        }

        /// <summary>
        /// Borrado de una trampa (spec 5.3). <paramref name="activity"/> son los archivos
        /// distintos cambiados o renombrados en [borrado - 10 s, borrado + 10 s] vistos hasta
        /// ahora; <paramref name="windowComplete"/> indica si ya paso borrado + 10 s;
        /// <paramref name="recycled"/>, si se encontro en la Papelera (borrado del usuario).
        /// </summary>
        public static TrapDecision DecideDeleted(int activity, bool windowComplete, bool recycled)
        {
            if (recycled) return TrapDecision.RecreateQuietly;
            if (activity >= DeleteActivityThreshold) return TrapDecision.Alarm;
            return windowComplete ? TrapDecision.RecreateQuietly : TrapDecision.Defer;
        }

        // Eventos que no deben contar como actividad: temporales de Office, .tmp, .git y las propias trampas.
        public static bool IsNoise(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            try
            {
                string name = Path.GetFileName(path);
                if (name == null) name = string.Empty;
                if (name.StartsWith("~$", StringComparison.Ordinal)) return true;
                if (name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) return true;
                if (CanaryStore.IsCanaryName(name)) return true;
            }
            catch (ArgumentException)
            {
                // Caracteres no validos en la ruta: se sigue con la comprobacion de texto.
            }
            string normalized = path.Replace('/', Path.DirectorySeparatorChar);
            return normalized.IndexOf(Path.DirectorySeparatorChar + ".git" + Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase) >= 0;
        }

        public static bool IsExtensionChange(string oldPath, string newPath)
        {
            string a = SafeExtension(oldPath);
            string b = SafeExtension(newPath);
            return !string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // True si la ruta esta dentro de una carpeta $Recycle.Bin (destino de "enviar a la Papelera").
        public static bool IsInRecycleBin(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            string normalized = path.Replace('/', '\\');
            return normalized.IndexOf("\\$Recycle.Bin\\", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        /// <summary>
        /// Ruta original guardada en un archivo $I de la Papelera, o null si el formato no
        /// es reconocible. Version 1 (Vista a 8.1): cabecera de 24 bytes y 260 caracteres
        /// UTF-16 fijos. Version 2 (Windows 10+): cabecera de 24 bytes, longitud (int32, en
        /// caracteres con el nulo final) y la ruta UTF-16.
        /// </summary>
        public static string RecycleInfoPath(byte[] data)
        {
            try
            {
                if (data == null || data.Length < 24) return null;
                long version = BitConverter.ToInt64(data, 0);
                string path;
                if (version == 1)
                {
                    int len = Math.Min(520, data.Length - 24);
                    path = Encoding.Unicode.GetString(data, 24, len - (len % 2));
                }
                else if (version == 2)
                {
                    if (data.Length < 28) return null;
                    int chars = BitConverter.ToInt32(data, 24);
                    if (chars <= 0 || chars > 32767) return null;
                    int bytes = Math.Min(chars * 2, data.Length - 28);
                    path = Encoding.Unicode.GetString(data, 28, bytes - (bytes % 2));
                }
                else
                {
                    return null;
                }
                int nul = path.IndexOf('\0');
                if (nul >= 0) path = path.Substring(0, nul);
                return path.Length == 0 ? null : path;
            }
            catch
            {
                return null;
            }
        }

        static string SafeExtension(string path)
        {
            if (string.IsNullOrEmpty(path)) return string.Empty;
            try
            {
                return Path.GetExtension(path) ?? string.Empty;
            }
            catch (ArgumentException)
            {
                int dot = path.LastIndexOf('.');
                int sep = path.LastIndexOfAny(new[] { Path.DirectorySeparatorChar, '/' });
                return dot > sep && dot >= 0 ? path.Substring(dot) : string.Empty;
            }
        }
    }

    // Archivos cambiados por raiz vigilada, para saber cuantos archivos distintos se
    // tocaron alrededor de un instante. Conserva 3 ventanas de historia para poder
    // decidir un borrado diferido (ventana completa [borrado - v, borrado + v]).
    public sealed class ActivityWindow
    {
        // Tope por raiz para no crecer sin limite en raices muy activas.
        const int MaxPerRoot = 20000;

        struct Entry
        {
            public DateTime Utc;
            public string Path;
        }

        readonly TimeSpan window;
        readonly TimeSpan retention;
        readonly object sync = new object();
        readonly Dictionary<string, Queue<Entry>> events =
            new Dictionary<string, Queue<Entry>>(StringComparer.OrdinalIgnoreCase);

        public ActivityWindow(TimeSpan window)
        {
            this.window = window;
            this.retention = TimeSpan.FromTicks(window.Ticks * 3);
        }

        // Anota un cambio o renombrado de un archivo y descarta lo que ya no puede contar.
        public void Add(string root, string path, DateTime utc)
        {
            if (root == null) return;
            lock (sync)
            {
                Queue<Entry> q;
                if (!events.TryGetValue(root, out q))
                {
                    q = new Queue<Entry>();
                    events[root] = q;
                }
                Entry e;
                e.Utc = utc;
                e.Path = path ?? string.Empty;
                q.Enqueue(e);
                DateTime oldest = utc - retention;
                while (q.Count > 0 && (q.Peek().Utc < oldest || q.Count > MaxPerRoot)) q.Dequeue();
            }
        }

        // Archivos distintos anotados en [center - window, center + window].
        public int Count(string root, DateTime centerUtc)
        {
            if (root == null) return 0;
            lock (sync)
            {
                Queue<Entry> q;
                if (!events.TryGetValue(root, out q)) return 0;
                DateTime from = centerUtc - window;
                DateTime to = centerUtc + window;
                HashSet<string> distinct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (Entry e in q)
                {
                    if (e.Utc >= from && e.Utc <= to) distinct.Add(e.Path);
                }
                return distinct.Count;
            }
        }

        // Entradas guardadas para una raiz (para comprobar la poda).
        public int Stored(string root)
        {
            if (root == null) return 0;
            lock (sync)
            {
                Queue<Entry> q;
                return events.TryGetValue(root, out q) ? q.Count : 0;
            }
        }
    }

    // Limita algo (un aviso, una verificacion) a una vez por clave y periodo.
    public sealed class KeyedThrottle
    {
        readonly TimeSpan period;
        readonly object sync = new object();
        readonly Dictionary<string, DateTime> last =
            new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        public KeyedThrottle(TimeSpan period)
        {
            this.period = period;
        }

        // True (y se anota) si para esta clave no hubo nada en el ultimo periodo.
        public bool Allow(string key, DateTime utc)
        {
            if (key == null) key = string.Empty;
            lock (sync)
            {
                DateTime prev;
                if (last.TryGetValue(key, out prev) && utc - prev < period && utc >= prev) return false;
                last[key] = utc;
                if (last.Count > 10000) last.Clear();
                return true;
            }
        }

        // True si Allow devolveria true ahora, sin anotar nada.
        public bool WouldAllow(string key, DateTime utc)
        {
            if (key == null) key = string.Empty;
            lock (sync)
            {
                DateTime prev;
                return !(last.TryGetValue(key, out prev) && utc - prev < period && utc >= prev);
            }
        }
    }

    // Detecta rafagas de renombrados (cifrado masivo) por raiz, con silencio posterior.
    public sealed class BurstDetector
    {
        sealed class State
        {
            public readonly Queue<DateTime> Times = new Queue<DateTime>();
            public DateTime MutedUntil = DateTime.MinValue;
        }

        readonly int threshold;
        readonly TimeSpan window;
        readonly TimeSpan cooldown;
        readonly object sync = new object();
        readonly Dictionary<string, State> states =
            new Dictionary<string, State>(StringComparer.OrdinalIgnoreCase);

        public BurstDetector(int threshold, TimeSpan window, TimeSpan cooldown)
        {
            this.threshold = threshold;
            this.window = window;
            this.cooldown = cooldown;
        }

        // Devuelve true solo en el evento que alcanza el umbral; despues calla durante el cooldown.
        public bool AddRename(string root, DateTime utc)
        {
            if (root == null) return false;
            lock (sync)
            {
                State s;
                if (!states.TryGetValue(root, out s))
                {
                    s = new State();
                    states[root] = s;
                }
                if (utc < s.MutedUntil) return false;

                s.Times.Enqueue(utc);
                DateTime from = utc - window;
                while (s.Times.Count > 0 && s.Times.Peek() < from) s.Times.Dequeue();

                if (s.Times.Count >= threshold)
                {
                    s.Times.Clear();
                    s.MutedUntil = utc + cooldown;
                    return true;
                }
                return false;
            }
        }
    }
}
