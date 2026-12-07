using System;
using System.Collections.Generic;
using System.IO;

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
        Alarm
    }

    // Reglas puras de decision: no leen el reloj ni tocan el disco.
    public static class RansomwareRules
    {
        // Actividad reciente a partir de la cual un borrado de trampa se considera sospechoso.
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

    // Eventos de archivos por raiz vigilada, para saber si habia actividad alrededor de un instante.
    public sealed class ActivityWindow
    {
        // Tope por raiz para no crecer sin limite si nadie consulta.
        const int MaxPerRoot = 20000;

        readonly TimeSpan window;
        readonly object sync = new object();
        readonly Dictionary<string, List<DateTime>> events =
            new Dictionary<string, List<DateTime>>(StringComparer.OrdinalIgnoreCase);

        public ActivityWindow(TimeSpan window)
        {
            this.window = window;
        }

        public void Add(string root, DateTime utc)
        {
            if (root == null) return;
            lock (sync)
            {
                List<DateTime> list;
                if (!events.TryGetValue(root, out list))
                {
                    list = new List<DateTime>();
                    events[root] = list;
                }
                list.Add(utc);
                if (list.Count > MaxPerRoot) list.RemoveRange(0, list.Count - MaxPerRoot);
            }
        }

        // Cuenta los eventos en [center - window, center + window] y descarta los anteriores.
        public int Count(string root, DateTime centerUtc)
        {
            if (root == null) return 0;
            lock (sync)
            {
                List<DateTime> list;
                if (!events.TryGetValue(root, out list)) return 0;
                DateTime from = centerUtc - window;
                DateTime to = centerUtc + window;
                list.RemoveAll(delegate(DateTime t) { return t < from; });
                int n = 0;
                foreach (DateTime t in list)
                {
                    if (t <= to) n++;
                }
                return n;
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
