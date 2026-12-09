using System;
using System.Collections.Generic;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>Pagina de la ventana principal: titulo, estado de cambios y ciclo de vida.</summary>
    public class PageBase : UserControl
    {
        private string _title = "";
        private string _subtitle = "";
        private bool _appBusy;
        private bool _actionRunning;

        internal event EventHandler HeaderChanged;

        public PageBase()
        {
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            BackColor = Theme.Background;
        }

        public string Title
        {
            get { return _title; }
            set { _title = value ?? ""; RaiseHeaderChanged(); }
        }

        public string Subtitle
        {
            get { return _subtitle; }
            set { _subtitle = value ?? ""; RaiseHeaderChanged(); }
        }

        public bool AppBusy { get { return _appBusy; } }

        /// <summary>Si es false, la pagina se acopla a todo el area y gestiona su propio scroll.</summary>
        public virtual bool HostScrolls { get { return true; } }

        public virtual void OnPageShown() { }
        public virtual void OnPageHidden() { }
        public virtual bool IsDirty { get { return false; } }

        /// <summary>No se reinicia con cambios sin guardar ni con una accion de la pagina en marcha.</summary>
        public virtual bool SafeToRestart { get { return !IsDirty && !_actionRunning; } }

        /// <summary>
        /// Lo asigna la ventana principal al registrar la pagina: una accion larga
        /// de la pagina empieza (true, con el texto de estado) o termina (false), y
        /// la ventana se marca ocupada mientras tanto.
        /// </summary>
        public Action<bool, string> ActionRunningHandler;

        /// <summary>Hay una accion larga de la pagina en marcha.</summary>
        public bool ActionRunning { get { return _actionRunning; } }

        /// <summary>La accion en marcha se puede cancelar (por defecto, no).</summary>
        public virtual bool CanCancelAction { get { return false; } }

        /// <summary>
        /// Pide cancelar la accion en marcha (Escape, salir de ClamGuard). Devuelve
        /// false si no hay accion que se pueda cancelar.
        /// </summary>
        public virtual bool CancelAction() { return false; }

        /// <summary>
        /// Cancelar a peticion del usuario con Escape: por defecto igual que
        /// CancelAction; una pagina puede preguntar antes (SFC, DISM).
        /// </summary>
        public virtual bool CancelActionByUser() { return CancelAction(); }

        /// <summary>
        /// Hay trabajo en marcha que no se puede cancelar: no se sale de ClamGuard
        /// hasta que termine.
        /// </summary>
        public virtual bool BlocksExit { get { return _actionRunning && !CanCancelAction; } }

        /// <summary>
        /// Marca el inicio o el fin de una accion larga: guarda el estado, actualiza
        /// la pagina (OnActionRunningChanged) y avisa a la ventana principal.
        /// </summary>
        protected void ReportActionRunning(bool running, string status)
        {
            _actionRunning = running;
            OnActionRunningChanged(running);
            Action<bool, string> handler = ActionRunningHandler;
            if (handler != null) handler(running, status);
        }

        /// <summary>
        /// Por defecto, la pagina se deshabilita y muestra el cursor de espera
        /// mientras dura la accion.
        /// </summary>
        protected virtual void OnActionRunningChanged(bool running)
        {
            UseWaitCursor = running;
            Enabled = !running;
        }

        /// <summary>Una accion de RunAction fallo con una excepcion no controlada.</summary>
        protected virtual void OnActionFailed(Exception ex)
        {
            AppLog.Error("Acción de la página «" + Title + "»: " + (ex == null ? string.Empty : ex.Message));
        }

        /// <summary>
        /// Ejecuta una accion larga: avisa al empezar y, pase lo que pase, al
        /// terminar. Si ya hay una en marcha o la aplicacion esta ocupada con otra
        /// operacion, no hace nada (ni avisa).
        /// </summary>
        protected void RunAction(string status, Func<Task> work)
        {
            RunAction(status, work, null);
        }

        /// <summary>
        /// Igual que RunAction(status, work); al terminar (con la pagina ya
        /// habilitada) ejecuta done, salvo si la pagina se ha cerrado.
        /// </summary>
        protected async void RunAction(string status, Func<Task> work, Action done)
        {
            if (_actionRunning || _appBusy || IsDisposed || work == null) return;
            ReportActionRunning(true, status);
            try
            {
                await work();
            }
            catch (Exception ex)
            {
                if (!IsDisposed) OnActionFailed(ex);
            }
            finally
            {
                if (IsDisposed)
                {
                    // Pagina cerrada: no se toca, pero la ventana se entera de que la
                    // accion termino para no quedarse ocupada.
                    _actionRunning = false;
                    Action<bool, string> handler = ActionRunningHandler;
                    if (handler != null)
                    {
                        try { handler(false, null); }
                        catch (Exception ex) { AppLog.Error("Fin de acción de una página cerrada: " + ex.Message); }
                    }
                }
                else
                {
                    ReportActionRunning(false, null);
                }
            }
            if (done != null && !IsDisposed)
            {
                try { done(); }
                catch (Exception ex) { OnActionFailed(ex); }
            }
        }

        public virtual bool TrySave() { return true; }
        public virtual void Discard() { }

        public virtual void SetAppBusy(bool busy)
        {
            _appBusy = busy;
        }

        private bool _scaledToDpi;

        /// <summary>
        /// Escala una vez los controles de la pagina al DPI de la pantalla. Una
        /// pagina que se crea con la ventana ya escalada (por ejemplo, Ajustes al
        /// abrirla) no la escala WinForms: AutoScaleDimensions se fija en el
        /// constructor antes de que la clase derivada anada sus controles, y los
        /// tamanos fijos (botones, campos) se quedarian a 96 ppp y se cortarian.
        /// </summary>
        public void ScaleToScreenDpi()
        {
            if (_scaledToDpi) return;
            _scaledToDpi = true;
            float factor = (float)Theme.DpiScale;
            if (Math.Abs(factor - 1f) < 0.01f) return;
            Scale(new SizeF(factor, factor));
        }

        private void RaiseHeaderChanged()
        {
            EventHandler handler = HeaderChanged;
            if (handler != null) handler(this, EventArgs.Empty);
        }
    }

    /// <summary>Muestra una pagina cada vez, con cabecera y area de contenido.</summary>
    public sealed class PageHost : Panel
    {
        private readonly Dictionary<string, Func<PageBase>> _factories = new Dictionary<string, Func<PageBase>>();
        private readonly Dictionary<string, PageBase> _pages = new Dictionary<string, PageBase>();
        private readonly Panel _header = new Panel();
        private readonly Label _title = new Label();
        private readonly Label _subtitle = new Label();
        private readonly Panel _content = new Panel();
        private PageBase _current;
        private string _currentKey;
        private bool _busy;

        public PageHost()
        {
            Dock = DockStyle.Fill;
            BackColor = Theme.Background;

            _title.Font = Theme.Ui(18f, FontStyle.Bold);
            _title.ForeColor = Theme.TextPrimary;
            _title.BackColor = Theme.Background;
            _title.AutoSize = false;
            _title.TextAlign = ContentAlignment.BottomLeft;
            _subtitle.Font = Theme.Ui(9.5f, FontStyle.Regular);
            _subtitle.ForeColor = Theme.TextSecondary;
            _subtitle.BackColor = Theme.Background;
            _subtitle.AutoSize = false;
            _subtitle.AutoEllipsis = true;

            _header.Dock = DockStyle.Top;
            _header.BackColor = Theme.Background;
            _header.Controls.Add(_subtitle);
            _header.Controls.Add(_title);
            _header.Layout += delegate { LayoutHeader(); };

            _content.Dock = DockStyle.Fill;
            _content.BackColor = Theme.Background;
            _content.AutoScroll = true;

            Controls.Add(_content);
            Controls.Add(_header);
            LayoutHeader();
        }

        /// <summary>Area donde se aloja la pagina actual.</summary>
        public Panel ContentArea { get { return _content; } }

        public PageBase Current { get { return _current; } }
        public string CurrentKey { get { return _currentKey; } }

        private int Px(int value)
        {
            return (int)Math.Round(value * Theme.DpiScale);
        }

        private void LayoutHeader()
        {
            int padX = Px(28);
            int padY = Px(22);
            int titleH = Px(34);
            int subH = Px(20);
            int w = Math.Max(1, _header.ClientSize.Width - padX * 2);
            _title.SetBounds(padX, padY, w, titleH);
            _subtitle.SetBounds(padX, padY + titleH + Px(2), w, subH);
            int height = padY + titleH + Px(2) + subH + Px(10);
            if (_header.Height != height) _header.Height = height;
        }

        protected override void OnDpiChangedAfterParent(EventArgs e)
        {
            base.OnDpiChangedAfterParent(e);
            LayoutHeader();
            ApplyPageLayout();
        }

        public void Register(string key, Func<PageBase> factory)
        {
            _factories[key] = factory;
        }

        /// <summary>Paginas ya creadas (las demas no tienen nada en marcha).</summary>
        public List<PageBase> CreatedPages
        {
            get { return new List<PageBase>(_pages.Values); }
        }

        public PageBase Get(string key)
        {
            PageBase page;
            return key != null && _pages.TryGetValue(key, out page) ? page : null;
        }

        public PageBase Show(string key)
        {
            PageBase page = Get(key);
            if (page == null)
            {
                Func<PageBase> factory;
                if (!_factories.TryGetValue(key, out factory)) return null;
                page = factory();
                // Las paginas creadas durante la construccion de la ventana las escala
                // ella al terminar; las que se crean despues, se escalan aqui.
                if (IsHandleCreated) page.ScaleToScreenDpi();
                page.SetAppBusy(_busy);
                page.HeaderChanged += delegate { if (page == _current) UpdateHeader(); };
                page.Visible = false;
                _pages[key] = page;
                _content.Controls.Add(page);
            }
            if (page == _current) return page;

            if (_current != null)
            {
                _current.Visible = false;
                _current.OnPageHidden();
            }
            _current = page;
            _currentKey = key;
            UpdateHeader();
            ApplyPageLayout();
            page.Visible = true;
            page.OnPageShown();
            return page;
        }

        private void UpdateHeader()
        {
            _title.Text = _current == null ? "" : _current.Title;
            _subtitle.Text = _current == null ? "" : _current.Subtitle;
            _subtitle.Visible = _subtitle.Text.Length > 0;
            _header.Invalidate();
        }

        private void ApplyPageLayout()
        {
            if (_current == null) return;
            bool scrolls = _current.HostScrolls;
            _content.AutoScroll = scrolls;
            int padX = Px(28);
            _content.Padding = new Padding(padX, 0, padX, Px(22));
            if (scrolls)
            {
                _current.Dock = DockStyle.None;
                _current.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
                _current.Location = new Point(padX, 0);
                _current.Width = Math.Max(1, _content.ClientSize.Width - padX * 2);
            }
            else
            {
                _current.Dock = DockStyle.Fill;
            }
        }

        public void SetAppBusy(bool busy)
        {
            _busy = busy;
            foreach (PageBase page in _pages.Values) page.SetAppBusy(busy);
        }

        public bool SafeToRestart
        {
            get
            {
                foreach (PageBase page in _pages.Values) if (!page.SafeToRestart) return false;
                return true;
            }
        }
    }
}
