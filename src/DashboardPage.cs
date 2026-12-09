using System;
using System.Windows.Forms;

namespace ClamGuard
{
    /// <summary>
    /// Pagina «Panel»: el contenido de la antigua ventana principal (aviso,
    /// tarjetas, actividad y pie), que ya se adapta al espacio disponible.
    /// </summary>
    public sealed class DashboardPage : PageBase
    {
        public DashboardPage(Control content)
        {
            if (content == null) throw new ArgumentNullException("content");
            Title = "Panel";
            content.Dock = DockStyle.Fill;
            Controls.Add(content);
        }

        /// <summary>El contenido se adapta solo: el anfitrion no lo desplaza.</summary>
        public override bool HostScrolls { get { return false; } }
    }
}
