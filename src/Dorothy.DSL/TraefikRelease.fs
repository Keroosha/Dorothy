#if HOST_HELPER
namespace Dorothy.HostHelper
#else
namespace Dorothy.DSL
#endif

/// The one Traefik release that this provider and its host helper install and run.
module TraefikRelease =
    [<Literal>]
    let Version = "3.7.23"
