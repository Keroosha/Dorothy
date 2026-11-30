namespace Dorothy.DSL

/// Protocol cases shared by Docker port publications and firewalld ports.
type PortProtocol =
    | Tcp
    | Udp
    | TcpAndUdp

/// Docker's proto builder wraps a PortProtocol case in this specification.
type ProtocolSpec = { Value: PortProtocol }

[<AutoOpen>]
module PortProtocolBuilders =
    /// Docker's proto Tcp builder returns ProtocolSpec; firewalld takes the case directly, e.g. ports [ 443, Tcp ].
    let proto (protocol: PortProtocol) : ProtocolSpec = { Value = protocol }
