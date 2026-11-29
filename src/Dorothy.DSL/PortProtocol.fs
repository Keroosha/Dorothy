namespace Dorothy.DSL

/// Transport protocol for Docker port publications and firewalld ports.
type PortProtocol =
    | Tcp
    | Udp
    | TcpAndUdp

/// A transport declaration shared by Docker port publications and firewalld ports.
type ProtocolSpec = { Value: PortProtocol }

[<AutoOpen>]
module PortProtocolBuilders =
    /// Declares a transport protocol for a published or firewalld port.
    let proto (protocol: PortProtocol) : ProtocolSpec = { Value = protocol }
