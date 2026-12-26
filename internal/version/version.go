package version

// Version is set at build time via -ldflags "-X goup/internal/version.Version=vX.Y.Z".
var Version = "dev"

// NodeProtocol is the version of the /node/* protocol between remote-node
// agents and the server. Raise it only for a change that an older server would
// misunderstand; additional JSON fields do not need a new version. The server
// must keep accepting every lower version within a major release.
const NodeProtocol = 1

// NodeProtocolHeader carries NodeProtocol on every agent request.
const NodeProtocolHeader = "X-GoUp-Node-Protocol"
