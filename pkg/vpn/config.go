package vpn

// DaemonConfig holds all configuration parameters required to initialize a VPN node.
type NodeConfig struct {
	Mode                       string
	ClusterID                  string
	Port                       int
	TunIP                      string
	Advertise                  string
	RelayMaxReservations       int
	RelayMaxReservationsPerIP  int
	RelayMaxReservationsPerASN int
	AutoRelayBackoff           int
	AutoRelayBootDelay         int
	AutoRelayMinCandidates     int
	DryRun                     bool
	Masquerade                 bool   // Opt-in native Linux NAT for TUN ingress to advertised IPv4 subnets.
	DataDir                    string // Optional instance-scoped root; empty uses SetDataDir.
	IdentityPath               string
	CaKeyPath                  string
	CaKeyContent               string
	IdentityKeyContent         string
	IgnoredSubnets             []string
	AcceptExitNode             bool
	CustomTun                  TunInterface
	OnRoutesChanged            func()
	NetworkOptions             *HostNetworkOptions
	NodeSigContent             string
	AllowedPeersPath           string
	RelayAddrs                 []string
	DisableIPAuth              bool
	ExtDNS                     string // Path to external DNS script
	DataKeyPath                string // File path to data key (CLI mode usually)
	DataKeyContent             string // Raw data key content (UI mode usually)
}
