package vpn

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/kevinpthorne/p2p-vpn/pkg/pki"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func HandleIncomingHandshake(ctx context.Context, h host.Host, s network.Stream, localMode string, localVirtualIP string, localSubnets []string, routingTable *RoutingTable, tunIfce TunInterface, caPubKey *mldsa87.PublicKey, localSignature []byte, disableIPAuth bool) {
	defer s.Close()
	remotePeer := s.Conn().RemotePeer()
	log.Printf("🤝 Incoming handshake stream from %s", remotePeer)

	encoder := json.NewEncoder(s)
	decoder := json.NewDecoder(s)

	// Step 1: Exchange Hello
	var helloIn HelloMessage
	if err := decoder.Decode(&helloIn); err != nil {
		log.Printf("⚠️ Failed to parse handshake hello from %s: %v", remotePeer, err)
		return
	}

	helloOut := HelloMessage{Mode: localMode}
	if err := encoder.Encode(&helloOut); err != nil {
		log.Printf("⚠️ Handshake hello encoding failed: %v", err)
		return
	}

	hideIP := (helloIn.Mode == "relay")

	// Step 2: Read initiator's HandshakeMessage
	var msg HandshakeMessage
	if err := decoder.Decode(&msg); err != nil {
		log.Printf("⚠️ Failed to parse handshake message from %s: %v", remotePeer, err)
		return
	}

	isIPAuthenticated := false
	if disableIPAuth {
		isIPAuthenticated = true
	}

	// Verify CA signature if PKI is enabled
	if caPubKey != nil {
		sigBytes, err := pki.DecodeSignaturePEM([]byte(msg.Signature))
		if err != nil || len(sigBytes) == 0 {
			log.Printf("❌ Incoming handshake rejected: missing or invalid signature format from %s", remotePeer)
			s.Reset()
			h.Network().ClosePeer(remotePeer)
			return
		}

		sigValid := false
		if msg.VirtualIP != "" {
			if mldsa87.Verify(caPubKey, []byte(fmt.Sprintf("%s|%s", remotePeer.String(), msg.VirtualIP)), []byte("p2p-vpn-auth"), sigBytes) {
				sigValid = true
				isIPAuthenticated = true
			}
		}

		if !sigValid {
			if mldsa87.Verify(caPubKey, []byte(remotePeer.String()), []byte("p2p-vpn-auth"), sigBytes) {
				sigValid = true
			}
		}

		if !sigValid {
			log.Printf("❌ Incoming handshake rejected: signature verification FAILED for %s", remotePeer)
			s.Reset()
			h.Network().ClosePeer(remotePeer)
			return
		}
		log.Printf("🛡️ CA signature verified for incoming peer %s", remotePeer)
	} else {
		isIPAuthenticated = true
	}

	log.Printf("📝 Handshake: Peer %s reports Virtual IP: %s, Subnets: %v", remotePeer, msg.VirtualIP, msg.Subnets)

	// Register peer and configure routes if virtual IP is set
	if msg.VirtualIP != "" && isIPAuthenticated {
		newSubnets, oldSubnets := routingTable.RegisterPeer(remotePeer, msg.VirtualIP, msg.Subnets)
		if tunIfce != nil {
			newSet := make(map[string]bool)
			for _, s := range newSubnets {
				newSet[s] = true
			}
			for _, s := range oldSubnets {
				if !newSet[s] {
					log.Printf("🗑️ Removing obsolete route for peer %s: %s", remotePeer, s)
					tunIfce.DeleteRoute(s)
				}
			}
			for _, s := range newSubnets {
				log.Printf("➕ Adding route for peer %s: %s", remotePeer, s)
				if err := tunIfce.AddRoute(s); err != nil {
					log.Printf("⚠️ Failed to configure route %s: %v", s, err)
				}
			}
		}
	} else {
		// Register relay too
		routingTable.RegisterPeer(remotePeer, "", nil)
	}

	// Step 3: Write our HandshakeMessage
	respVIP := localVirtualIP
	respSubs := localSubnets
	if hideIP {
		respVIP = ""
		respSubs = nil
	}

	respSig := ""
	if len(localSignature) > 0 {
		respSig = pki.SelectSignatureForHandshake(localSignature, hideIP)
	}
	respMsg := HandshakeMessage{
		VirtualIP: respVIP,
		Subnets:   respSubs,
		Signature: respSig,
	}

	if err := encoder.Encode(&respMsg); err != nil {
		log.Printf("⚠️ Handshake response encoding failed: %v", err)
	}
	log.Printf("✅ Handshake successfully completed with %s", remotePeer)
}

func PushHandshake(ctx context.Context, h host.Host, pid peer.ID, localMode string, localVirtualIP string, localSubnets []string, routingTable *RoutingTable, tunIfce TunInterface, caPubKey *mldsa87.PublicKey, localSignature []byte, disableIPAuth bool) {
	log.Printf("🤝 Sending routing handshake to peer %s", pid)
	handshakeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	transientCtx := network.WithAllowLimitedConn(handshakeCtx, "vpn-handshake")
	s, err := h.NewStream(transientCtx, pid, HandshakeProtocol)
	if err != nil {
		log.Printf("⚠️ Handshake stream creation failed to %s: %v", pid, err)
		return
	}
	defer s.Close()

	encoder := json.NewEncoder(s)
	decoder := json.NewDecoder(s)

	// Step 1: Exchange Hello
	helloOut := HelloMessage{Mode: localMode}
	if err := encoder.Encode(&helloOut); err != nil {
		log.Printf("⚠️ Handshake hello encoding failed: %v", err)
		return
	}

	var helloIn HelloMessage
	if err := decoder.Decode(&helloIn); err != nil {
		log.Printf("⚠️ Handshake hello decoding failed: %v", err)
		return
	}

	hideIP := (helloIn.Mode == "relay")

	// Step 2: Write our HandshakeMessage
	reqVIP := localVirtualIP
	reqSubs := localSubnets
	if hideIP {
		reqVIP = ""
		reqSubs = nil
	}

	localSig := ""
	if len(localSignature) > 0 {
		localSig = pki.SelectSignatureForHandshake(localSignature, hideIP)
	}
	msg := HandshakeMessage{
		VirtualIP: reqVIP,
		Subnets:   reqSubs,
		Signature: localSig,
	}

	if err := encoder.Encode(&msg); err != nil {
		log.Printf("⚠️ Handshake encoding failed: %v", err)
		return
	}

	// Step 3: Read responder's HandshakeMessage
	var respMsg HandshakeMessage
	if err := decoder.Decode(&respMsg); err != nil {
		log.Printf("⚠️ Handshake response decoding failed from %s: %v", pid, err)
		return
	}

	isIPAuthenticated := false
	if disableIPAuth {
		isIPAuthenticated = true
	}

	// Verify CA signature if PKI is enabled
	if caPubKey != nil {
		sigBytes, err := pki.DecodeSignaturePEM([]byte(respMsg.Signature))
		if err != nil || len(sigBytes) == 0 {
			log.Printf("❌ Outbound handshake rejected: missing or invalid signature format from %s", pid)
			s.Reset()
			h.Network().ClosePeer(pid)
			return
		}

		sigValid := false
		if respMsg.VirtualIP != "" {
			if mldsa87.Verify(caPubKey, []byte(fmt.Sprintf("%s|%s", pid.String(), respMsg.VirtualIP)), []byte("p2p-vpn-auth"), sigBytes) {
				sigValid = true
				isIPAuthenticated = true
			}
		}

		if !sigValid {
			if mldsa87.Verify(caPubKey, []byte(pid.String()), []byte("p2p-vpn-auth"), sigBytes) {
				sigValid = true
			}
		}

		if !sigValid {
			log.Printf("❌ Outbound handshake rejected: signature verification FAILED for %s", pid)
			s.Reset()
			h.Network().ClosePeer(pid)
			return
		}
		log.Printf("🛡️ CA signature verified for outbound peer %s", pid)
	} else {
		isIPAuthenticated = true
	}

	log.Printf("📝 Handshake response: Peer %s reports Virtual IP: %s, Subnets: %v", pid, respMsg.VirtualIP, respMsg.Subnets)

	// 3. Register peer and add routes
	if respMsg.VirtualIP != "" && isIPAuthenticated {
		newSubnets, oldSubnets := routingTable.RegisterPeer(pid, respMsg.VirtualIP, respMsg.Subnets)
		if tunIfce != nil {
			newSet := make(map[string]bool)
			for _, s := range newSubnets {
				newSet[s] = true
			}
			for _, s := range oldSubnets {
				if !newSet[s] {
					log.Printf("🗑️ Removing obsolete route for peer %s: %s", pid, s)
					tunIfce.DeleteRoute(s)
				}
			}
			for _, s := range newSubnets {
				log.Printf("➕ Adding route for peer %s: %s", pid, s)
				if err := tunIfce.AddRoute(s); err != nil {
					log.Printf("⚠️ Failed to configure route %s: %v", s, err)
				}
			}
		}
	} else {
		// Register relay too
		routingTable.RegisterPeer(pid, "", nil)
	}
	log.Printf("✅ Handshake successfully completed with %s", pid)
}

type HelloMessage struct {
	Mode string `json:"mode"` // "endpoint" or "relay"
}

type HandshakeMessage struct {
	VirtualIP string   `json:"virtual_ip"` // e.g. "10.200.0.1/24"
	Subnets   []string `json:"subnets"`    // e.g. ["10.100.1.0/24"]
	Signature string   `json:"signature"`  // PEM or hex encoded ML-DSA-87 signature
}
