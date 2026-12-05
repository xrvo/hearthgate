// CC1: what Hearthgate's probes on hearthgate-mgmt return (plan C steps 3
// and 4), and the status values the UI shows from them. The prose spec is
// spikes/formats.md ("Probe results") in the plan folder. CM2 builds the
// probe loop; nothing uses these yet.

package monitor

import "time"

// Probe timings and intervals.
const (
	PathConnectTimeout = 4 * time.Second  // a connect that takes longer is PathTimeout
	PathWait           = 3 * time.Second  // after connecting: wait this long for data or a close
	PathTunnelInterval = 10 * time.Second // gateway:45899; also the nudge that brings home to re-handshake
	PathAgentInterval  = 30 * time.Second // gateway:<agent port>, each agent
	// EdgeAnswerMax caps what is read from 45899. The answer
	// (render.EdgeAnswer) is 93 bytes.
	EdgeAnswerMax = 128
)

// PathResult is what one probe of gateway:<port> saw.
type PathResult string

const (
	PathTimeout PathResult = "timeout" // no connection within PathConnectTimeout
	PathRefused PathResult = "refused" // connection refused (RST or ICMP unreachable)
	PathClosed  PathResult = "closed"  // connected, then closed within PathWait with no data
	PathOpen    PathResult = "open"    // connected, still open and quiet after PathWait
	PathData    PathResult = "data"    // connected and received at least one byte within PathWait
	PathError   PathResult = "error"   // the probe couldn't run: gateway didn't resolve, no route, …
)

// PathProbe is one probe of gateway:Port from Hearthgate's mgmt address.
type PathProbe struct {
	Port   int // config.EdgeHashPort or an agent's port
	Result PathResult
	// Answer holds the bytes read (at most EdgeAnswerMax) for PathData on
	// config.EdgeHashPort, and is empty otherwise. Untrusted: compare it,
	// never show it.
	Answer string
	Detail string        // the error for PathError, for the log; empty otherwise
	At     time.Time     // when the probe started
	Took   time.Duration // connect plus wait
}

// TunnelStatus is what the UI shows for the tunnel, from the latest probe of
// config.EdgeHashPort and the hash of the edge files Hearthgate last rendered.
type TunnelStatus string

const (
	TunnelUnknown     TunnelStatus = "unknown"      // no probe yet, or PathError
	TunnelUp          TunnelStatus = "up"           // PathData, Answer == render.EdgeAnswer(last hash)
	TunnelOldFiles    TunnelStatus = "old-files"    // up, but PathData with another answer, PathClosed or PathOpen
	TunnelDown        TunnelStatus = "down"         // PathTimeout
	TunnelNoInterface TunnelStatus = "no-interface" // PathRefused: home has no wg0 (or the edge nginx predates 45899)
)

// AgentStatus is what the UI shows for one agent, from its latest probe,
// read together with the tunnel's.
type AgentStatus string

const (
	AgentUnknown   AgentStatus = "unknown"     // no probe yet, or PathError
	AgentNoTunnel  AgentStatus = "no-tunnel"   // the tunnel isn't up or old-files, or PathTimeout
	AgentNotOnEdge AgentStatus = "not-on-edge" // PathRefused with the tunnel up: edge nginx has no server for the port
	AgentDown      AgentStatus = "down"        // PathClosed: nginx couldn't reach the agent
	AgentUp        AgentStatus = "up"          // PathOpen or PathData
)
