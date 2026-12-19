/* Multi-hop wireless sensor network (802.11b ad hoc + OLSR) used to generate data for
 * ML-based intrusion/anomaly detection.
 *
 * Node 0           : sink
 * Nodes 1..nRelays : relays (forward traffic, optionally also sense, see --relaysSense)
 * Remaining nodes  : sensors (sense + send + forward for others, since all nodes run OLSR)
 *
 * Two kinds of anomalies can be injected (any number of nodes of each kind):
 *  1. False-data injection (FDI): a sensor reports manipulated measurements.
 *  2. Faulty relay: a node silently drops a fraction of the data packets it should forward.
 *
 * OUTPUT, split in two folders on purpose:
 *  <outDir>/sink_visible/ : What the sink could really observe. ONLY these files should be used as ML features.
 *      sink_rx.csv        : One row per packet that reached the sink.
 *      neighbours.csv     : Info of which sensors are neighbours. Assumed known to the sink from deployment, not learned at run time.
 *  <outDir>/ground_truth/ : Labels and analysis data. NEVER used as ML input.
 *      sensor_tx.csv      : What every sensor measured and sent (true vs. reported value).
 *      net_events.csv     : Per-packet forwarding events at all nodes (reconstructs paths) and packets dropped by faulty relays.
 *      routes.csv         : OLSR's route to the sink at every node, every routeLogPeriod s.
 *      nodes.csv          : Node roles, positions, IPs, and which nodes are attackers/faulty.
 *      link_budget.csv    : Received power for every node pair (debug aid for the topology).
 *      run_config.csv     : All parameters of the run (key,value).
 *
 * Example:
 *  ./ns3 run "wsn-scenario --outDir=/path/data/run1 --seed=1 --fdiSensors=5,8 --fdiMode=offset
 *             --fdiMag=3 --faultyRelays=2 --pDrop=0.5"
 */

#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/olsr-helper.h"
#include "ns3/olsr-routing-protocol.h"
#include "ns3/propagation-module.h"
#include "ns3/wifi-module.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <vector>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("WsnScenario");

// UDP port the sink listens on. Also used by the IP-layer traces to recognise sensor packets 
// (and ignore OLSR control traffic, which uses UDP port 698).
static const uint16_t SENSOR_PORT = 9000;

// TTL set by every sensor. The sink recovers the hop count as INITIAL_TTL - receivedTTL + 1.
static const uint8_t INITIAL_TTL = 64;


// Application-layer header carried in every sensor packet (this is what the sink "sees")
class SensorHeader : public Header
{
  public:
    uint32_t m_id = 0;  // id of the sensor that produced the packet
    uint32_t m_seq = 0;  // per-sensor sequence number, used by the sink to detect missing packets
    uint64_t m_txNs = 0;  // transmit timestamp in ns (clocks are perfectly synchronised in ns-3)
    double m_value = 0.0;  // sensor measurement

    static TypeId GetTypeId()
    {
        static TypeId tid =
            TypeId("SensorHeader").SetParent<Header>().AddConstructor<SensorHeader>();
        return tid;
    }
    TypeId GetInstanceTypeId() const override { return GetTypeId(); }
    void Print(std::ostream& os) const override { os << "id=" << m_id << " seq=" << m_seq; }
    uint32_t GetSerializedSize() const override { return 24; }
    
    // Convert header into a sequence of bytes
    void Serialize(Buffer::Iterator s) const override
    {
        s.WriteHtonU32(m_id);
        s.WriteHtonU32(m_seq);
        s.WriteHtonU64(m_txNs);
        // Doubles are copied bit-for-bit into a 64-bit integer for serialisation.
        uint64_t bits;
        std::memcpy(&bits, &m_value, sizeof(bits));
        s.WriteHtonU64(bits);
    }

    // Convert bytes back to header
    uint32_t Deserialize(Buffer::Iterator s) override
    {
        m_id = s.ReadNtohU32();
        m_seq = s.ReadNtohU32();
        m_txNs = s.ReadNtohU64();
        uint64_t bits = s.ReadNtohU64();
        std::memcpy(&m_value, &bits, sizeof(bits));
        return 24;
    }
};

NS_OBJECT_ENSURE_REGISTERED(SensorHeader);


// Globals
static std::ofstream g_sensorTx, g_netEvents, g_sinkRx, g_routes, g_nodesCsv;
static NodeContainer g_nodes;
static std::map<uint32_t, uint32_t> g_ipToNode; // IPv4 address (as uint32) -> node id
static Ipv4Address g_sinkIp;

// One shared random variable decides whether a faulty relay drops a given packet.
// It is created at a fixed point in main() so that benign nodes get identical random streams
// in attacked and non-attacked runs with the same seed (paired runs).
static Ptr<UniformRandomVariable> g_dropRng;

// Parse "1,4,7" into {1,4,7}. Used for the --fdiSensors and --faultyRelays arguments.
static std::set<uint32_t>
ParseIdList(const std::string& s)
{
    std::set<uint32_t> ids;
    std::stringstream ss(s);
    std::string tok;
    while (std::getline(ss, tok, ','))
    {
        if (!tok.empty())
        {
            ids.insert(std::stoul(tok));
        }
    }
    return ids;
}


// Parameters of the false-data injection attack (same for all compromised sensors)
struct FdiConfig
{
    std::string mode = "offset"; // offset, ramp, stuck,random (see SensorNode::Inject)
    double mag = 3.0;            // magnitude of attack, meaning depends on mode
    double start = 200.0;        // attack becomes active at this time (s)
    double end = 1e9;            // attack stops at this time (s)
};


// Defines sensor nodes: periodic measurement + send. Optionally compromised (FDI).
class SensorNode
{
  public:
    /**
     * \param node        : ns-3 node this sensor runs on
     * \param id          : node id (also used as sensor id in the packet)
     * \param sinkIp      : destination of the reports
     * \param interval    : reporting interval (s), a small random jitter is added
     * \param stopT       : no packets are scheduled after this time
     * \param compromised : true if this sensor falsifies its measurements
     * \param fdi         : attack parameters (only used if compromised)
     */
    SensorNode(Ptr<Node> node,
               uint32_t id,
               Ipv4Address sinkIp,
               double interval,
               double stopT,
               bool compromised,
               const FdiConfig& fdi)
    {
        m_id = id;
        m_interval = interval;
        m_stop = stopT;
        m_compromised = compromised;
        m_fdi = fdi;

        m_socket = Socket::CreateSocket(node, UdpSocketFactory::GetTypeId());
        m_socket->SetIpTtl(INITIAL_TTL);
        m_socket->Connect(InetSocketAddress(sinkIp, SENSOR_PORT));

        m_noise = CreateObject<NormalRandomVariable>();
        m_noise->SetAttribute("Mean", DoubleValue(0.0));
        m_noise->SetAttribute("Variance", DoubleValue(0.04)); // sigma = 0.2 units

        m_jitter = CreateObject<UniformRandomVariable>();
        // Fixed per-sensor calibration offset: sensors never agree perfectly, even when benign.
        m_bias = m_jitter->GetValue(-0.5, 0.5);

        // Separate RNG for the attack so that it never disturbs the benign random streams.
        m_attackRng = CreateObject<UniformRandomVariable>();
    }

    // Schedule the first measurement at absolute time t (s).
    void Start(double t) { Simulator::Schedule(Seconds(t), &SensorNode::Send, this); }

  private:
    /**
     * The true sensor measurement at time t: a slow sinusoid shared by all sensors (daily temperature 
     * cycle compressed to 600 s) + per-sensor bias + Gaussian measurement noise.
     */
    double Measure(double t)
    {
        return 20.0 + 2.0 * std::sin(2.0 * M_PI * t / 600.0) + m_bias + m_noise->GetValue();
    }

    /**
     * Apply the false-data injection (if this sensor is compromised and the attack is active).
     * Sets m_active so the ground truth log knows whether this reading was falsified.
     * Modes:
     *     offset : constant bias of +mag added to the true value
     *     ramp   : slowly growing drift, +mag units per minute since the attack began (may be harder to detect)
     *     stuck  : value frozen at the reading taken when the attack began (stuck-at fault)
     *     random : value replaced by uniform noise in [20 - mag, 20 + mag]
     */
    double Inject(double t, double truth)
    {
        m_active = false;
        if (!m_compromised || t < m_fdi.start || t >= m_fdi.end)
        {
            return truth;
        }
        m_active = true;
        if (m_fdi.mode == "offset")
        {
            return truth + m_fdi.mag;
        }
        if (m_fdi.mode == "ramp")
        {
            return truth + m_fdi.mag * (t - m_fdi.start) / 60.0;
        }
        if (m_fdi.mode == "stuck")
        {
            if (!m_stuckSet)
            {
                m_stuckValue = truth;
                m_stuckSet = true;
            }
            return m_stuckValue;
        }
        if (m_fdi.mode == "random")
        {
            return m_attackRng->GetValue(20.0 - m_fdi.mag, 20.0 + m_fdi.mag);
        }
        NS_ABORT_MSG("Unknown --fdiMode: " << m_fdi.mode);
        return truth;
    }

    // Take a measurement, (maybe) falsify it, send it to the sink, log, and reschedule.
    void Send()
    {
        double now = Simulator::Now().GetSeconds();
        double truth = Measure(now);
        double reported = Inject(now, truth);

        SensorHeader h;
        h.m_id = m_id;
        h.m_seq = m_seq;
        h.m_txNs = Simulator::Now().GetNanoSeconds();
        h.m_value = reported;

        Ptr<Packet> p = Create<Packet>(8); // small padding payload, makes packets a bit larger
        p->AddHeader(h);
        int ok = m_socket->Send(p);

        // GROUND TRUTH: both the true and the reported value, and whether FDI was active.
        // send_ok=0 means the packet never left the node (e.g. no route yet).
        g_sensorTx << now << "," << m_id << "," << m_seq << "," << truth << "," << reported << ","
                   << (m_active ? 1 : 0) << "," << (ok >= 0 ? 1 : 0) << "\n";
        m_seq++;

        // Jitter avoids all sensors transmitting at the same instant.
        double next = m_interval + m_jitter->GetValue(0.0, 0.2);
        if (now + next < m_stop)
        {
            Simulator::Schedule(Seconds(next), &SensorNode::Send, this);
        }
    }

    uint32_t m_id;
    uint32_t m_seq = 0;
    double m_interval;
    double m_stop;
    double m_bias;
    bool m_compromised;
    FdiConfig m_fdi;
    bool m_active = false;     // if true FDI is active on reading sent
    bool m_stuckSet = false;   // if true the frozen value is sent
    double m_stuckValue = 0.0;
    Ptr<Socket> m_socket;
    Ptr<NormalRandomVariable> m_noise;
    Ptr<UniformRandomVariable> m_jitter;
    Ptr<UniformRandomVariable> m_attackRng;
};


// Sink receive callback, writes sink_rx.csv file
void SinkRecv(Ptr<Socket> socket)
{
    Address from;
    Ptr<Packet> p;
    while ((p = socket->RecvFrom(from)))
    {
        // The TTL tag is attached by the socket because SetIpRecvTtl(true) was called.
        // Every forwarding hop decrements the TTL by one, so the sink can infer the hop count.
        SocketIpTtlTag ttlTag;
        int ttl = -1;
        if (p->RemovePacketTag(ttlTag))
        {
            ttl = ttlTag.GetTtl();
        }
        int hops = (ttl > 0) ? (INITIAL_TTL - ttl + 1) : -1;

        SensorHeader h;
        p->RemoveHeader(h);
        double now = Simulator::Now().GetSeconds();
        double delay = (Simulator::Now().GetNanoSeconds() - (int64_t)h.m_txNs) * 1e-9;
        g_sinkRx << now << "," << h.m_id << "," << h.m_seq << "," << h.m_txNs * 1e-9 << ","
                 << h.m_value << "," << delay << "," << ttl << "," << hops << "\n";
    }
}

// IP-layer helpers/traces (ground truth), which node forwarded/dropped which packet

/**
 * Checks whether an IP packet (IP header already stripped) is a sensor report and if so 
 * extracts its application header. Returns false for OLSR control traffic etc.
 */
bool ParseSensorPacket(const Ipv4Header& ip, Ptr<const Packet> pkt, SensorHeader& sh)
{
    if (ip.GetProtocol() != 17) // 17 = UDP
    {
        return false;
    }
    if (pkt->GetSize() < 8 + 24) // UDP header (8 B) + SensorHeader (24 B)
    {
        return false;
    }
    Ptr<Packet> p = pkt->Copy(); // work on a copy, never modify the packet in flight
    UdpHeader udp;
    p->RemoveHeader(udp);
    if (udp.GetDestinationPort() != SENSOR_PORT)
    {
        return false;
    }
    p->PeekHeader(sh);
    return true;
}

// Traces sink for Ipv4L3Protocol "UnicastForward": a node forwards someone else's packet.
void OnForward(uint32_t node, const Ipv4Header& ip, Ptr<const Packet> pkt, uint32_t /*iface*/)
{
    SensorHeader sh;
    if (!ParseSensorPacket(ip, pkt, sh))
    {
        return;
    }
    g_netEvents << Simulator::Now().GetSeconds() << "," << node << ",FWD," << sh.m_id << ","
                << sh.m_seq << "," << (int)ip.GetTtl() << "," << pkt->GetSize() << ",\n";
}

/**
 * Traces sink for Ipv4L3Protocol "Drop": IP layer discards a packet (TTL expired, no route).
 * Note these are not the intentional drops of faulty relays (those are logged as FAULT_DROP).
 */
void OnIpDrop(uint32_t node,
         const Ipv4Header& ip,
         Ptr<const Packet> pkt,
         Ipv4L3Protocol::DropReason reason,
         Ptr<Ipv4> /*ipv4*/,
         uint32_t /*iface*/)
{
    SensorHeader sh;
    if (!ParseSensorPacket(ip, pkt, sh))
    {
        return;
    }
    g_netEvents << Simulator::Now().GetSeconds() << "," << node << ",DROP," << sh.m_id << ","
                << sh.m_seq << "," << (int)ip.GetTtl() << "," << pkt->GetSize() << ","
                << (int)reason << "\n";
}

/**
 * Faulty relay model
 * 
 * A tiny routing protocol inserted into the node's IpvyListRouting with higher priority than OLSR.
 * Packets that are generated by the affected sensor does not reach RouteInput, it either silently 
 * discard the packet (i.e returns true) or returns false so OLSR routes it normally. 
 * 
 * Only sensor data packets are affected. OLSR control messages (HELLO/TC) are broadcasts and are
 * not forwarded through this path. I.e. a faulty relay does not affect the routes.
 */
class FaultyForwarding : public Ipv4RoutingProtocol
{
  public:
    static TypeId GetTypeId()
    {
        static TypeId tid = TypeId("FaultyForwarding")
                                .SetParent<Ipv4RoutingProtocol>()
                                .SetGroupName("Internet")
                                .AddConstructor<FaultyForwarding>();
        return tid;
    }

    /// Set the fault parameters: drop probability pDrop during [start, end) seconds.
    void Configure(uint32_t nodeId, double pDrop, double start, double end)
    {
        m_node = nodeId;
        m_pDrop = pDrop;
        m_start = start;
        m_end = end;
    }

    // Locally generated packets: never handled here, let OLSR provide the route.
    Ptr<Ipv4Route> RouteOutput(Ptr<Packet>,
                               const Ipv4Header&,
                               Ptr<NetDevice>,
                               Socket::SocketErrno& sockerr) override
    {
        sockerr = Socket::ERROR_NOROUTETOHOST;
        return nullptr;
    }

    // Packets received from the network that are not for this node (i.e. to be forwarded).
    bool RouteInput(Ptr<const Packet> p,
                    const Ipv4Header& header,
                    Ptr<const NetDevice>,
                    const UnicastForwardCallback&,
                    const MulticastForwardCallback&,
                    const LocalDeliverCallback&,
                    const ErrorCallback&) override
    {
        double now = Simulator::Now().GetSeconds();
        if (now < m_start || now >= m_end)
        {
            return false; // fault not active: behave normally
        }
        SensorHeader sh;
        if (!ParseSensorPacket(header, p, sh))
        {
            return false; // not a sensor report: behave normally
        }
        if (g_dropRng->GetValue() >= m_pDrop)
        {
            return false; // this packet is lucky, forward it normally
        }
        // Silently discard the packet and record it in the ground truth.
        g_netEvents << now << "," << m_node << ",FAULT_DROP," << sh.m_id << "," << sh.m_seq
                    << "," << (int)header.GetTtl() << "," << p->GetSize() << ",\n";
        return true; // "handled": the L3 protocol will not drop-trace it or forward it
    }

    // Virtual functions required by the interface but need no behaviour
    void NotifyInterfaceUp(uint32_t) override {}
    void NotifyInterfaceDown(uint32_t) override {}
    void NotifyAddAddress(uint32_t, Ipv4InterfaceAddress) override {}
    void NotifyRemoveAddress(uint32_t, Ipv4InterfaceAddress) override {}
    void SetIpv4(Ptr<Ipv4> ipv4) override { m_ipv4 = ipv4; }
    void PrintRoutingTable(Ptr<OutputStreamWrapper>, Time::Unit = Time::S) const override {}

  private:
    Ptr<Ipv4> m_ipv4;
    uint32_t m_node = 0;
    double m_pDrop = 0.0;
    double m_start = 0.0;
    double m_end = 1e9;
};


// OLSR route snapshots (ground truth: what OLSR believes the route to the sink is)

// Return the OLSR instance installed on a node (it sits inside an Ipv4ListRouting)
Ptr<olsr::RoutingProtocol> GetOlsr(Ptr<Node> n)
{
    Ptr<Ipv4RoutingProtocol> rp = n->GetObject<Ipv4>()->GetRoutingProtocol();
    Ptr<Ipv4ListRouting> list = DynamicCast<Ipv4ListRouting>(rp);
    if (list)
    {
        int16_t prio;
        for (uint32_t i = 0; i < list->GetNRoutingProtocols(); i++)
        {
            Ptr<olsr::RoutingProtocol> o =
                DynamicCast<olsr::RoutingProtocol>(list->GetRoutingProtocol(i, prio));
            if (o)
            {
                return o;
            }
        }
    }
    return DynamicCast<olsr::RoutingProtocol>(rp);
}

/**
 * Every "period" seconds, log each node's next hop and hop count toward the sink
 * (next_hop = -1 and hops = -1 means OLSR has no route yet).
 */
void LogRoutes(double period, double stopT)
{
    double now = Simulator::Now().GetSeconds();
    for (uint32_t i = 1; i < g_nodes.GetN(); i++)
    {
        Ptr<olsr::RoutingProtocol> o = GetOlsr(g_nodes.Get(i));
        int nextNode = -1;
        int hops = -1;
        for (const auto& e : o->GetRoutingTableEntries())
        {
            if (e.destAddr == g_sinkIp)
            {
                auto it = g_ipToNode.find(e.nextAddr.Get());
                nextNode = (it != g_ipToNode.end()) ? (int)it->second : -1;
                hops = e.distance;
                break;
            }
        }
        g_routes << now << "," << i << "," << nextNode << "," << hops << "\n";
    }
    if (now + period < stopT)
    {
        Simulator::Schedule(Seconds(period), &LogRoutes, period, stopT);
    }
}


// Main program and simulator
int main(int argc, char* argv[])
{
    // Overriddable parameters (from command line)
    uint32_t nRelays = 3;
    uint32_t nSensors = 9;
    bool relaysSense = false;     // if true, relays also produce measurements
    double simTime = 600.0;       // in seconds
    double spacing = 70.0;        // distance between consecutive relays along the x axis (m)
    double interval = 5.0;        // sensor reporting interval (s)
    double appStart = 40.0;       // sensors start here. Gives OLSR time to converge
    double routeLogPeriod = 10.0; // in seconds
    double txPower = 16.02;       // dBm (ns-3 default for Wi-Fi)
    double pathLossExp = 3.5;     // log-distance exponent (2 = free space, 3-4 = cluttered)
    bool fading = false;          // add random Nakagami fading on top of the path loss
    uint32_t nNeighbours = 3;     // neighbours per sensor in neighbours.csv
    uint32_t seed = 1;
    uint32_t run = 1;
    std::string outDir = "output";

    // Attack: false-data injection
    std::string fdiSensorsStr = "";    // comma-separated node ids, e.g. "5,8"
    FdiConfig fdi;

    // Malfunction: faulty relays
    std::string faultyStr = "";        // comma-separated node ids, e.g. "2"
    double pDrop = 0.5;                // probability that a faulty node drops a forwarded packet
    double faultStart = 200.0;
    double faultEnd = 1e9;

    CommandLine cmd(__FILE__);
    cmd.AddValue("nRelays", "Number of relay nodes", nRelays);
    cmd.AddValue("nSensors", "Number of sensor nodes", nSensors);
    cmd.AddValue("relaysSense", "Relays also generate measurements", relaysSense);
    cmd.AddValue("simTime", "Simulation time (s)", simTime);
    cmd.AddValue("spacing", "Relay spacing (m)", spacing);
    cmd.AddValue("interval", "Sensor reporting interval (s)", interval);
    cmd.AddValue("appStart", "Time sensors start sending (s)", appStart);
    cmd.AddValue("txPower", "Wi-Fi transmit power (dBm)", txPower);
    cmd.AddValue("pathLossExp", "Log-distance path loss exponent", pathLossExp);
    cmd.AddValue("fading", "Enable Nakagami fading (random link variation)", fading);
    cmd.AddValue("nNeighbours", "Neighbours per sensor (neighbours.csv)", nNeighbours);
    cmd.AddValue("seed", "RNG seed", seed);
    cmd.AddValue("run", "RNG run number", run);
    cmd.AddValue("outDir", "Output directory", outDir);
    cmd.AddValue("fdiSensors", "Compromised sensor ids, comma separated", fdiSensorsStr);
    cmd.AddValue("fdiMode", "offset | ramp | stuck | random", fdi.mode);
    cmd.AddValue("fdiMag", "FDI magnitude (units depend on mode)", fdi.mag);
    cmd.AddValue("fdiStart", "FDI start time (s)", fdi.start);
    cmd.AddValue("fdiEnd", "FDI end time (s)", fdi.end);
    cmd.AddValue("faultyRelays", "Faulty node ids, comma separated", faultyStr);
    cmd.AddValue("pDrop", "Drop probability of faulty nodes", pDrop);
    cmd.AddValue("faultStart", "Fault start time (s)", faultStart);
    cmd.AddValue("faultEnd", "Fault end time (s)", faultEnd);
    cmd.Parse(argc, argv);

    RngSeedManager::SetSeed(seed);
    RngSeedManager::SetRun(run); 
    g_dropRng = CreateObject<UniformRandomVariable>();

    std::set<uint32_t> fdiSet = ParseIdList(fdiSensorsStr);
    std::set<uint32_t> faultySet = ParseIdList(faultyStr);

    // Output files
    std::string gtDir = outDir + "/ground_truth";
    std::string svDir = outDir + "/sink_visible";
    std::filesystem::create_directories(gtDir);
    std::filesystem::create_directories(svDir);
    g_sensorTx.open(gtDir + "/sensor_tx.csv");
    g_netEvents.open(gtDir + "/net_events.csv");
    g_routes.open(gtDir + "/routes.csv");
    g_nodesCsv.open(gtDir + "/nodes.csv"); 
    g_sinkRx.open(svDir + "/sink_rx.csv");

    // 10 significant digits so that timestamps keep sub-millisecond resolution.
    for (std::ofstream* f : {&g_sensorTx, &g_netEvents, &g_routes, &g_nodesCsv, &g_sinkRx})
    {
        *f << std::setprecision(10);
    }
    g_sensorTx << "time,sensor,seq,true_value,sent_value,fdi_active,send_ok\n";
    g_netEvents << "time,node,event,sensor,seq,ttl,size,drop_reason\n";
    g_sinkRx << "rx_time,sensor,seq,tx_time,value,delay,ttl,hops\n";
    g_routes << "time,node,next_hop,hops\n";
    g_nodesCsv << "id,role,x,y,z,ip,fdi_sensor,faulty_relay\n";

    // Nodes 
    // 0 = sink, 1..nRelays = relays, the rest = sensors.
    uint32_t total = 1 + nRelays + nSensors;
    g_nodes.Create(total);

    for (uint32_t id : fdiSet)
    {
        NS_ABORT_MSG_IF(id == 0 || id >= total, "fdiSensors: invalid node id " << id);
        NS_ABORT_MSG_IF(id <= nRelays && !relaysSense,
                        "fdiSensors: node " << id << " is a relay; use --relaysSense=1");
    }
    for (uint32_t id : faultySet)
    {
        NS_ABORT_MSG_IF(id == 0 || id >= total, "faultyRelays: invalid node id " << id);
    }

    /**
     * Positions (2D, z = 0, deterministic)
     * Relays form a chain along the x axis. Sensors are spread around the relays in "layers" above (+y) 
     * and below (-y) the chain, 60m away, with a small x shift. Sensors in the same layer of neighbouring 
     * relays are close to be each other's neighbours.
     */
    std::vector<Vector> coords(total);
    coords[0] = Vector(0, 0, 0);
    for (uint32_t k = 1; k <= nRelays; k++)
    {
        coords[k] = Vector(spacing * k, 0, 0);
    }
    for (uint32_t i = 0; i < nSensors; i++)
    {
        uint32_t relay = (i % nRelays) + 1; // sensor i is "assigned" to this relay's area
        uint32_t layer = i / nRelays;
        double x = spacing * relay + 8.0 * layer;
        double y = (layer % 2 == 0) ? 60.0 : -60.0;
        coords[1 + nRelays + i] = Vector(x, y, 0);
    }
    Ptr<ListPositionAllocator> pos = CreateObject<ListPositionAllocator>();
    for (auto& c : coords)
    {
        pos->Add(c);
    }
    MobilityHelper mobility;
    mobility.SetPositionAllocator(pos);
    mobility.SetMobilityModel("ns3::ConstantPositionMobilityModel");
    mobility.Install(g_nodes);

    // 802.11b ad hoc, log-distance path loss
    WifiHelper wifi;
    wifi.SetStandard(WIFI_STANDARD_80211b);
    // Fixed 1 Mbps for data and control frames, the most robust 802.11b rate
    wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                 "DataMode",
                                 StringValue("DsssRate1Mbps"),
                                 "ControlMode",
                                 StringValue("DsssRate1Mbps"));

    // Received power = txPower - [ReferenceLoss + 10 * Exponent * log10(d / 1 m)]
    // 40.05 dB is the free-space loss at 1 m for 2.4 GHz (the ns-3 default of 46.7 dB is for 5 GHz).
    const double refLoss = 40.05;
    YansWifiChannelHelper channel;
    channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
    channel.AddPropagationLoss("ns3::LogDistancePropagationLossModel",
                               "Exponent",
                               DoubleValue(pathLossExp),
                               "ReferenceLoss",
                               DoubleValue(refLoss));
    if (fading)
    {
        // Random per-packet signal variation => links near the edge become unreliable, which
        // gives the benign data realistic packet loss and occasional OLSR route changes.
        channel.AddPropagationLoss("ns3::NakagamiPropagationLossModel");
    }
    YansWifiPhyHelper phy;
    phy.SetChannel(channel.Create());
    phy.Set("TxPowerStart", DoubleValue(txPower));
    phy.Set("TxPowerEnd", DoubleValue(txPower));
    WifiMacHelper mac;
    mac.SetType("ns3::AdhocWifiMac");
    NetDeviceContainer devices = wifi.Install(phy, mac, g_nodes);

    // Internet stack with OLSR
    OlsrHelper olsr;
    Ipv4ListRoutingHelper list;
    list.Add(olsr, 10); // priority 10; the faulty-forwarding filter uses 100 (higher = first)
    InternetStackHelper stack;
    stack.SetRoutingHelper(list);
    stack.Install(g_nodes);

    Ipv4AddressHelper addr;
    addr.SetBase("10.1.1.0", "255.255.255.0");
    Ipv4InterfaceContainer ifaces = addr.Assign(devices);
    g_sinkIp = ifaces.GetAddress(0);

    // Node table (ground truth)
    std::vector<uint32_t> sensingIds; // nodes that generate measurements
    for (uint32_t i = 0; i < total; i++)
    {
        g_ipToNode[ifaces.GetAddress(i).Get()] = i;
        std::string role = (i == 0) ? "sink" : (i <= nRelays ? "relay" : "sensor");
        if (i > nRelays || (relaysSense && i >= 1))
        {
            sensingIds.push_back(i);
        }
        g_nodesCsv << i << "," << role << "," << coords[i].x << "," << coords[i].y << ","
                   << coords[i].z << "," << ifaces.GetAddress(i) << ","
                   << (fdiSet.count(i) ? 1 : 0) << "," << (faultySet.count(i) ? 1 : 0) << "\n";
    }


    /**
     * Link budget (debug aid)
     * Received power for every node pair under the same path-loss model (without fading).
     * Compare with the Wi-Fi receiver sensitivity to see which links exist, and adjust
     * --spacing, --txPower, --pathlossExp accordingly.
     */
    {
        Ptr<LogDistancePropagationLossModel> lm = CreateObject<LogDistancePropagationLossModel>();
        lm->SetAttribute("Exponent", DoubleValue(pathLossExp));
        lm->SetAttribute("ReferenceLoss", DoubleValue(refLoss));
        std::ofstream lb(gtDir + "/link_budget.csv");
        lb << "from,to,distance_m,rx_power_dbm\n";
        for (uint32_t a = 0; a < total; a++)
        {
            for (uint32_t b = a + 1; b < total; b++)
            {
                Ptr<MobilityModel> ma = g_nodes.Get(a)->GetObject<MobilityModel>();
                Ptr<MobilityModel> mb = g_nodes.Get(b)->GetObject<MobilityModel>();
                lb << a << "," << b << "," << ma->GetDistanceFrom(mb) << ","
                   << lm->CalcRxPower(txPower, ma, mb) << "\n";
            }
        }
    }


    /**
     * neighbours.csv (sink-visible)
     * For every sensing node: its nNeighbours nearest sensing nodes. Computed from the 
     * deployment geometry
     */
    {
        std::ofstream nb(svDir + "/neighbours.csv");
        nb << "sensor,neighbour,rank\n";
        for (uint32_t s : sensingIds)
        {
            std::vector<std::pair<double, uint32_t>> dist;
            for (uint32_t o : sensingIds)
            {
                if (o != s)
                {
                    double dx = coords[s].x - coords[o].x;
                    double dy = coords[s].y - coords[o].y;
                    dist.emplace_back(std::sqrt(dx * dx + dy * dy), o);
                }
            }
            std::sort(dist.begin(), dist.end());
            for (uint32_t r = 0; r < nNeighbours && r < dist.size(); r++)
            {
                nb << s << "," << dist[r].second << "," << r + 1 << "\n";
            }
        }
    }

    // Faulty relays
    for (uint32_t id : faultySet)
    {
        Ptr<Ipv4ListRouting> lr =
            DynamicCast<Ipv4ListRouting>(g_nodes.Get(id)->GetObject<Ipv4>()->GetRoutingProtocol());
        Ptr<FaultyForwarding> ff = CreateObject<FaultyForwarding>();
        ff->Configure(id, pDrop, faultStart, faultEnd);
        lr->AddRoutingProtocol(ff, 100); // consulted before OLSR (priority 10)
    }

    // IP-layer traces on every node (ground truth)
    for (uint32_t i = 0; i < total; i++)
    {
        Ptr<Ipv4L3Protocol> l3 = g_nodes.Get(i)->GetObject<Ipv4L3Protocol>();
        l3->TraceConnectWithoutContext("UnicastForward", MakeBoundCallback(&OnForward, i));
        l3->TraceConnectWithoutContext("Drop", MakeBoundCallback(&OnIpDrop, i));
    }

    // Sink socket
    Ptr<Socket> sinkSock = Socket::CreateSocket(g_nodes.Get(0), UdpSocketFactory::GetTypeId());
    sinkSock->Bind(InetSocketAddress(Ipv4Address::GetAny(), SENSOR_PORT));
    sinkSock->SetIpRecvTtl(true); // lets the sink read the TTL of arriving packets (hop count)
    sinkSock->SetRecvCallback(MakeCallback(&SinkRecv));

    // Sensors
    std::vector<std::unique_ptr<SensorNode>> sensors;
    Ptr<UniformRandomVariable> startRv = CreateObject<UniformRandomVariable>();
    for (uint32_t id : sensingIds)
    {
        sensors.emplace_back(new SensorNode(g_nodes.Get(id),
                                            id,
                                            g_sinkIp,
                                            interval,
                                            simTime,
                                            fdiSet.count(id) > 0,
                                            fdi));
        // Random start offset within one interval so that sensors are not synchronised.
        sensors.back()->Start(appStart + startRv->GetValue(0.0, interval));
    }

    // Route snapshots
    Simulator::Schedule(Seconds(20.0), &LogRoutes, routeLogPeriod, simTime);

    // Run configuration (labels per run)
    {
        std::ofstream cfg(gtDir + "/run_config.csv");
        cfg << "key,value\n"
            << "seed," << seed << "\nrun," << run << "\nnRelays," << nRelays << "\nnSensors,"
            << nSensors << "\nrelaysSense," << relaysSense << "\nsimTime," << simTime
            << "\nspacing," << spacing << "\ninterval," << interval << "\nappStart," << appStart
            << "\ntxPower," << txPower << "\npathLossExp," << pathLossExp << "\nfading,"
            << fading << "\nfdiSensors,\"" << fdiSensorsStr << "\"\nfdiMode," << fdi.mode
            << "\nfdiMag," << fdi.mag << "\nfdiStart," << fdi.start << "\nfdiEnd," << fdi.end
            << "\nfaultyRelays,\"" << faultyStr << "\"\npDrop," << pDrop << "\nfaultStart,"
            << faultStart << "\nfaultEnd," << faultEnd << "\n";
    }

    Simulator::Stop(Seconds(simTime));
    Simulator::Run();
    Simulator::Destroy();

    g_sensorTx.close();
    g_netEvents.close();
    g_sinkRx.close();
    g_routes.close();
    g_nodesCsv.close();
    g_dropRng = nullptr;
    return 0;
}