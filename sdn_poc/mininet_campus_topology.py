"""
Mininet Campus Network Emulation Topology & Automated Traffic Generator
Proponent: Edrei Josh Cruz (BSIS IV-A, CHMSU)
Course: MANACQ 413 - Capstone / Systems Acquisition
Baseline Reference: Universidad de Costa Rica (UCR) 2017 SDN Priority Routing Study

Topology Description:
    - 1 Core OpenFlow Switch (s1) connected to Campus Border Gateway (h_gw)
    - 3 Building Distribution Switches:
        * s2: Academic Complex (LMS, Online Exam, Video Lecture)
        * s3: Administration Building (Faculty Grading, MIS Portal)
        * s4: Student Center / Dormitories (Casual Streaming, P2P Downloads)
    - 5 Endpoint Hosts representing dedicated traffic flows
    - Bandwidth-constrained links managed via Linux Traffic Control (TC) and OVS HTB Queues
    - Cross-Platform Execution:
        * On Linux with Mininet: Launches OVS + TCLink network, configures OVS QoS queues
          (Queue 1 Academic, Queue 2 Admin, Queue 3 Casual), and runs live iperf/socket traffic.
        * On Windows: Automatically delegates to the Real UDP Loopback Socket Data Plane Engine
          (`sdn_poc/dataplane_engine.py`) so live packet-switching tests run natively on Windows.
"""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.dirname(__file__))

try:
    from mininet.topo import Topo
    from mininet.net import Mininet
    from mininet.node import RemoteController, OVSSwitch
    from mininet.link import TCLink
    from mininet.cli import CLI
    from mininet.log import setLogLevel, info
    MININET_INSTALLED = True
except ImportError:
    MININET_INSTALLED = False
    Topo = object


class CampusNetworkTopo(Topo):
    def build(self):
        # 1. Add OpenFlow 1.3 Switches (Open vSwitch)
        s1_core = self.addSwitch('s1', dpid='0000000000000001', protocols='OpenFlow13')
        s2_acad = self.addSwitch('s2', dpid='0000000000000002', protocols='OpenFlow13')
        s3_admn = self.addSwitch('s3', dpid='0000000000000003', protocols='OpenFlow13')
        s4_dorm = self.addSwitch('s4', dpid='0000000000000004', protocols='OpenFlow13')

        # 2. Add Campus Endpoints / Traffic Generator Hosts
        h_lms    = self.addHost('h1', ip='10.0.1.15/16', mac='00:00:00:00:01:15')  # LMS Server
        h_video  = self.addHost('h2', ip='10.0.1.25/16', mac='00:00:00:00:01:25')  # Video Conf Node
        h_admin  = self.addHost('h3', ip='10.0.2.10/16', mac='00:00:00:00:02:10')  # MIS Portal Node
        h_stream = self.addHost('h4', ip='10.0.3.50/16', mac='00:00:00:00:03:50')  # 4K Streaming Client
        h_bulk   = self.addHost('h5', ip='10.0.3.80/16', mac='00:00:00:00:03:80')  # P2P Bulk Client
        h_gw     = self.addHost('h_gw', ip='10.0.0.10/16', mac='00:00:00:00:00:01')  # ISP Gateway

        # 3. Uplink to Gateway / ISP (Port 1 on s1_core: The 100 Mbps Bottleneck Link)
        self.addLink(s1_core, h_gw, bw=100, delay='5ms', max_queue_size=100)

        # 4. Inter-Switch Backbone Links (1 Gbps internal trunk)
        self.addLink(s1_core, s2_acad, bw=1000, delay='1ms', loss=0)
        self.addLink(s1_core, s3_admn, bw=1000, delay='1ms', loss=0)
        self.addLink(s1_core, s4_dorm, bw=1000, delay='1ms', loss=0)

        # 5. Access Links to Hosts
        self.addLink(s2_acad, h_lms,    bw=100, delay='2ms')
        self.addLink(s2_acad, h_video,  bw=100, delay='2ms')
        self.addLink(s3_admn, h_admin,  bw=100, delay='2ms')
        self.addLink(s4_dorm, h_stream, bw=100, delay='2ms')
        self.addLink(s4_dorm, h_bulk,   bw=100, delay='2ms')


def configure_ovs_hardware_queues(net):
    """Configures Open vSwitch HTB Hardware Priority Queues (Queue 1, 2, 3) on s1-eth1."""
    s1 = net.get('s1')
    info('*** Configuring OpenFlow 1.3 Hardware Priority Queues on s1-eth1 (100 Mbps Uplink)...\n')
    s1.cmd(
        'ovs-vsctl -- set Port s1-eth1 qos=@newqos '
        '-- --id=@newqos create QoS type=linux-htb other-config:max-rate=100000000 '
        'queues=1=@q1,2=@q2,3=@q3 '
        '-- --id=@q1 create Queue other-config:min-rate=45000000 other-config:max-rate=100000000 other-config:priority=1 '
        '-- --id=@q2 create Queue other-config:min-rate=15000000 other-config:max-rate=100000000 other-config:priority=2 '
        '-- --id=@q3 create Queue other-config:min-rate=1000000 other-config:max-rate=30000000 other-config:priority=10'
    )


def start_automated_traffic(net):
    """Starts iperf servers on h_gw and concurrent traffic streams from h1..h5."""
    h_gw = net.get('h_gw')
    info('*** Starting iperf TCP/UDP listeners on Gateway (10.0.0.10)...\n')
    h_gw.cmd('iperf -s -p 443 -D')
    h_gw.cmd('iperf -s -u -p 3478 -D')
    h_gw.cmd('iperf -s -p 8443 -D')
    h_gw.cmd('iperf -s -u -p 6881 -D')


def run_emulation():
    if not MININET_INSTALLED:
        print("=" * 78)
        print(" CHMSU Campus Network Emulation — Native Windows Socket Data Plane Mode")
        print("=" * 78)
        print(" [Info] Linux kernel Mininet namespaces not detected on Windows host.")
        print(" [Info] Running live localhost UDP Data Plane + TCP OpenFlow 1.3 Emulation...\n")
        from sdn_poc.cli_poc_benchmark import run_terminal_demo
        run_terminal_demo()
        return

    setLogLevel('info')
    topo = CampusNetworkTopo()
    net = Mininet(
        topo=topo,
        switch=OVSSwitch,
        controller=RemoteController('c0', ip='127.0.0.1', port=6653),
        link=TCLink,
        autoSetMacs=True
    )

    info('*** Starting CHMSU Campus OpenFlow 1.3 Network...\n')
    net.start()
    configure_ovs_hardware_queues(net)
    start_automated_traffic(net)
    info('*** Running Interactive Mininet CLI...\n')
    CLI(net)
    info('*** Stopping Network...\n')
    net.stop()


if __name__ == '__main__':
    run_emulation()
