#!/usr/bin/env python3
"""
CodeAlpha Cyber Security - Task 1: Basic Network Sniffer
Author: Mastewal Teshome
Student ID: CA/DF1/195368
GitHub: mastisus5-ui
Date: July 2026
"""

import sys
import os
import json
import argparse
from datetime import datetime
from collections import defaultdict

# Try importing Scapy
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw, Ether, ARP, DNS
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("⚠️ Scapy not installed. Install with: sudo pip3 install scapy")
    sys.exit(1)

class NetworkSniffer:
    """Network Packet Sniffer with analysis capabilities"""
    
    def __init__(self, interface=None, packet_count=0, timeout=60, verbose=False):
        self.interface = interface
        self.packet_count = packet_count
        self.timeout = timeout
        self.verbose = verbose
        self.captured_packets = []
        self.stats = {
            'total': 0,
            'tcp': 0,
            'udp': 0,
            'icmp': 0,
            'arp': 0,
            'dns': 0,
            'http': 0,
            'https': 0,
            'other': 0
        }
        self.protocols = defaultdict(int)
        self.top_talkers = defaultdict(int)
        self.dns_queries = defaultdict(int)
        
    def packet_callback(self, packet):
        """Process each captured packet"""
        packet_info = self.extract_packet_info(packet)
        self.captured_packets.append(packet_info)
        self.update_stats(packet_info)
        
        if self.verbose:
            self.display_packet(packet_info)
            
        # Stop if limit reached
        if self.packet_count > 0 and len(self.captured_packets) >= self.packet_count:
            raise KeyboardInterrupt
            
    def extract_packet_info(self, packet):
        """Extract information from packet"""
        info = {
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'length': len(packet),
            'src_mac': 'N/A',
            'dst_mac': 'N/A',
            'src_ip': 'N/A',
            'dst_ip': 'N/A',
            'protocol': 'Unknown',
            'src_port': 'N/A',
            'dst_port': 'N/A',
            'summary': ''
        }
        
        # Ethernet Layer
        if Ether in packet:
            eth = packet[Ether]
            info['src_mac'] = eth.src
            info['dst_mac'] = eth.dst
            
        # ARP Layer
        if ARP in packet:
            arp = packet[ARP]
            info['protocol'] = 'ARP'
            info['summary'] = f"ARP: {arp.psrc} is at {arp.hwsrc}"
            info['src_ip'] = arp.psrc
            info['dst_ip'] = arp.pdst
            self.stats['arp'] += 1
            return info
            
        # IP Layer
        if IP in packet:
            ip = packet[IP]
            info['src_ip'] = ip.src
            info['dst_ip'] = ip.dst
            info['ttl'] = ip.ttl
            
            # Protocol mapping
            protocol_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
            info['protocol'] = protocol_map.get(ip.proto, f'IP-{ip.proto}')
            
            # TCP Layer
            if TCP in packet:
                tcp = packet[TCP]
                info['src_port'] = tcp.sport
                info['dst_port'] = tcp.dport
                self.stats['tcp'] += 1
                
                # HTTP detection
                if tcp.dport == 80 or tcp.sport == 80:
                    if Raw in packet:
                        try:
                            payload = packet[Raw].load.decode('utf-8', errors='ignore')
                            if 'HTTP' in payload:
                                info['protocol'] = 'HTTP'
                                self.stats['http'] += 1
                                if 'GET' in payload or 'POST' in payload:
                                    lines = payload.split('\n')
                                    for line in lines[:3]:
                                        if 'GET' in line or 'POST' in line:
                                            info['summary'] = line.strip()
                                            break
                        except:
                            pass
                elif tcp.dport == 443 or tcp.sport == 443:
                    info['protocol'] = 'HTTPS'
                    self.stats['https'] += 1
                    info['summary'] = f"HTTPS {tcp.sport} -> {tcp.dport}"
                else:
                    info['summary'] = f"TCP {tcp.sport} -> {tcp.dport}"
                    
            # UDP Layer
            elif UDP in packet:
                udp = packet[UDP]
                info['src_port'] = udp.sport
                info['dst_port'] = udp.dport
                self.stats['udp'] += 1
                
                # DNS detection
                if udp.dport == 53 or udp.sport == 53:
                    info['protocol'] = 'DNS'
                    self.stats['dns'] += 1
                    if DNS in packet:
                        dns = packet[DNS]
                        if dns.qd:
                            query = dns.qd.qname.decode('utf-8') if dns.qd.qname else ''
                            info['summary'] = f"DNS Query: {query}"
                            self.dns_queries[query] += 1
                else:
                    info['summary'] = f"UDP {udp.sport} -> {udp.dport}"
                    
            # ICMP Layer
            elif ICMP in packet:
                info['protocol'] = 'ICMP'
                self.stats['icmp'] += 1
                icmp_types = {
                    0: 'Echo Reply',
                    3: 'Destination Unreachable',
                    8: 'Echo Request',
                    11: 'Time Exceeded'
                }
                info['summary'] = f"ICMP {icmp_types.get(packet[ICMP].type, 'Unknown')}"
                
        return info
        
    def update_stats(self, packet_info):
        """Update statistics"""
        protocol = packet_info.get('protocol', 'Unknown')
        self.protocols[protocol] += 1
        
        src_ip = packet_info.get('src_ip')
        if src_ip and src_ip != 'N/A':
            self.top_talkers[src_ip] += 1
            
    def display_packet(self, packet_info):
        """Display packet information"""
        print("\n" + "="*80)
        print(f"📦 Packet #{len(self.captured_packets)}")
        print(f"⏱️  Time: {packet_info['timestamp']}")
        print(f"📏 Size: {packet_info['length']} bytes")
        print(f"\n🔗 Ethernet:")
        print(f"   Source MAC: {packet_info['src_mac']}")
        print(f"   Destination MAC: {packet_info['dst_mac']}")
        
        if packet_info['src_ip'] != 'N/A':
            print(f"\n🌐 Network Layer:")
            print(f"   Source IP: {packet_info['src_ip']}")
            print(f"   Destination IP: {packet_info['dst_ip']}")
            print(f"   Protocol: {packet_info['protocol']}")
            
        if packet_info['src_port'] != 'N/A':
            print(f"\n🔌 Transport Layer:")
            print(f"   Source Port: {packet_info['src_port']}")
            print(f"   Destination Port: {packet_info['dst_port']}")
            
        if packet_info['summary']:
            print(f"\n📝 Summary: {packet_info['summary']}")
            
        print("="*80)
        
    def start_sniffing(self):
        """Start packet capture"""
        print(f"""
        🕵️  Network Sniffer Started
        📡 Interface: {self.interface or 'Default'}
        📊 Max Packets: {self.packet_count or 'Unlimited'}
        ⏱️  Timeout: {self.timeout} seconds
        {'='*60}
        """)
        
        try:
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                count=self.packet_count if self.packet_count > 0 else None,
                timeout=self.timeout,
                store=False
            )
        except KeyboardInterrupt:
            print("\n\n⏹️  Sniffing stopped by user")
        except PermissionError:
            print("\n❌ Permission denied! Run with sudo/administrator privileges.")
            return False
        except Exception as e:
            print(f"\n❌ Error: {e}")
            return False
            
        self.display_stats()
        return True
        
    def display_stats(self):
        """Display statistics"""
        total = len(self.captured_packets)
        if total == 0:
            print("\n❌ No packets captured.")
            return
            
        print("\n" + "="*60)
        print("📊 CAPTURE STATISTICS")
        print("="*60)
        print(f"Total Packets: {total}")
        
        print(f"\n📈 Protocol Distribution:")
        for protocol, count in sorted(self.protocols.items(), key=lambda x: x[1], reverse=True)[:10]:
            percentage = (count / total) * 100
            bar = "█" * int(percentage / 2)
            print(f"  {protocol:10} {bar} {count} ({percentage:.1f}%)")
            
        print(f"\n🗣️  Top Talkers:")
        for ip, count in sorted(self.top_talkers.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"  {ip:20} {count} packets")
            
        if self.dns_queries:
            print(f"\n🌐 DNS Queries:")
            for query, count in sorted(self.dns_queries.items(), key=lambda x: x[1], reverse=True)[:5]:
                print(f"  {query:40} {count}")
                
        print("="*60)
        
    def save_capture(self, filename="capture.json"):
        """Save captured packets to file"""
        with open(filename, 'w') as f:
            json.dump(self.captured_packets, f, indent=2)
        print(f"💾 Capture saved to {filename}")


def main():
    parser = argparse.ArgumentParser(description='Network Packet Sniffer')
    parser.add_argument('-i', '--interface', help='Network interface')
    parser.add_argument('-c', '--count', type=int, default=0, help='Number of packets')
    parser.add_argument('-t', '--timeout', type=int, default=60, help='Timeout in seconds')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-o', '--output', help='Output file')
    
    args = parser.parse_args()
    
    # Check for root privileges
    if os.name != 'nt' and os.geteuid() != 0:
        print("⚠️  Run with sudo for full functionality")
        
    sniffer = NetworkSniffer(
        interface=args.interface,
        packet_count=args.count,
        timeout=args.timeout,
        verbose=args.verbose
    )
    
    success = sniffer.start_sniffing()
    
    if success and args.output:
        sniffer.save_capture(args.output)


if __name__ == "__main__":
    main()
