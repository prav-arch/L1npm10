#!/usr/bin/env python3

import sys
import subprocess
import json
from scapy.all import rdpcap, Ether, IP, UDP
from datetime import datetime
import argparse
from decimal import Decimal

def serialize_for_json(obj):
    """Convert objects to JSON serializable format"""
    if isinstance(obj, (Decimal, float)):
        return float(obj)
    elif hasattr(obj, '__float__'):
        return float(obj)
    elif isinstance(obj, dict):
        return {k: serialize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [serialize_for_json(item) for item in obj]
    elif hasattr(obj, 'isoformat'):
        return obj.isoformat()
    else:
        return obj

class StreamingFronthaulAnalyzer:
    def __init__(self, model_path="/tmp/llm_models/mistral-7b-instruct-v0.2.Q4_K_M.gguf"):
        self.model_path = model_path
        self.detected_anomalies = []
    
    def analyze_fronthaul_timing(self, packets):
        """Analyze DU-RU fronthaul timing requirements"""
        timing_issues = []
        ecpri_flows = []
        du_ru_comms = []
        du_to_ru_issues = []  # Specific DU→RU issues
        
        prev_time = None
        prev_du_to_ru_time = None  # Track DU→RU specific timing
        
        for i, packet in enumerate(packets):
            current_time = float(packet.time) if hasattr(packet, 'time') else 0.0
            
            # Check for DU-RU communication patterns
            if Ether in packet:
                src_mac = packet[Ether].src
                dst_mac = packet[Ether].dst
                
                # Identify specific DU→RU communication direction
                communication_type = self.get_communication_direction(src_mac, dst_mac)
                
                if communication_type:
                    comm_entry = {
                        'packet_id': i,
                        'timestamp': current_time,
                        'src_mac': src_mac,
                        'dst_mac': dst_mac,
                        'size': len(packet),
                        'direction': communication_type
                    }
                    du_ru_comms.append(comm_entry)
                    
                    # Special handling for DU→RU communication
                    if communication_type == 'DU_TO_RU':
                        if prev_du_to_ru_time:
                            du_to_ru_latency = current_time - prev_du_to_ru_time
                            # Check DU→RU specific timing violations
                            if du_to_ru_latency > 0.0001:  # > 100μs
                                du_to_ru_issues.append({
                                    'packet_id': i,
                                    'latency_us': float(du_to_ru_latency * 1000000),
                                    'timestamp': current_time,
                                    'severity': 'CRITICAL' if du_to_ru_latency > 0.001 else 'HIGH',
                                    'src_mac': src_mac,
                                    'dst_mac': dst_mac,
                                    'issue_type': 'DU_TO_RU_TIMING_VIOLATION'
                                })
                        prev_du_to_ru_time = current_time
            
            # Check for eCPRI traffic
            if IP in packet and UDP in packet:
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                
                if self.is_ecpri_traffic(src_port, dst_port):
                    ecpri_flows.append({
                        'packet_id': i,
                        'timestamp': current_time,
                        'src_ip': packet[IP].src,
                        'dst_ip': packet[IP].dst,
                        'src_port': src_port,
                        'dst_port': dst_port
                    })
            
            # Timing analysis for fronthaul requirements
            if prev_time and current_time:
                latency = current_time - prev_time
                
                # 5G fronthaul timing requirement: < 100μs
                if latency > 0.0001:  # > 100 microseconds
                    timing_issues.append({
                        'packet_id': i,
                        'latency_us': float(latency * 1000000),
                        'timestamp': current_time,
                        'severity': 'CRITICAL' if latency > 0.001 else 'HIGH'
                    })
            
            prev_time = current_time
        
        return {
            'timing_violations': timing_issues,
            'ecpri_flows': ecpri_flows,
            'du_ru_communications': du_ru_comms,
            'du_to_ru_issues': du_to_ru_issues,  # Specific DU→RU problems
            'total_packets': len(packets)
        }
    
    def get_communication_direction(self, src_mac, dst_mac):
        """Identify specific DU-RU communication direction"""
        # Actual equipment MAC addresses
        du_prefix = '00:11:22'  # DU MAC: 00:11:22:33:44:67
        ru_prefix = '6c:ad:ad'  # RU MAC: 6c:ad:ad:00:03:2a
        
        src_oui = src_mac[:8].lower()
        dst_oui = dst_mac[:8].lower()
        
        # Check for specific directional communication
        if du_prefix in src_oui and ru_prefix in dst_oui:
            return 'DU_TO_RU'  # DU sending to RU
        elif ru_prefix in src_oui and du_prefix in dst_oui:
            return 'RU_TO_DU'  # RU sending to DU
        elif du_prefix in src_oui or du_prefix in dst_oui:
            return 'DU_OTHER'  # DU communicating with other equipment
        elif ru_prefix in src_oui or ru_prefix in dst_oui:
            return 'RU_OTHER'  # RU communicating with other equipment
        
        return None  # Not DU-RU related traffic
    
    def is_fronthaul_traffic(self, src_mac, dst_mac):
        """Identify DU-RU fronthaul traffic patterns"""
        return self.get_communication_direction(src_mac, dst_mac) is not None
    
    def is_ecpri_traffic(self, src_port, dst_port):
        """Identify eCPRI traffic"""
        ecpri_ports = [2152, 4789, 2123]  # Common eCPRI ports
        custom_range = range(5000, 5100)  # Custom fronthaul port range
        
        return src_port in ecpri_ports or dst_port in ecpri_ports or \
               src_port in custom_range or dst_port in custom_range
    
    def create_streaming_prompt(self, analysis_data, filename):
        """Create focused prompt for DU-RU fronthaul analysis"""
        
        prompt = f"""<s>[INST] You are analyzing 5G fronthaul network traffic between DU (Distributed Unit) and RU (Radio Unit). Provide STREAMING analysis with immediate findings.

FRONTHAUL DATA ANALYSIS:
File: {filename}
Total Packets: {analysis_data['total_packets']}
DU-RU Communications: {len(analysis_data['du_ru_communications'])}
eCPRI Flows: {len(analysis_data['ecpri_flows'])}
Timing Violations: {len(analysis_data['timing_violations'])}

COMMUNICATION FAILURE ANALYSIS:
DU→RU Messages: {len([c for c in analysis_data['du_ru_communications'] if c.get('direction') == 'DU_TO_RU'])}
Communication Failures: {len(analysis_data['du_to_ru_issues'])}

CRITICAL DU→RU COMMUNICATION FAILURES:
{json.dumps(serialize_for_json(analysis_data['du_to_ru_issues'][:10]), indent=2)}

ALL TIMING VIOLATIONS (>100μs):
{json.dumps(serialize_for_json(analysis_data['timing_violations'][:10]), indent=2)}

FRONTHAUL COMMUNICATION PATTERNS:
{json.dumps(serialize_for_json(analysis_data['du_ru_communications'][:5]), indent=2)}

eCPRI TRAFFIC ANALYSIS:
{json.dumps(serialize_for_json(analysis_data['ecpri_flows'][:5]), indent=2)}

STREAM YOUR ANALYSIS focusing on:

1. ONE-WAY COMMUNICATION FAILURES:
   - DU (00:11:22:33:44:67) sending messages but RU (6c:ad:ad:00:03:2a) NOT responding
   - Missing RU acknowledgments after DU commands
   - DU transmission patterns WITHOUT corresponding RU replies
   - Orphaned DU messages with no RU response within expected timeframe

2. COMMUNICATION BREAKDOWN DETECTION:
   - Identify DU command sequences where RU fails to acknowledge
   - Detect missing response patterns from RU after DU transmissions
   - Find unidirectional traffic flows (DU→RU only, no return traffic)
   - Highlight communication dead zones where DU sends but RU is silent

3. COMMUNICATION FAILURE ANALYSIS:
   - Analyze sequences where DU sends but RU never responds
   - Calculate response rates: How many DU messages get RU replies?
   - Identify silent periods where RU stops responding to DU
   - Detect communication blackouts and recovery patterns

4. ROOT CAUSE RECOMMENDATIONS:
   - Explain why RU might not be receiving DU messages
   - Suggest physical layer troubleshooting (cables, power, interference)
   - Recommend protocol-level diagnostics
   - Provide specific remediation steps for communication failures

For each communication failure found, immediately output:
🚨 DU→RU FAILURE: [TYPE] - [SEVERITY]
📊 DETAILS: [DU sent X messages, RU responded to Y, Z% failure rate]
🔧 ACTION: [Check physical connections, verify RU power, test signal strength]

Focus on ONE-WAY communication failures where DU transmits but RU fails to receive or acknowledge.

Start streaming your analysis now: [/INST]</s>"""
        
        return prompt
    
    def stream_analysis(self, prompt):
        """Stream Mistral analysis with real-time output"""
        print("🔄 Starting streaming fronthaul analysis...")
        print("=" * 60)
        
        try:
            # Command for streaming llama.cpp inference
            cmd = [
                "/tmp/llama.cpp/build/bin/llama-cli",  # Using correct llama.cpp path
                "--model", self.model_path,
                "--prompt", prompt,
                "--n-predict", "1500",
                "--temp", "0.1",  # Lower temperature for more focused analysis
                "--ctx-size", "4096",
                "--stream",
                "--no-display-prompt"
            ]
            
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                universal_newlines=True
            )
            
            print("🤖 Mistral Analysis Stream:")
            print("-" * 40)
            
            analysis_buffer = ""
            
            # Stream output in real-time
            for line in iter(process.stdout.readline, ''):
                if line.strip():
                    print(f"📡 {line.strip()}")
                    analysis_buffer += line
                    
                    # Check for critical fronthaul issues
                    if "FRONTHAUL ISSUE:" in line or "🚨" in line:
                        print(f"⚠️  ALERT: {line.strip()}")
                        self.detected_anomalies.append(line.strip())
            
            process.wait()
            
            print("-" * 40)
            print(f"✅ Analysis complete. Detected {len(self.detected_anomalies)} critical issues.")
            
            return analysis_buffer
            
        except FileNotFoundError:
            print("❌ Error: llama-cli not found. Please install llama.cpp")
            return "Error: llama.cpp not available"
        except Exception as e:
            print(f"❌ Error during analysis: {str(e)}")
            return f"Error: {str(e)}"
    
    def analyze_pcap_file(self, pcap_file):
        """Main analysis function"""
        print(f"🔍 Analyzing PCAP: {pcap_file}")
        print("📊 Loading packets...")
        
        try:
            packets = rdpcap(pcap_file)
            print(f"✅ Loaded {len(packets)} packets")
            
            print("🔬 Analyzing fronthaul patterns...")
            analysis_data = self.analyze_fronthaul_timing(packets)
            
            print(f"📈 Found {len(analysis_data['timing_violations'])} timing violations")
            print(f"📡 Found {len(analysis_data['du_ru_communications'])} DU-RU communications")
            print(f"🌐 Found {len(analysis_data['ecpri_flows'])} eCPRI flows")
            
            print("\n🎯 Creating specialized fronthaul analysis prompt...")
            prompt = self.create_streaming_prompt(analysis_data, pcap_file)
            
            print("🚀 Starting streaming Mistral analysis...")
            result = self.stream_analysis(prompt)
            
            return result
            
        except Exception as e:
            print(f"❌ Error processing PCAP: {str(e)}")
            return None

def main():
    parser = argparse.ArgumentParser(description='Stream PCAP analysis for DU-RU fronthaul issues using Mistral')
    parser.add_argument('pcap_file', help='Path to PCAP file')
    parser.add_argument('--model', default='/tmp/llm_models/mistral-7b-instruct-v0.2.Q4_K_M.gguf',
                        help='Path to Mistral GGUF model')
    
    args = parser.parse_args()
    
    analyzer = StreamingFronthaulAnalyzer(model_path=args.model)
    result = analyzer.analyze_pcap_file(args.pcap_file)
    
    if result:
        print("\n" + "=" * 60)
        print("📋 ANALYSIS SUMMARY")
        print("=" * 60)
        print(f"Critical Issues Detected: {len(analyzer.detected_anomalies)}")
        for issue in analyzer.detected_anomalies:
            print(f"  • {issue}")

if __name__ == "__main__":
    main()